//! Server transfers between nodes.
//!
//! The source node streams a `multipart/form-data` body to the destination
//! node (`POST /api/transfers`) containing the server archive (`archive`) and
//! its SHA-256 checksum (`checksum`). Nothing is buffered on disk on either
//! side: the archive is produced and extracted on the fly.

use std::collections::HashMap;
use std::io::Write;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use bytes::Bytes;
use tokio_util::sync::CancellationToken;

use super::Server;
use crate::config;
use crate::environment::ProcessState;
use crate::events::Event;
use crate::filesystem::archive::{self, CreateOptions};
use crate::streams::{ChannelWriter, HashingWriter};

/// A transfer in progress (incoming or outgoing).
pub struct Transfer {
    pub server: String,
    pub incoming: bool,
    cancel: CancellationToken,
}

impl Transfer {
    pub fn cancel(&self) {
        self.cancel.cancel();
    }

    pub fn token(&self) -> &CancellationToken {
        &self.cancel
    }
}

#[derive(Default)]
pub struct Transfers {
    map: Mutex<HashMap<String, Arc<Transfer>>>,
}

impl Transfers {
    /// Registers a transfer. Fails if one already exists for the server.
    pub fn register(&self, server: &str, incoming: bool) -> Result<Arc<Transfer>> {
        let mut map = self.map.lock().expect("transfers lock poisoned");
        if map.contains_key(server) {
            bail!("a transfer is already in progress for this server");
        }
        let t = Arc::new(Transfer { server: server.to_string(), incoming, cancel: CancellationToken::new() });
        map.insert(server.to_string(), t.clone());
        Ok(t)
    }

    pub fn get(&self, server: &str) -> Option<Arc<Transfer>> {
        self.map.lock().expect("transfers lock poisoned").get(server).cloned()
    }

    pub fn remove(&self, server: &str) {
        self.map.lock().expect("transfers lock poisoned").remove(server);
    }
}

pub fn status(s: &Server, status: &str) {
    s.events().publish(Event::TransferStatus(status.into()));
}

pub fn log(s: &Server, msg: &str) {
    let line = format!("\x1b[1;33m[Transfer System]\x1b[0m [{}] {msg}", chrono::Local::now().format("%H:%M:%S"));
    s.events().publish(Event::TransferLogs(line.into()));
}

/// Streams the server data to the destination node. Runs on the source node.
pub async fn push(server: Arc<Server>, transfer: Arc<Transfer>, url: String, token: String) -> Result<()> {
    status(&server, "processing");
    log(&server, "Preparing to stream server data to the destination node...");
    if server.state() != ProcessState::Offline {
        log(&server, "Stopping the server before transferring it...");
        server.stop().await?;
        server.wait_for_stop(Duration::from_secs(900), true).await?;
    }

    let boundary = format!("photon-transfer-{}", uuid::Uuid::new_v4().simple());
    let (tx, mut rx) = tokio::sync::mpsc::channel::<Result<Bytes, std::io::Error>>(16);
    let limit = config::get().system.transfers.download_limit * 1024 * 1024;
    let level = config::get().system.backups.gzip_level().max(1);
    let fs_server = server.clone();
    let b = boundary.clone();
    let producer = tokio::task::spawn_blocking(move || -> Result<(String, u64)> {
        let mut w = ChannelWriter::new(tx);
        let res = (|| -> Result<(String, u64)> {
            write!(
                w,
                "--{b}\r\nContent-Disposition: form-data; name=\"archive\"; filename=\"archive.tar.gz\"\r\nContent-Type: application/octet-stream\r\n\r\n"
            )?;
            let hashing: HashingWriter<&mut ChannelWriter, sha2::Sha256> = HashingWriter::new(&mut w);
            let opts = CreateOptions { level, ignore: String::new(), write_limit: limit };
            let hashing = archive::write_tar_gz(fs_server.filesystem(), "/", &[], &opts, hashing)?;
            let (_, checksum, size) = hashing.finish();
            write!(
                w,
                "\r\n--{b}\r\nContent-Disposition: form-data; name=\"checksum\"\r\n\r\n{checksum}\r\n--{b}--\r\n"
            )?;
            w.flush()?;
            Ok((checksum, size))
        })();
        if let Err(e) = &res {
            w.fail(std::io::Error::other(e.to_string()));
        }
        res
    });

    let body_stream = futures_util::stream::poll_fn(move |cx| rx.poll_recv(cx));
    let http = crate::remote::http_client(None)?;
    log(&server, "Streaming archive to the destination node...");
    let request = http
        .post(&url)
        .header(reqwest::header::AUTHORIZATION, token)
        .header(reqwest::header::CONTENT_TYPE, format!("multipart/form-data; boundary={boundary}"))
        .body(reqwest::Body::wrap_stream(body_stream))
        .send();

    let response = tokio::select! {
        r = request => r.context("unable to send the archive to the destination node")?,
        _ = transfer.cancel.cancelled() => {
            producer.abort();
            bail!("transfer cancelled");
        }
    };
    let produced = producer.await.context("archive task panicked")?;
    let (checksum, size) = produced?;
    if !response.status().is_success() {
        let status_code = response.status();
        let body = response.text().await.unwrap_or_default();
        bail!(
            "destination node rejected the transfer (HTTP {status_code}): {}",
            body.chars().take(300).collect::<String>()
        );
    }
    log(
        &server,
        &format!(
            "Finished streaming archive ({}) to the destination, checksum {checksum}",
            crate::utils::human_bytes(size)
        ),
    );
    Ok(())
}

/// Runs an outgoing transfer, reporting failures to the Panel.
pub async fn run_outgoing(manager: Arc<super::Manager>, server: Arc<Server>, url: String, token: String) {
    let uuid = server.uuid().to_string();
    let transfer = match manager.transfers.register(&uuid, false) {
        Ok(t) => t,
        Err(e) => {
            tracing::warn!(server = %uuid, error = %e, "unable to start transfer");
            return;
        }
    };
    server.set_transferring(true);
    tracing::info!(server = %uuid, destination = %url, "starting outgoing server transfer");
    let res = push(server.clone(), transfer.clone(), url, token).await;
    manager.transfers.remove(&uuid);
    server.set_transferring(false);
    match res {
        Ok(()) => {
            status(&server, "completed");
            tracing::info!(server = %uuid, "outgoing transfer completed");
        }
        Err(e) => {
            let cancelled = transfer.cancel.is_cancelled();
            log(&server, &format!("Transfer failed: {e:#}"));
            status(&server, if cancelled { "cancelled" } else { "failed" });
            tracing::error!(server = %uuid, error = format!("{e:#}"), "outgoing transfer failed");
            if let Err(e) = manager.client().set_transfer_status(&uuid, false).await {
                tracing::error!(server = %uuid, error = %e, "unable to notify the panel of the transfer failure");
            }
        }
    }
}
