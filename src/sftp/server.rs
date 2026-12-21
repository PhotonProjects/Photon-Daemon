//! TCP listener and per connection lifecycle.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use anyhow::Context as _;
use russh::keys::{HashAlg, PrivateKey};
use russh::{Disconnect, MethodKind, MethodSet, SshId};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{broadcast, oneshot};
use tokio::task::JoinSet;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use super::hostkey;
use super::limits::Counter;
use super::ssh::{Identity, Shared, SshHandler};
use crate::config;
use crate::events::{self, Revocation};
use crate::remote;
use crate::server::Manager;

/// Time allowed to complete the SSH handshake and authenticate.
const LOGIN_GRACE: Duration = Duration::from_secs(120);
/// Idle sessions are closed after this delay.
const INACTIVITY_TIMEOUT: Duration = Duration::from_secs(600);
/// Constant time of a rejected authentication attempt.
const AUTH_REJECTION_TIME: Duration = Duration::from_secs(2);
const MAX_AUTH_ATTEMPTS: usize = 6;
/// Delay given to a session to close after a disconnect was requested
/// before the connection is dropped.
const CLOSE_GRACE: Duration = Duration::from_secs(5);

/// A bound, ready to serve SFTP server.
pub struct SftpServer {
    listener: TcpListener,
    config: Arc<russh::server::Config>,
    shared: Arc<Shared>,
    fingerprint: String,
}

impl SftpServer {
    /// Loads (or generates) the host key and binds the listener configured in
    /// `system.sftp` (port `0` picks a free port).
    pub async fn bind(manager: Arc<Manager>, client: remote::Client) -> anyhow::Result<Self> {
        let cfg = config::get();
        let key_path = Path::new(&cfg.system.root_directory).join(".sftp").join("id_ed25519");
        let key = tokio::task::spawn_blocking(move || hostkey::load_or_generate(&key_path))
            .await
            .context("host key task failed")??;
        let fingerprint = key.public_key().fingerprint(HashAlg::Sha256).to_string();

        let sftp = &cfg.system.sftp;
        let listener = match sftp.bind_address.trim().parse::<IpAddr>() {
            Ok(ip) => TcpListener::bind(SocketAddr::new(ip, sftp.bind_port)).await,
            Err(_) => TcpListener::bind((sftp.bind_address.trim(), sftp.bind_port)).await,
        }
        .with_context(|| format!("unable to bind the sftp server to {}:{}", sftp.bind_address, sftp.bind_port))?;

        Ok(Self {
            listener,
            config: Arc::new(ssh_config(key)),
            shared: Arc::new(Shared {
                manager,
                client,
                authenticating: Arc::new(Counter::default()),
                sessions: Arc::new(Counter::default()),
            }),
            fingerprint,
        })
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    /// SHA256 fingerprint of the host key (`SHA256:...`).
    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }

    /// Accepts connections until `shutdown` is cancelled, then disconnects
    /// every session.
    pub async fn serve(self, shutdown: CancellationToken) -> anyhow::Result<()> {
        let address = self.local_addr()?;
        tracing::info!(address = %address, fingerprint = %self.fingerprint(), "sftp server listening");
        let mut tasks = JoinSet::new();
        loop {
            tokio::select! {
                biased;
                _ = shutdown.cancelled() => break,
                Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
                res = self.listener.accept() => match res {
                    Ok((stream, peer)) => {
                        if let Some(conn) = self.connection(stream, peer, shutdown.clone()) {
                            tasks.spawn(conn);
                        }
                    }
                    Err(e) => {
                        // Typically EMFILE: back off instead of spinning.
                        tracing::warn!(error = %e, "unable to accept sftp connection");
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                },
            }
        }
        drop(self.listener);
        if !tasks.is_empty() {
            tracing::info!(connections = tasks.len(), "closing sftp sessions");
        }
        // Every connection task observes the cancellation and disconnects.
        let drained = tokio::time::timeout(CLOSE_GRACE + Duration::from_secs(1), async {
            while tasks.join_next().await.is_some() {}
        })
        .await;
        if drained.is_err() {
            tasks.abort_all();
        }
        tracing::info!("sftp server stopped");
        Ok(())
    }

    fn connection(
        &self,
        stream: TcpStream,
        peer: SocketAddr,
        shutdown: CancellationToken,
    ) -> Option<impl Future<Output = ()> + Send + 'static> {
        let ip = peer.ip().to_canonical();
        let max = config::get().system.sftp.max_authenticating_connections_per_ip;
        let Some(slot) = self.shared.authenticating.acquire(ip, max) else {
            tracing::debug!(%ip, max, "too many unauthenticated sftp connections from this address");
            return None;
        };
        let _ = stream.set_nodelay(true);
        let client_version = Arc::new(OnceLock::new());
        let (identity_tx, identity_rx) = oneshot::channel();
        let handler = SshHandler::new(self.shared.clone(), ip, slot, client_version.clone(), identity_tx);
        let stream = SshIdSniffer::new(stream, client_version);
        Some(run_connection(self.config.clone(), stream, handler, identity_rx, shutdown, ip))
    }
}

fn ssh_config(key: PrivateKey) -> russh::server::Config {
    russh::server::Config {
        server_id: SshId::Standard(format!("SSH-2.0-Photon_{}", crate::VERSION).into()),
        methods: MethodSet::from(&[MethodKind::PublicKey, MethodKind::Password][..]),
        auth_rejection_time: AUTH_REJECTION_TIME,
        // The initial `none` probe of OpenSSH clients is answered at once.
        auth_rejection_time_initial: Some(Duration::ZERO),
        keys: vec![key],
        max_auth_attempts: MAX_AUTH_ATTEMPTS,
        inactivity_timeout: Some(INACTIVITY_TIMEOUT),
        keepalive_interval: None,
        nodelay: true,
        ..Default::default()
    }
}

async fn next_revocation(
    rx: &mut Option<broadcast::Receiver<Revocation>>,
) -> Result<Revocation, broadcast::error::RecvError> {
    match rx {
        Some(rx) => rx.recv().await,
        None => std::future::pending().await,
    }
}

async fn next_identity(rx: &mut Option<oneshot::Receiver<Identity>>) -> Option<Identity> {
    match rx {
        Some(rx) => rx.await.ok(),
        None => std::future::pending().await,
    }
}

/// Asks the session to disconnect without blocking the connection task (the
/// request goes through a bounded queue drained by the session itself).
fn request_disconnect(handle: &russh::server::Handle, reason: &'static str) -> Instant {
    let handle = handle.clone();
    tokio::spawn(async move {
        let _ = handle.disconnect(Disconnect::ByApplication, reason.to_string(), "en".to_string()).await;
    });
    Instant::now() + CLOSE_GRACE
}

async fn run_connection(
    config: Arc<russh::server::Config>,
    stream: SshIdSniffer<TcpStream>,
    handler: SshHandler,
    identity_rx: oneshot::Receiver<Identity>,
    shutdown: CancellationToken,
    ip: IpAddr,
) {
    let login_deadline = Instant::now() + LOGIN_GRACE;
    let started = tokio::time::timeout_at(login_deadline, russh::server::start_stream(config, stream, handler));
    let (handle, session) = match started.await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            tracing::debug!(%ip, error = %e, "sftp connection setup failed");
            return;
        }
        Err(_) => {
            tracing::debug!(%ip, "sftp connection timed out before the ssh handshake");
            return;
        }
    };
    // Dropping the session future closes the connection.
    tokio::pin!(session);

    let mut identity_rx = Some(identity_rx);
    let mut identity: Option<Identity> = None;
    let mut revocations: Option<broadcast::Receiver<Revocation>> = None;
    let mut force_close_at: Option<Instant> = None;

    loop {
        tokio::select! {
            res = &mut session => {
                if let Err(e) = res {
                    tracing::debug!(%ip, error = %e, "sftp session ended with an error");
                }
                break;
            }
            id = next_identity(&mut identity_rx) => {
                identity_rx = None;
                if let Some(id) = id {
                    revocations = Some(events::subscribe_revocations());
                    identity = Some(id);
                }
            }
            rev = next_revocation(&mut revocations) => match rev {
                Ok(r) => {
                    if let Some(id) = &identity
                        && r.matches(&id.user, &id.server, None)
                        && force_close_at.is_none()
                    {
                        tracing::info!(%ip, user = %id.user, server = %id.server, "sftp session revoked");
                        force_close_at = Some(request_disconnect(&handle, "session revoked"));
                    }
                }
                Err(broadcast::error::RecvError::Lagged(n)) => {
                    tracing::warn!(%ip, skipped = n, "sftp session missed revocation events");
                }
                Err(broadcast::error::RecvError::Closed) => revocations = None,
            },
            _ = shutdown.cancelled(), if force_close_at.is_none() => {
                force_close_at = Some(request_disconnect(&handle, "server shutting down"));
            }
            _ = tokio::time::sleep_until(login_deadline), if identity.is_none() && force_close_at.is_none() => {
                tracing::debug!(%ip, "sftp authentication timed out");
                force_close_at = Some(request_disconnect(&handle, "authentication timeout"));
            }
            _ = tokio::time::sleep_until(force_close_at.unwrap_or(login_deadline)), if force_close_at.is_some() => {
                tracing::debug!(%ip, "sftp session did not close in time, dropping the connection");
                break;
            }
        }
    }
}

/// Transparent stream wrapper capturing the SSH identification string sent
/// by the client (`SSH-2.0-OpenSSH_9.6`), which russh does not expose before
/// authentication.
struct SshIdSniffer<S> {
    inner: S,
    sink: Option<Arc<OnceLock<String>>>,
    line: Vec<u8>,
    lines: u8,
}

impl<S> SshIdSniffer<S> {
    const MAX_LINE: usize = 255;
    const MAX_LINES: u8 = 8;

    fn new(inner: S, sink: Arc<OnceLock<String>>) -> Self {
        Self { inner, sink: Some(sink), line: Vec::new(), lines: 0 }
    }

    fn inspect(&mut self, data: &[u8]) {
        if data.is_empty() {
            self.sink = None;
            return;
        }
        for &b in data {
            if b != b'\n' {
                if self.line.len() >= Self::MAX_LINE {
                    self.sink = None;
                    return;
                }
                self.line.push(b);
                continue;
            }
            let line = String::from_utf8_lossy(&self.line);
            let line = line.trim_end_matches('\r');
            if line.starts_with("SSH-") {
                if let Some(sink) = self.sink.take() {
                    let _ = sink.set(line.chars().filter(|c| !c.is_control()).collect());
                }
                self.line = Vec::new();
                return;
            }
            self.line.clear();
            self.lines += 1;
            if self.lines >= Self::MAX_LINES {
                self.sink = None;
                return;
            }
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for SshIdSniffer<S> {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        ready!(Pin::new(&mut this.inner).poll_read(cx, buf))?;
        if this.sink.is_some() {
            this.inspect(&buf.filled()[before..]);
            if this.sink.is_none() {
                this.line = Vec::new();
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for SshIdSniffer<S> {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    #[tokio::test]
    async fn sniffs_client_version() {
        let (mut a, b) = tokio::io::duplex(64);
        let sink = Arc::new(OnceLock::new());
        let mut s = SshIdSniffer::new(b, sink.clone());
        tokio::io::AsyncWriteExt::write_all(&mut a, b"SSH-2.0-Open").await.unwrap();
        let mut buf = [0u8; 64];
        let n = s.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"SSH-2.0-Open");
        assert!(sink.get().is_none());
        tokio::io::AsyncWriteExt::write_all(&mut a, b"SSH_9.6\r\n\0\0binary").await.unwrap();
        let n = s.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"SSH_9.6\r\n\0\0binary");
        assert_eq!(sink.get().unwrap(), "SSH-2.0-OpenSSH_9.6");
    }

    #[tokio::test]
    async fn gives_up_on_garbage() {
        let (mut a, b) = tokio::io::duplex(1024);
        let sink = Arc::new(OnceLock::new());
        let mut s = SshIdSniffer::new(b, sink.clone());
        tokio::io::AsyncWriteExt::write_all(&mut a, &[b'x'; 300]).await.unwrap();
        let mut buf = [0u8; 1024];
        let _ = s.read(&mut buf).await.unwrap();
        assert!(s.sink.is_none());
        assert!(sink.get().is_none());
    }
}
