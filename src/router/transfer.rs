//! Incoming server transfers (destination node side).
//!
//! The source node posts a multipart body to `POST /api/transfers`: `archive`
//! (tar.gz of the server files, extracted while it is received) and `checksum`
//! (hex SHA-256 of the archive; `checksum_archive` is accepted too). The
//! `Authorization` header holds a JWT the Panel signed with this node's token;
//! its `sub` claim is the server UUID. No intermediate file is written.

use std::collections::HashMap;
use std::sync::Arc;

use axum::extract::{Multipart, Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use bytes::Bytes;
use serde::Deserialize;
use sha2::{Digest, Sha256};

use super::error::ApiResult;
use super::{ApiError, AppState};
use crate::config;
use crate::filesystem::archive;
use crate::jwt;
use crate::server::{Server, transfer};
use crate::streams::ChannelReader;

/// Claims of a transfer token besides the registered ones (the server UUID is
/// `sub`).
#[derive(Deserialize)]
struct TransferClaims {
    #[serde(default)]
    scope: Option<String>,
}

/// `POST /api/transfers`. Once the token is accepted, the answer only comes
/// after the whole archive is received and verified: 200 on success, 400 with
/// the reason on failure. The source node treats any other answer than a
/// success as a failed transfer.
pub async fn post_incoming(
    State(state): State<AppState>,
    headers: HeaderMap,
    multipart: Multipart,
) -> ApiResult<Response> {
    let auth = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).unwrap_or("");
    let Some(token) = auth.strip_prefix("Bearer ") else {
        return Err(ApiError::new(StatusCode::UNAUTHORIZED, "Missing or malformed Authorization header."));
    };
    let (reg, claims): (_, TransferClaims) = jwt::decode(token, config::get().token.as_bytes())
        .map_err(|e| ApiError::forbidden(format!("Invalid transfer token: {e}.")))?;
    if !super::download::has_scope(&claims.scope, "transfer") {
        return Err(ApiError::forbidden("The provided token does not grant transfer access."));
    }
    if crate::events::issued_before_boot(reg.iat) {
        return Err(ApiError::forbidden("The provided token was issued before this node started."));
    }
    let uuid = reg.sub.unwrap_or_default();
    if uuid::Uuid::parse_str(&uuid).is_err() {
        return Err(ApiError::bad_request("The transfer token has an invalid subject."));
    }
    if state.manager.get(&uuid).is_some() {
        return Err(ApiError::conflict("A server with this uuid already exists on this node."));
    }
    let t = state.manager.transfers.register(&uuid, true).map_err(|e| ApiError::conflict(e.to_string()))?;
    tracing::info!(server = %uuid, "receiving incoming server transfer");

    // Processed in a task so that the cleanup below also runs when the source
    // node goes away (axum drops the handler future on disconnect).
    let cancel = t.token().clone();
    tokio::spawn(async move { finish(&state, &uuid, receive(&state, &uuid, multipart, cancel).await).await })
        .await
        .map_err(ApiError::internal)?
}

/// Unregisters the transfer and reports the outcome to the Panel. Success is
/// reported by this side only (the source node only reports failures). On
/// failure the partially received server is deleted from this node.
async fn finish(state: &AppState, uuid: &str, result: anyhow::Result<Arc<Server>>) -> ApiResult<Response> {
    let uuid = uuid.to_string();
    state.manager.transfers.remove(&uuid);
    match result {
        Ok(server) => {
            server.set_transferring(false);
            if let Err(e) = state.client.set_transfer_status(&uuid, true).await {
                tracing::error!(server = %uuid, error = %e, "unable to notify the panel of the transfer success");
            }
            transfer::status(&server, "completed");
            tracing::info!(server = %uuid, "incoming transfer completed");
            Ok(StatusCode::OK.into_response())
        }
        Err(e) => {
            tracing::error!(server = %uuid, error = format!("{e:#}"), "incoming transfer failed");
            if let Err(err) = state.client.set_transfer_status(&uuid, false).await {
                tracing::error!(server = %uuid, error = %err, "unable to notify the panel of the transfer failure");
            }
            if let Err(err) = state.manager.delete(&uuid).await {
                tracing::warn!(server = %uuid, error = %err, "unable to clean up failed transfer");
            }
            Err(ApiError::bad_request(format!("transfer failed: {e:#}")))
        }
    }
}

/// Creates the server from its Panel definition, then extracts the archive
/// while hashing it. The checksum part may come before or after the archive;
/// both are compared once the body ends. Cancellation is checked between
/// archive chunks.
async fn receive(
    state: &AppState,
    uuid: &str,
    mut multipart: Multipart,
    cancel: tokio_util::sync::CancellationToken,
) -> anyhow::Result<Arc<Server>> {
    let server = state.manager.add_from_panel(uuid).await?;
    server.set_transferring(true);
    transfer::status(&server, "processing");
    server.filesystem().ensure_root().await?;

    let mut computed: Option<String> = None;
    let mut expected: Option<String> = None;
    while let Some(mut field) = multipart.next_field().await? {
        match field.name().unwrap_or_default() {
            "archive" => {
                // Bounded channel: reading the upload is paced by the
                // extraction, which runs on the blocking pool.
                let (tx, rx) = tokio::sync::mpsc::channel::<Bytes>(32);
                let s = server.clone();
                let extract = tokio::task::spawn_blocking(move || {
                    archive::extract_tar_gz(s.filesystem(), "/", ChannelReader::new(rx))
                });
                let mut extract = Some(extract);
                let mut tx = Some(tx);
                let mut hasher = Sha256::new();
                let mut received: u64 = 0;
                let read: anyhow::Result<()> = async {
                    loop {
                        let chunk = tokio::select! {
                            c = field.chunk() => c?,
                            _ = cancel.cancelled() => anyhow::bail!("transfer cancelled"),
                        };
                        let Some(chunk) = chunk else { break };
                        hasher.update(&chunk);
                        received += chunk.len() as u64;
                        if let Some(sink) = &tx
                            && sink.send(chunk).await.is_err()
                        {
                            // The extractor stopped reading: fail now if it failed,
                            // otherwise the archive ended before the upload did and
                            // the trailing bytes still count in the checksum.
                            tx = None;
                            if let Some(handle) = extract.take() {
                                handle.await??;
                            }
                        }
                    }
                    Ok(())
                }
                .await;
                // Closing the channel signals the end of the archive to the
                // extractor (or makes it fail after an error). It is waited for
                // in every case: after a failure the server files are deleted,
                // which must not race with the extraction.
                drop(tx);
                let extracted = match extract.take() {
                    Some(handle) => Some(handle.await),
                    None => None,
                };
                read?;
                if let Some(result) = extracted {
                    result??;
                }
                computed = Some(hex::encode(hasher.finalize()));
                tracing::debug!(server = %uuid, bytes = received, "transfer archive received");
            }
            "checksum" | "checksum_archive" => {
                expected = Some(field.text().await?.trim().to_lowercase());
            }
            other => {
                tracing::debug!(server = %uuid, field = other, "ignoring unknown transfer field");
                while field.chunk().await?.is_some() {}
            }
        }
    }
    match (computed, expected) {
        (Some(c), Some(e)) if c == e => {}
        (Some(_), Some(_)) => anyhow::bail!("archive checksum mismatch"),
        (None, _) => anyhow::bail!("no archive was received"),
        (_, None) => anyhow::bail!("no archive checksum was received"),
    }
    // Archive entries carry the owner ids of the source node.
    if let Err(e) = server.filesystem().chown_recursive("/").await {
        tracing::warn!(server = %uuid, error = %e, "unable to fix file ownership after transfer");
    }
    // Refreshes the cached disk usage of the new server.
    let _ = server.filesystem().disk_usage(false).await;
    Ok(server)
}

/// `DELETE /api/transfers/{server}` (node token): cancels an incoming transfer.
/// The receive loop stops at its next chunk and the request fails.
pub async fn cancel_incoming(
    State(state): State<AppState>,
    Path(params): Path<HashMap<String, String>>,
) -> ApiResult<Response> {
    let uuid = params.get("server").cloned().unwrap_or_default();
    match state.manager.transfers.get(&uuid) {
        Some(t) if t.incoming => {
            t.cancel();
            Ok(StatusCode::ACCEPTED.into_response())
        }
        _ => Err(ApiError::conflict("Server is not currently being transferred.")),
    }
}
