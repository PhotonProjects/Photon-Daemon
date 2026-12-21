//! Server endpoints (`/api/servers/{server}/...`).
//!
//! Long operations (power actions, installation, backups, restores, transfers)
//! are validated synchronously, so the Panel receives 4xx errors directly, then
//! run in a spawned task and the handler answers 202. Their outcome reaches the
//! Panel through its remote API and websocket clients through server events.

use std::collections::HashMap;
use std::time::Duration;

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::Deserialize;

use super::error::ApiResult;
use super::{ApiError, AppState, ServerParam};
use crate::environment::docker;
use crate::server::backup::{self, Adapter};
use crate::server::{PowerAction, transfer};

pub async fn get_server(ServerParam(s): ServerParam) -> Response {
    Json(s.api_view()).into_response()
}

/// `DELETE /api/servers/{server}[?keep_backups=true]`. Local backups are only
/// removed when `system.backups.remove_backups_on_server_delete` is set and
/// the Panel did not ask to keep them; they go first, and a failure to remove
/// them aborts the deletion.
pub async fn delete_server(
    State(state): State<AppState>,
    ServerParam(s): ServerParam,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResult<Response> {
    let keep_backups = q.get("keep_backups").is_some_and(|v| matches!(v.as_str(), "1" | "true" | "TRUE" | "True"));
    if crate::config::get().system.backups.remove_backups_on_server_delete && !keep_backups {
        backup::delete_all_local(s.uuid()).await?;
    }
    state.manager.delete(s.uuid()).await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// Output of the last installation script run (`GET /api/servers/{server}/install-logs`).
///
/// Only the part after `OUTPUT_MARKER` is returned; the header written by the
/// daemon (image, script...) stays in the log file on the node.
pub async fn get_install_logs(ServerParam(s): ServerParam) -> ApiResult<Response> {
    let content = tokio::fs::read_to_string(s.install_log_path()).await.map_err(|_| {
        ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "failed to read the log for the installation process.")
    })?;
    let data = match content.split_once(crate::server::install::OUTPUT_MARKER) {
        Some((_, output)) => output.to_string(),
        None => content,
    };
    Ok(Json(serde_json::json!({ "data": data })).into_response())
}

/// Deletes every local backup of a server. Backups stored on S3 are not kept
/// on the node; this route does not touch them.
pub async fn delete_all_backups(ServerParam(s): ServerParam) -> ApiResult<Response> {
    backup::delete_all_local(s.uuid()).await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// Deletes a local backup kept after its server was deleted
/// (`DELETE /api/backups/{server}/{backup}`).
pub async fn delete_kept_backup(Path(params): Path<HashMap<String, String>>) -> ApiResult<Response> {
    let server = params.get("server").map(String::as_str).unwrap_or_default();
    let id = params.get("backup").map(String::as_str).unwrap_or_default();
    // Both values become path components of the backup file: only UUIDs are
    // accepted.
    if !backup::valid_uuid(server) {
        return Err(ApiError::bad_request("The server identifier must be a valid UUID."));
    }
    if !backup::valid_uuid(id) {
        return Err(ApiError::bad_request("The backup identifier must be a valid UUID."));
    }
    if backup::delete_local(server, id).await? {
        Ok(StatusCode::NO_CONTENT.into_response())
    } else {
        Err(ApiError::not_found("The requested backup was not found on this node."))
    }
}

/// `GET /api/servers/{server}/logs?size=`: last console lines from the
/// container log. `size` defaults to 100 and is capped at 100, like Wings.
pub async fn get_logs(ServerParam(s): ServerParam, Query(q): Query<HashMap<String, String>>) -> ApiResult<Response> {
    let size = q.get("size").and_then(|v| v.parse::<u32>().ok()).filter(|v| *v > 0).unwrap_or(100).min(100);
    let lines = docker::container_logs(s.uuid(), size).await?;
    Ok(Json(serde_json::json!({ "data": lines })).into_response())
}

#[derive(Deserialize)]
pub struct PowerRequest {
    action: String,
    /// Seconds to wait for a power action already in progress (1 to 300).
    /// Any other value fails at once when another action holds the lock.
    #[serde(default)]
    wait_seconds: i64,
}

/// `POST /api/servers/{server}/power`. Answers 202 once the request is valid;
/// the action runs in the background and a failure is shown on the console as
/// a daemon message.
pub async fn post_power(ServerParam(s): ServerParam, Json(body): Json<PowerRequest>) -> ApiResult<Response> {
    let action = match body.action.as_str() {
        "start" => PowerAction::Start,
        "stop" => PowerAction::Stop,
        "restart" => PowerAction::Restart,
        "kill" => PowerAction::Kill,
        _ => {
            return Err(ApiError::unprocessable(
                "The power action provided was not valid, should be one of \"stop\", \"start\", \"restart\", \"kill\"",
            ));
        }
    };
    if s.is_suspended() && matches!(action, PowerAction::Start | PowerAction::Restart) {
        return Err(ApiError::bad_request("Cannot start or restart a server that is suspended."));
    }
    if let Some(reason) = s.busy_reason() {
        return Err(ApiError::conflict(reason));
    }
    let wait = (1..=300).contains(&body.wait_seconds).then(|| Duration::from_secs(body.wait_seconds as u64));
    tokio::spawn(async move {
        if let Err(e) = s.handle_power_action(action, wait).await {
            tracing::warn!(server = %s.uuid(), action = action.as_str(), error = %e, "power action failed");
            s.events().daemon_message(e.to_string());
        }
    });
    Ok(StatusCode::ACCEPTED.into_response())
}

#[derive(Deserialize)]
pub struct CommandsRequest {
    #[serde(default)]
    commands: Vec<String>,
}

/// `POST /api/servers/{server}/commands`. A stopped server is answered with
/// 502, the status Wings uses for this case. Commands are sent in order; one
/// that cannot be sent is logged and skipped.
pub async fn post_commands(ServerParam(s): ServerParam, Json(body): Json<CommandsRequest>) -> ApiResult<Response> {
    if !s.state().is_active() {
        return Err(ApiError::new(StatusCode::BAD_GATEWAY, "Cannot send commands to a stopped server instance."));
    }
    for cmd in &body.commands {
        if let Err(e) = s.send_command(cmd).await {
            tracing::warn!(server = %s.uuid(), error = %e, "unable to send command");
        }
    }
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// `POST /api/servers/{server}/install`: runs the installation script in the
/// background. Only a concurrent installation is refused here; the result is
/// reported to the Panel by the installer.
pub async fn post_install(ServerParam(s): ServerParam) -> ApiResult<Response> {
    if s.is_installing() {
        return Err(ApiError::conflict("The server is already being installed."));
    }
    tokio::spawn(async move {
        let _ = s.install(false).await;
    });
    Ok(StatusCode::ACCEPTED.into_response())
}

/// `POST /api/servers/{server}/reinstall`: refused while the server is
/// installing, transferring or restoring a backup.
pub async fn post_reinstall(ServerParam(s): ServerParam) -> ApiResult<Response> {
    if let Some(reason) = s.busy_reason() {
        return Err(ApiError::conflict(reason));
    }
    tokio::spawn(async move {
        let _ = s.install(true).await;
    });
    Ok(StatusCode::ACCEPTED.into_response())
}

/// `POST /api/servers/{server}/sync`: fetches the server configuration from the
/// Panel and applies it, resource limits of a running container included.
pub async fn post_sync(ServerParam(s): ServerParam) -> ApiResult<Response> {
    s.sync().await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

#[derive(Deserialize)]
pub struct DenyRequest {
    /// `jti` claims of the websocket tokens to revoke.
    #[serde(default)]
    jtis: Vec<String>,
}

/// `POST /api/servers/{server}/ws/deny`: revokes websocket tokens, e.g. when a
/// subuser loses access. Sessions using them are closed and the tokens issued
/// up to now are refused afterwards.
pub async fn post_ws_deny(ServerParam(s): ServerParam, Json(body): Json<DenyRequest>) -> Response {
    s.deny_jtis(&body.jtis);
    StatusCode::NO_CONTENT.into_response()
}

#[derive(Deserialize)]
pub struct BackupRequest {
    adapter: Adapter,
    uuid: String,
    /// Ignore patterns sent by the Panel, one per line; the content of
    /// `.photonignore` / `.pteroignore` is appended to them.
    #[serde(default)]
    ignore: String,
}

/// `POST /api/servers/{server}/backup`. The result is reported to the Panel
/// and to websockets (`backup completed:<uuid>`) when the backup ends.
pub async fn post_backup(ServerParam(s): ServerParam, Json(body): Json<BackupRequest>) -> ApiResult<Response> {
    if !backup::valid_uuid(&body.uuid) {
        return Err(ApiError::unprocessable("invalid backup uuid"));
    }
    tokio::spawn(async move {
        let _ = s.backup(body.adapter, body.uuid, body.ignore).await;
    });
    Ok(StatusCode::ACCEPTED.into_response())
}

#[derive(Deserialize)]
pub struct RestoreRequest {
    adapter: Adapter,
    /// Deletes the current files of the server before extracting; otherwise
    /// the backup is merged over them.
    #[serde(default)]
    truncate_directory: bool,
    /// URL of the archive, required with the S3 adapter.
    #[serde(default)]
    download_url: String,
    /// Server the local backup belongs to, when restoring a backup made for
    /// another (possibly deleted) server.
    #[serde(default)]
    source_server: String,
}

/// `POST /api/servers/{server}/backup/{backup}/restore`. The source archive is
/// located before answering, so a missing backup is a 404 rather than a failed
/// restore reported later. The outcome is reported to the Panel.
pub async fn post_restore_backup(
    ServerParam(s): ServerParam,
    Path(params): Path<HashMap<String, String>>,
    Json(body): Json<RestoreRequest>,
) -> ApiResult<Response> {
    let id = params.get("backup").cloned().unwrap_or_default();
    if !backup::valid_uuid(&id) {
        return Err(ApiError::unprocessable("invalid backup uuid"));
    }
    if body.adapter == Adapter::S3 && body.download_url.is_empty() {
        return Err(ApiError::unprocessable(
            "The download_url field is required when the backup adapter is set to S3.",
        ));
    }
    let source = match body.adapter {
        Adapter::Wings => {
            let owner = if body.source_server.is_empty() { s.uuid().to_string() } else { body.source_server };
            if !backup::valid_uuid(&owner) {
                return Err(ApiError::bad_request("The source_server field must be a valid UUID."));
            }
            let path = backup::locate_local(&owner, &id)
                .await
                .ok_or_else(|| ApiError::not_found("The requested backup was not found on this node."))?;
            backup::RestoreSource::Local(path)
        }
        Adapter::S3 => backup::RestoreSource::Remote(body.download_url),
    };
    // Early answer for the Panel; `restore_backup` takes the restoring flag
    // atomically, so a concurrent request passing this check still fails there.
    if s.is_restoring() {
        return Err(ApiError::conflict("A backup is already being restored for this server."));
    }
    tokio::spawn(async move {
        let _ = s.restore_backup(id, body.truncate_directory, source).await;
    });
    Ok(StatusCode::ACCEPTED.into_response())
}

/// `DELETE /api/servers/{server}/backup/{backup}`: deletes a local backup.
pub async fn delete_backup(
    Path(params): Path<HashMap<String, String>>,
    ServerParam(s): ServerParam,
) -> ApiResult<Response> {
    let id = params.get("backup").cloned().unwrap_or_default();
    if !backup::valid_uuid(&id) {
        return Err(ApiError::unprocessable("invalid backup uuid"));
    }
    if backup::delete_local(s.uuid(), &id).await? {
        Ok(StatusCode::NO_CONTENT.into_response())
    } else {
        Err(ApiError::not_found("The requested backup was not found on this server."))
    }
}

/// Server part of a transfer request. Accepted for compatibility with the
/// Panel payload; nothing in it is used.
#[derive(Deserialize)]
pub struct TransferServer {
    #[allow(dead_code)]
    uuid: Option<String>,
    #[allow(dead_code)]
    #[serde(default)]
    start_on_completion: bool,
}

/// Body of `POST /api/servers/{server}/transfer`, sent by the Panel to the
/// source node.
#[derive(Deserialize)]
pub struct TransferRequest {
    /// `POST /api/transfers` endpoint of the destination node.
    url: String,
    /// JWT the Panel signed for the destination node, sent there as the
    /// `Authorization` header of the upload.
    token: String,
    #[allow(dead_code)]
    server: Option<TransferServer>,
}

/// Starts an outgoing transfer: the server is stopped, archived and streamed
/// to the destination node. The URL comes from the authenticated Panel, so it
/// is not subject to the SSRF filtering of remote downloads.
pub async fn post_transfer(
    State(state): State<AppState>,
    ServerParam(s): ServerParam,
    Json(body): Json<TransferRequest>,
) -> ApiResult<Response> {
    if s.is_transferring() || state.manager.transfers.get(s.uuid()).is_some() {
        return Err(ApiError::conflict("A transfer is already in progress for this server."));
    }
    if s.is_installing() || s.is_restoring() {
        return Err(ApiError::conflict(s.busy_reason().unwrap_or("the server is busy")));
    }
    let url = reqwest::Url::parse(&body.url).map_err(|_| ApiError::unprocessable("invalid destination url"))?;
    if url.scheme() != "http" && url.scheme() != "https" {
        return Err(ApiError::unprocessable("invalid destination url"));
    }
    // Panels send the token with or without the `Bearer ` prefix; it is used
    // as a full `Authorization` value.
    let token = if body.token.starts_with("Bearer ") { body.token } else { format!("Bearer {}", body.token) };
    // Registered (atomically) and flagged before answering, so that a concurrent request gets
    // a conflict and no power action starts the server in between.
    let registration = state
        .manager
        .transfers
        .register(s.uuid(), false)
        .map_err(|_| ApiError::conflict("A transfer is already in progress for this server."))?;
    s.set_transferring(true);
    transfer::status(&s, "pending");
    let manager = state.manager.clone();
    tokio::spawn(transfer::run_outgoing(manager, s, registration, body.url, token));
    Ok(StatusCode::ACCEPTED.into_response())
}

/// Cancels an outgoing transfer. Incoming transfers are cancelled through
/// `DELETE /api/transfers/{server}`.
pub async fn delete_transfer(State(state): State<AppState>, ServerParam(s): ServerParam) -> ApiResult<Response> {
    match state.manager.transfers.get(s.uuid()) {
        Some(t) if !t.incoming => {
            transfer::status(&s, "cancelling");
            t.cancel();
            Ok(StatusCode::ACCEPTED.into_response())
        }
        _ => Err(ApiError::conflict("Server is not currently being transferred.")),
    }
}
