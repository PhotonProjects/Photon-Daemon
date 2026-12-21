//! Server endpoints (`/api/servers/{server}/...`).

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

/// Deletes every local backup of a server.
pub async fn delete_all_backups(ServerParam(s): ServerParam) -> ApiResult<Response> {
    backup::delete_all_local(s.uuid()).await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// Deletes a local backup kept after its server was deleted
/// (`DELETE /api/backups/{server}/{backup}`).
pub async fn delete_kept_backup(Path(params): Path<HashMap<String, String>>) -> ApiResult<Response> {
    let server = params.get("server").map(String::as_str).unwrap_or_default();
    let id = params.get("backup").map(String::as_str).unwrap_or_default();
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

pub async fn get_logs(ServerParam(s): ServerParam, Query(q): Query<HashMap<String, String>>) -> ApiResult<Response> {
    let size = q.get("size").and_then(|v| v.parse::<u32>().ok()).filter(|v| *v > 0).unwrap_or(100).min(100);
    let lines = docker::container_logs(s.uuid(), size).await?;
    Ok(Json(serde_json::json!({ "data": lines })).into_response())
}

#[derive(Deserialize)]
pub struct PowerRequest {
    action: String,
    #[serde(default)]
    wait_seconds: i64,
}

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

pub async fn post_install(ServerParam(s): ServerParam) -> ApiResult<Response> {
    if s.is_installing() {
        return Err(ApiError::conflict("The server is already being installed."));
    }
    tokio::spawn(async move {
        let _ = s.install(false).await;
    });
    Ok(StatusCode::ACCEPTED.into_response())
}

pub async fn post_reinstall(ServerParam(s): ServerParam) -> ApiResult<Response> {
    if let Some(reason) = s.busy_reason() {
        return Err(ApiError::conflict(reason));
    }
    tokio::spawn(async move {
        let _ = s.install(true).await;
    });
    Ok(StatusCode::ACCEPTED.into_response())
}

pub async fn post_sync(ServerParam(s): ServerParam) -> ApiResult<Response> {
    s.sync().await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

#[derive(Deserialize)]
pub struct DenyRequest {
    #[serde(default)]
    jtis: Vec<String>,
}

pub async fn post_ws_deny(ServerParam(s): ServerParam, Json(body): Json<DenyRequest>) -> Response {
    s.deny_jtis(&body.jtis);
    StatusCode::NO_CONTENT.into_response()
}

#[derive(Deserialize)]
pub struct BackupRequest {
    adapter: Adapter,
    uuid: String,
    #[serde(default)]
    ignore: String,
}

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
    #[serde(default)]
    truncate_directory: bool,
    #[serde(default)]
    download_url: String,
    /// Server the local backup belongs to, when restoring a backup made for
    /// another (possibly deleted) server.
    #[serde(default)]
    source_server: String,
}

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
    if s.is_restoring() {
        return Err(ApiError::conflict("A backup is already being restored for this server."));
    }
    tokio::spawn(async move {
        let _ = s.restore_backup(id, body.truncate_directory, source).await;
    });
    Ok(StatusCode::ACCEPTED.into_response())
}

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

#[derive(Deserialize)]
pub struct TransferServer {
    #[allow(dead_code)]
    uuid: Option<String>,
    #[allow(dead_code)]
    #[serde(default)]
    start_on_completion: bool,
}

#[derive(Deserialize)]
pub struct TransferRequest {
    url: String,
    token: String,
    #[allow(dead_code)]
    server: Option<TransferServer>,
}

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
    let token = if body.token.starts_with("Bearer ") { body.token } else { format!("Bearer {}", body.token) };
    transfer::status(&s, "pending");
    let manager = state.manager.clone();
    tokio::spawn(transfer::run_outgoing(manager, s, body.url, token));
    Ok(StatusCode::ACCEPTED.into_response())
}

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
