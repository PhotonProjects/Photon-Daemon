//! Token authenticated downloads/uploads used directly by browsers.
//!
//! The Panel gives the browser a URL whose `token` query parameter is a JWT
//! signed with the node token, so file contents never go through the Panel.
//! A download token is bound to one server and one file or backup, and is
//! single use (`unique_id`).

use std::collections::HashMap;
use std::pin::Pin;
use std::task::{Context, Poll};

use axum::body::Body;
use axum::extract::{Multipart, Query, State};
use axum::http::{HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use futures_util::TryStreamExt;
use serde::Deserialize;
use serde::de::DeserializeOwned;
use tokio::io::{AsyncRead, ReadBuf};

use super::error::ApiResult;
use super::files::join;
use super::{ApiError, AppState};
use crate::config;
use crate::jwt;
use crate::server::backup;

/// Returns true when the (optional) `scope` claim contains `expected`.
///
/// `scope` is a space separated list. A token without the claim passes, for
/// Panels that do not issue scopes; callers that must tell token kinds apart
/// anyway check the shape of the claims (see `UploadToken::grants_upload`).
pub fn has_scope(scope: &Option<String>, expected: &str) -> bool {
    scope.as_deref().is_none_or(|s| s.split(' ').any(|x| x == expected))
}

/// Decodes a token from the `token` query parameter.
fn decode<T: DeserializeOwned>(q: &HashMap<String, String>) -> Result<(jwt::RegisteredClaims, T), ApiError> {
    let token = q.get("token").map(String::as_str).unwrap_or("");
    if token.is_empty() {
        return Err(ApiError::forbidden("A download token must be provided."));
    }
    jwt::decode::<T>(token, config::get().token.as_bytes())
        .map_err(|e| ApiError::forbidden(format!("The provided token is not valid: {e}.")))
}

/// Claims of a backup download token.
#[derive(Deserialize)]
struct BackupToken {
    server_uuid: String,
    backup_uuid: String,
    /// Single use identifier. A token without one can be replayed until it
    /// expires.
    #[serde(default)]
    unique_id: String,
    #[serde(default)]
    scope: Option<String>,
}

/// Claims of a file download token. `file_path` is resolved inside the server
/// sandbox like any other path.
#[derive(Deserialize)]
struct FileToken {
    server_uuid: String,
    file_path: String,
    /// Single use identifier. A token without one can be replayed until it
    /// expires.
    #[serde(default)]
    unique_id: String,
    #[serde(default)]
    scope: Option<String>,
}

/// Claims of an upload token. Unlike download tokens, no `unique_id` is
/// consumed and `iat` is not checked against the boot time: an upload token
/// can be reused until it expires.
#[derive(Deserialize)]
struct UploadToken {
    server_uuid: String,
    #[serde(default)]
    user_uuid: String,
    #[serde(default)]
    scope: Option<String>,
    // Claims of the other token kinds. Unscoped (legacy) tokens are told apart
    // by their shape: a websocket or download token must not grant uploads.
    #[serde(default)]
    permissions: Option<serde::de::IgnoredAny>,
    #[serde(default)]
    file_path: Option<serde::de::IgnoredAny>,
    #[serde(default)]
    backup_uuid: Option<serde::de::IgnoredAny>,
}

impl UploadToken {
    fn grants_upload(&self) -> bool {
        match &self.scope {
            Some(_) => has_scope(&self.scope, "file-upload"),
            None => self.permissions.is_none() && self.file_path.is_none() && self.backup_uuid.is_none(),
        }
    }
}

/// Consumes a single use download token. `HEAD` requests (download managers, link previews
/// probing the size) only check that it is still unused, so that the real download that
/// follows does not fail with "already used".
fn use_token(method: &Method, unique_id: &str, reg: &jwt::RegisteredClaims) -> Result<(), ApiError> {
    if method == Method::HEAD {
        if jwt::unique_id_used(unique_id) {
            return Err(ApiError::forbidden(jwt::JwtError::AlreadyUsed.to_string()));
        }
        return Ok(());
    }
    jwt::consume_unique_id(unique_id, reg.exp).map_err(|e| ApiError::forbidden(e.to_string()))
}

/// Download tokens are single use, but consumed identifiers only live in
/// memory: tokens issued before the daemon booted could be replayed.
fn check_boot(reg: &jwt::RegisteredClaims) -> Result<(), ApiError> {
    if crate::events::issued_before_boot(reg.iat) {
        return Err(ApiError::forbidden("The provided token was issued before the daemon started."));
    }
    Ok(())
}

/// `Content-Disposition: attachment` with an ASCII only file name: quotes,
/// backslashes and anything outside visible ASCII (spaces included) become
/// `_`. Unlike `files::content_disposition`, no `filename*` carries the exact
/// UTF-8 name.
fn attachment(name: &str) -> HeaderValue {
    let ascii: String =
        name.chars().map(|c| if c.is_ascii_graphic() && c != '"' && c != '\\' { c } else { '_' }).collect();
    HeaderValue::from_str(&format!("attachment; filename=\"{ascii}\""))
        .unwrap_or_else(|_| HeaderValue::from_static("attachment"))
}

/// `GET /download/backup?token=`: streams a local backup archive.
///
/// `HEAD` requests are routed here as well (axum runs the `GET` handler and
/// drops the body), so they consume the token too.
pub async fn get_backup(
    State(state): State<AppState>,
    method: Method,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResult<Response> {
    let (reg, t): (_, BackupToken) = decode(&q)?;
    if !has_scope(&t.scope, "backup-download") {
        return Err(ApiError::forbidden("The provided token does not grant access to backups."));
    }
    check_boot(&reg)?;
    // Consumed before any lookup: a request that fails afterwards still uses
    // up the token.
    use_token(&method, &t.unique_id, &reg)?;
    if state.manager.get(&t.server_uuid).is_none() {
        return Err(ApiError::not_found("The requested resource does not exist on this instance."));
    }
    if !backup::valid_uuid(&t.backup_uuid) {
        return Err(ApiError::bad_request("Invalid backup identifier."));
    }
    let path = backup::locate_local(&t.server_uuid, &t.backup_uuid)
        .await
        .ok_or_else(|| ApiError::not_found("The requested backup was not found on this node."))?;
    let file = tokio::fs::File::open(&path)
        .await
        .map_err(|_| ApiError::not_found("The requested backup was not found on this node."))?;
    let size = file.metadata().await.map(|m| m.len()).unwrap_or(0);
    let mut res = Response::new(Body::from_stream(tokio_util::io::ReaderStream::with_capacity(file, 128 * 1024)));
    let h = res.headers_mut();
    h.insert(header::CONTENT_LENGTH, HeaderValue::from(size));
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/octet-stream"));
    h.insert(header::CONTENT_DISPOSITION, attachment(&format!("{}.tar.gz", t.backup_uuid)));
    Ok(res)
}

/// `GET /download/file?token=`: streams a file of a server. Same token rules
/// as `get_backup`, `HEAD` included.
pub async fn get_file(
    State(state): State<AppState>,
    method: Method,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResult<Response> {
    let (reg, t): (_, FileToken) = decode(&q)?;
    if !has_scope(&t.scope, "file-download") {
        return Err(ApiError::forbidden("The provided token does not grant access to files."));
    }
    check_boot(&reg)?;
    use_token(&method, &t.unique_id, &reg)?;
    let s = state
        .manager
        .get(&t.server_uuid)
        .ok_or_else(|| ApiError::not_found("The requested resource does not exist on this instance."))?;
    let (file, stat) = s.filesystem().open_read(&t.file_path).await?;
    let mut res = Response::new(Body::from_stream(tokio_util::io::ReaderStream::with_capacity(file, 128 * 1024)));
    let h = res.headers_mut();
    h.insert(header::CONTENT_LENGTH, HeaderValue::from(stat.size));
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/octet-stream"));
    h.insert(header::CONTENT_DISPOSITION, attachment(&stat.name));
    Ok(res)
}

/// Fails the read that takes the total past `remaining` bytes (the limit is
/// set at construction and counted down). `post_upload` recognises the error
/// by its message.
struct Limited<R> {
    inner: R,
    remaining: u64,
}

impl<R: AsyncRead + Unpin> AsyncRead for Limited<R> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let res = Pin::new(&mut self.inner).poll_read(cx, buf);
        let n = (buf.filled().len() - before) as u64;
        if n > self.remaining {
            return Poll::Ready(Err(std::io::Error::other("file exceeds the maximum upload size")));
        }
        self.remaining -= n;
        res
    }
}

/// `POST /upload/file?token=&directory=`: multipart upload. Every `files` part
/// is written to `directory`; other parts and parts without a file name are
/// skipped. Each file is limited to `api.upload_limit` MiB and the disk quota
/// is checked before each one. Files written before a failure are kept.
pub async fn post_upload(
    State(state): State<AppState>,
    Query(q): Query<HashMap<String, String>>,
    mut multipart: Multipart,
) -> ApiResult<Response> {
    let (reg, t): (_, UploadToken) = decode(&q)?;
    if !t.grants_upload() {
        return Err(ApiError::forbidden("The provided token does not grant upload access."));
    }
    // Upload tokens are reusable until they expire (browsers send one request per file), so a
    // revoked user could keep uploading with a token already issued: honour the revocations
    // recorded by `/api/deauthorize-user` and refuse tokens older than the daemon.
    if crate::events::token_denied(&t.server_uuid, &t.user_uuid, reg.iat) {
        return Err(ApiError::forbidden("The provided token has been revoked."));
    }
    let s = state
        .manager
        .get(&t.server_uuid)
        .ok_or_else(|| ApiError::not_found("The requested resource does not exist on this instance."))?;
    if s.is_suspended() {
        return Err(ApiError::bad_request("The server is suspended."));
    }
    let directory = q.get("directory").cloned().unwrap_or_else(|| "/".into());
    // `upload_limit` is in MiB; 0 means 1 MiB, not unlimited.
    let limit = config::get().api.upload_limit.max(1) * 1024 * 1024;
    let mut count = 0;
    while let Some(field) = multipart.next_field().await.map_err(|e| ApiError::bad_request(e.to_string()))? {
        if field.name() != Some("files") {
            continue;
        }
        let Some(name) = field.file_name().map(|n| n.to_string()).filter(|n| !n.trim().is_empty()) else { continue };
        s.filesystem().has_space_available(true).await?;
        let path = join(&directory, &name);
        let stream = field.map_err(std::io::Error::other);
        let reader = Limited { inner: tokio_util::io::StreamReader::new(stream), remaining: limit };
        // On failure the filesystem already removed what it created; deleting
        // `path` here could destroy a pre-existing file or directory.
        if let Err(e) = s.filesystem().write_file(&path, reader).await {
            return Err(match e {
                crate::filesystem::FsError::Io(io) if io.to_string().contains("maximum upload size") => {
                    ApiError::bad_request(format!(
                        "File {name} is larger than the maximum upload size of {} MiB.",
                        limit / 1024 / 1024
                    ))
                }
                other => other.into(),
            });
        }
        count += 1;
        tracing::debug!(server = %s.uuid(), user = %t.user_uuid, path = %path, "file uploaded");
    }
    if count == 0 {
        return Err(ApiError::bad_request("No files were attached to the request."));
    }
    Ok(StatusCode::NO_CONTENT.into_response())
}

#[cfg(test)]
mod tests {
    use super::{UploadToken, has_scope};

    fn upload(claims: serde_json::Value) -> bool {
        serde_json::from_value::<UploadToken>(claims).unwrap().grants_upload()
    }

    #[test]
    fn upload_tokens() {
        assert!(upload(serde_json::json!({"server_uuid": "s", "user_uuid": "u"})));
        assert!(upload(serde_json::json!({"server_uuid": "s", "scope": "file-upload"})));
        assert!(!upload(serde_json::json!({"server_uuid": "s", "scope": "websocket"})));
        // Legacy unscoped tokens of another kind.
        assert!(!upload(serde_json::json!({"server_uuid": "s", "permissions": ["*"]})));
        assert!(!upload(serde_json::json!({"server_uuid": "s", "file_path": "/a"})));
        assert!(!upload(serde_json::json!({"server_uuid": "s", "backup_uuid": "b"})));
    }

    #[test]
    fn scopes() {
        assert!(has_scope(&None, "file-download"));
        assert!(has_scope(&Some("websocket file-download".into()), "file-download"));
        assert!(!has_scope(&Some("websocket".into()), "file-download"));
    }
}
