//! File manager endpoints (`/api/servers/{server}/files/...`).
//!
//! Paths come from the Panel as given by users. They are not sanitised here:
//! every access goes through the server filesystem, which resolves paths
//! inside the server directory and refuses escapes (`..`, symlinks).

use std::collections::HashMap;
use std::sync::Arc;

use axum::Json;
use axum::body::Body;
use axum::extract::{Path, Query, Request, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use futures_util::TryStreamExt;
use serde::Deserialize;

use super::error::ApiResult;
use super::{ApiError, AppState, ServerParam};
use crate::server::download::DownloadRequest;

/// Joins a root directory and a file name into a server path. `..` components
/// are kept as is; the sandboxed filesystem rejects them.
pub fn join(root: &str, file: &str) -> String {
    let root = root.trim_end_matches('/');
    let file = file.trim_start_matches('/');
    if root.is_empty() { format!("/{file}") } else { format!("{root}/{file}") }
}

/// `Content-Disposition: attachment` with an ASCII fallback in `filename` and
/// the exact name, percent encoded, in `filename*` (RFC 6266).
fn content_disposition(name: &str) -> HeaderValue {
    let ascii: String =
        name.chars().map(|c| if c.is_ascii_graphic() && c != '"' && c != '\\' { c } else { '_' }).collect();
    let encoded = percent_encoding::utf8_percent_encode(name, percent_encoding::NON_ALPHANUMERIC).to_string();
    HeaderValue::from_str(&format!("attachment; filename=\"{ascii}\"; filename*=UTF-8''{encoded}"))
        .unwrap_or_else(|_| HeaderValue::from_static("attachment"))
}

/// `GET .../files/contents?file=[&download]`: streams a file. Without
/// `download` it is served as text for the Panel's editor; `X-Mime-Type`
/// carries the detected type in both cases.
pub async fn get_contents(
    ServerParam(s): ServerParam,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResult<Response> {
    let path = q.get("file").cloned().unwrap_or_default();
    let (file, stat) = s.filesystem().open_read(&path).await?;
    let stream = tokio_util::io::ReaderStream::with_capacity(file, 64 * 1024);
    let mut res = Response::new(Body::from_stream(stream));
    let h = res.headers_mut();
    h.insert(header::CONTENT_LENGTH, HeaderValue::from(stat.size));
    if let Ok(v) = HeaderValue::from_str(&stat.mime) {
        h.insert("x-mime-type", v);
    }
    if q.contains_key("download") {
        h.insert(header::CONTENT_DISPOSITION, content_disposition(&stat.name));
        h.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/octet-stream"));
    } else {
        h.insert(header::CONTENT_TYPE, HeaderValue::from_static("text/plain; charset=utf-8"));
    }
    Ok(res)
}

pub async fn list_directory(
    ServerParam(s): ServerParam,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResult<Response> {
    let dir = q.get("directory").cloned().unwrap_or_else(|| "/".into());
    let entries = s.filesystem().list_directory(&dir).await?;
    Ok(Json(entries).into_response())
}

#[derive(Deserialize)]
pub struct RenameFile {
    from: String,
    to: String,
}

/// Body of `PUT .../files/rename`: `from` and `to` are relative to `root`.
#[derive(Deserialize)]
pub struct RenameRequest {
    #[serde(default)]
    root: String,
    #[serde(default)]
    files: Vec<RenameFile>,
}

/// Applies the renames in order and stops at the first failure; earlier ones
/// are not rolled back.
pub async fn rename(ServerParam(s): ServerParam, Json(body): Json<RenameRequest>) -> ApiResult<Response> {
    if body.files.is_empty() {
        return Err(ApiError::unprocessable("No files to move or rename were provided."));
    }
    for f in &body.files {
        let from = join(&body.root, &f.from);
        let to = join(&body.root, &f.to);
        if from == to {
            continue;
        }
        s.filesystem().rename(&from, &to).await?;
    }
    Ok(StatusCode::NO_CONTENT.into_response())
}

#[derive(Deserialize)]
pub struct CopyRequest {
    /// File to duplicate; the copy is created next to it.
    location: String,
}

pub async fn copy(ServerParam(s): ServerParam, Json(body): Json<CopyRequest>) -> ApiResult<Response> {
    s.filesystem().has_space_available(true).await?;
    s.filesystem().copy(&body.location).await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// `POST .../files/write?file=`: the raw request body becomes the file content.
/// It is streamed to disk; the route has no body size limit, only the disk
/// quota applies.
pub async fn write(
    ServerParam(s): ServerParam,
    Query(q): Query<HashMap<String, String>>,
    req: Request,
) -> ApiResult<Response> {
    let path = q.get("file").cloned().unwrap_or_default();
    if path.trim().is_empty() || path.trim() == "/" {
        return Err(ApiError::unprocessable("A file path must be provided."));
    }
    s.filesystem().has_space_available(true).await?;
    let stream = req.into_body().into_data_stream().map_err(std::io::Error::other);
    let reader = tokio_util::io::StreamReader::new(stream);
    s.filesystem().write_file(&path, reader).await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

#[derive(Deserialize)]
pub struct CreateDirectoryRequest {
    name: String,
    #[serde(default)]
    path: String,
}

pub async fn create_directory(
    ServerParam(s): ServerParam,
    Json(body): Json<CreateDirectoryRequest>,
) -> ApiResult<Response> {
    s.filesystem().create_directory(&body.name, if body.path.is_empty() { "/" } else { &body.path }).await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

#[derive(Deserialize)]
pub struct FilesRequest {
    #[serde(default)]
    root: String,
    #[serde(default)]
    files: Vec<String>,
}

/// Deletes the files in order and stops at the first failure.
pub async fn delete(ServerParam(s): ServerParam, Json(body): Json<FilesRequest>) -> ApiResult<Response> {
    if body.files.is_empty() {
        return Err(ApiError::unprocessable("No files were specified for deletion."));
    }
    for f in &body.files {
        s.filesystem().delete(&join(&body.root, f)).await?;
    }
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// Archives `files` (relative to `root`) into a new `archive-<date>.tar.gz` in
/// `root` and returns its stat, which the Panel adds to the listing.
pub async fn compress(ServerParam(s): ServerParam, Json(body): Json<FilesRequest>) -> ApiResult<Response> {
    if body.files.is_empty() {
        return Err(ApiError::unprocessable("No files were passed through to be compressed."));
    }
    s.filesystem().has_space_available(true).await?;
    let stat = s.filesystem().compress(if body.root.is_empty() { "/" } else { &body.root }, &body.files).await?;
    Ok(Json(stat).into_response())
}

#[derive(Deserialize)]
pub struct DecompressRequest {
    #[serde(default)]
    root: String,
    file: String,
}

pub async fn decompress(ServerParam(s): ServerParam, Json(body): Json<DecompressRequest>) -> ApiResult<Response> {
    s.filesystem().has_space_available(true).await?;
    s.filesystem().decompress(if body.root.is_empty() { "/" } else { &body.root }, &body.file).await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

#[derive(Deserialize)]
pub struct ChmodFile {
    file: String,
    /// Octal string such as `"755"`. Permission bits plus setuid, setgid and
    /// sticky (`0o7777`) are accepted, nothing above.
    mode: String,
}

#[derive(Deserialize)]
pub struct ChmodRequest {
    #[serde(default)]
    root: String,
    #[serde(default)]
    files: Vec<ChmodFile>,
}

pub async fn chmod(ServerParam(s): ServerParam, Json(body): Json<ChmodRequest>) -> ApiResult<Response> {
    if body.files.is_empty() {
        return Err(ApiError::unprocessable("No files to chmod were provided."));
    }
    for f in &body.files {
        let mode = u32::from_str_radix(f.mode.trim(), 8)
            .map_err(|_| ApiError::bad_request(format!("Invalid file mode {:?}.", f.mode)))?;
        if mode > 0o7777 {
            return Err(ApiError::bad_request(format!("Invalid file mode {:?}.", f.mode)));
        }
        s.filesystem().chmod(&join(&body.root, &f.file), mode).await?;
    }
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// Recursive search of files whose name contains `pattern` (or matches a
/// simple `*` glob).
///
/// Case insensitive, at most 100 results and 12 directory levels; `node_modules`
/// and `.git` are not descended into. The `name` of each result is its path
/// relative to the server root, so entries from subdirectories can be located.
pub async fn search(ServerParam(s): ServerParam, Query(q): Query<HashMap<String, String>>) -> ApiResult<Response> {
    let pattern = q.get("pattern").cloned().unwrap_or_default();
    if pattern.trim().len() < 2 {
        return Err(ApiError::unprocessable("The search pattern must contain at least 2 characters."));
    }
    let directory = q.get("directory").cloned().unwrap_or_else(|| "/".into());
    let server = s.clone();
    // The walk is blocking I/O and can visit many directories: keep it off the
    // async workers.
    let found = tokio::task::spawn_blocking(move || search_blocking(&server, &directory, &pattern))
        .await
        .map_err(ApiError::internal)?;
    let mut out = Vec::with_capacity(found.len());
    // Entries that disappeared since the walk are silently left out.
    for path in found {
        if let Ok(mut st) = s.filesystem().stat(&path).await {
            st.name = path.trim_start_matches('/').to_string();
            out.push(st);
        }
    }
    Ok(Json(out).into_response())
}

/// Without `*`, a substring match. With `*`, the pattern is anchored at both
/// ends (`*.jar` matches `server.jar`, not `server.jar.bak`) and each `*`
/// matches any run of characters. Case folding is left to the caller.
fn glob_match(pattern: &str, name: &str) -> bool {
    if !pattern.contains('*') {
        return name.contains(pattern);
    }
    let parts: Vec<&str> = pattern.split('*').collect();
    let mut pos = 0;
    for (i, part) in parts.iter().enumerate() {
        if part.is_empty() {
            continue;
        }
        match name[pos..].find(part) {
            Some(idx) => {
                if i == 0 && idx != 0 {
                    return false;
                }
                pos += idx + part.len();
            }
            None => return false,
        }
    }
    parts.last().map(|l| l.is_empty() || name.ends_with(l)).unwrap_or(true)
}

/// Depth first walk returning absolute server paths (`/dir/name`). Directories
/// that cannot be read are skipped.
fn search_blocking(s: &Arc<crate::server::Server>, directory: &str, pattern: &str) -> Vec<String> {
    const MAX_RESULTS: usize = 100;
    const MAX_DEPTH: usize = 12;
    let pattern = pattern.to_lowercase();
    let mut results = Vec::new();
    let mut stack = vec![(directory.trim_end_matches('/').to_string(), 0usize)];
    while let Some((dir, depth)) = stack.pop() {
        let Ok(entries) = s.filesystem().read_dir_raw(if dir.is_empty() { "/" } else { &dir }) else { continue };
        for (name, meta) in entries {
            let path = format!("{dir}/{name}");
            if glob_match(&pattern, &name.to_lowercase()) {
                results.push(path.clone());
                if results.len() >= MAX_RESULTS {
                    return results;
                }
            }
            if meta.is_dir() && depth < MAX_DEPTH && !matches!(name.as_str(), "node_modules" | ".git") {
                stack.push((path, depth + 1));
            }
        }
    }
    results
}

/// `GET .../files/pull`: remote downloads in progress for this server.
pub async fn list_pulls(State(state): State<AppState>, ServerParam(s): ServerParam) -> Response {
    let downloads: Vec<_> = state.manager.downloads.for_server(s.uuid()).iter().map(|d| d.view()).collect();
    Json(serde_json::json!({ "downloads": downloads })).into_response()
}

/// Body of `POST .../files/pull`.
#[derive(Deserialize)]
pub struct PullRequest {
    /// Destination directory. Panels send it as `directory` or `root`;
    /// `directory` wins when both are set.
    #[serde(default)]
    directory: String,
    #[serde(default)]
    root: String,
    url: String,
    /// Name of the created file. When empty, the name comes from the response
    /// (see `use_header`) or else from the last segment of the URL.
    #[serde(default)]
    file_name: String,
    /// Without `file_name`, takes the name from the `Content-Disposition` of
    /// the response.
    #[serde(default)]
    use_header: bool,
    /// Waits for the download and answers with the file stat instead of
    /// answering 202 with an identifier at once.
    #[serde(default)]
    foreground: bool,
}

/// `POST .../files/pull`: downloads a remote URL into the server. The download
/// manager refuses bad URLs (scheme, literal or allowlisted destinations) and
/// too many concurrent downloads up front, answered here with 400; resolved
/// addresses are filtered again when connecting.
pub async fn pull(
    State(state): State<AppState>,
    ServerParam(s): ServerParam,
    Json(body): Json<PullRequest>,
) -> ApiResult<Response> {
    if crate::config::get().api.disable_remote_download {
        return Err(ApiError::forbidden("Remote downloads are disabled on this node."));
    }
    s.filesystem().has_space_available(true).await?;
    let directory = if body.directory.is_empty() { body.root } else { body.directory };
    let req = DownloadRequest {
        url: body.url,
        directory,
        file_name: (!body.file_name.is_empty()).then_some(body.file_name),
        use_header: body.use_header,
    };
    let (download, fut) =
        state.manager.downloads.start(s.clone(), req).map_err(|e| ApiError::bad_request(e.to_string()))?;
    if body.foreground {
        // Run in a task: a client going away must not abort the write midway.
        let stat = tokio::spawn(fut)
            .await
            .map_err(|e| ApiError::internal(e.to_string()))?
            .map_err(|e| ApiError::bad_request(format!("{e:#}")))?;
        return Ok(Json(stat).into_response());
    }
    // Background download: progress is listed by `list_pulls` and failures are
    // reported on the server console.
    let id = download.id.clone();
    tokio::spawn(async move {
        if let Err(e) = fut.await {
            tracing::warn!(server = %s.uuid(), error = format!("{e:#}"), "remote download failed");
            s.events().daemon_message(format!("Remote download failed: {e:#}"));
        }
    });
    Ok((StatusCode::ACCEPTED, Json(serde_json::json!({ "identifier": id }))).into_response())
}

/// `DELETE .../files/pull/{download}`. Identifiers are global, so the download
/// must also belong to the server of the route.
pub async fn delete_pull(
    State(state): State<AppState>,
    ServerParam(s): ServerParam,
    Path(params): Path<HashMap<String, String>>,
) -> ApiResult<Response> {
    let id = params.get("download").cloned().unwrap_or_default();
    match state.manager.downloads.get(&id) {
        Some(d) if d.server == s.uuid() => {
            d.cancel();
            Ok(StatusCode::NO_CONTENT.into_response())
        }
        _ => Err(ApiError::not_found("The requested download does not exist.")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn joining() {
        assert_eq!(join("/", "a.txt"), "/a.txt");
        assert_eq!(join("/dir/", "/a.txt"), "/dir/a.txt");
        assert_eq!(join("", "a.txt"), "/a.txt");
    }

    #[test]
    fn globbing() {
        assert!(glob_match("*.jar", "server.jar"));
        assert!(!glob_match("*.jar", "server.jar.bak"));
        assert!(glob_match("serv", "my-server.properties"));
        assert!(glob_match("s*.yml", "spigot.yml"));
        assert!(!glob_match("s*.yml", "bukkit.yml"));
    }
}
