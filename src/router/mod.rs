//! HTTP API consumed by the Panel and by browsers (websocket, downloads,
//! uploads).
//!
//! Three authentication schemes coexist:
//! - routes called by the Panel (`/api/...`) require the node token as a bearer
//!   token (`require_token`);
//! - the console websocket, `/download/*` and `/upload/file` are opened by
//!   browsers, which never see the node token: they present a short lived JWT
//!   that the Panel signed with the node token (first websocket message, or
//!   `token` query parameter);
//! - `POST /api/transfers` is called by the source node of a transfer with a
//!   JWT the Panel issued for this node.

mod download;
mod error;
mod files;
mod servers;
mod system;
mod transfer;
mod websocket;

pub use error::ApiError;

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use axum::Router;
use axum::extract::{DefaultBodyLimit, FromRef, FromRequestParts, Path, Request};
use axum::http::request::Parts;
use axum::http::{HeaderValue, Method, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use tokio_util::sync::CancellationToken;
use tower_http::cors::{AllowOrigin, CorsLayer};

use crate::config;
use crate::remote;
use crate::server::{Manager, Server};

/// Shared state of the HTTP handlers.
#[derive(Clone)]
pub struct AppState {
    pub manager: Arc<Manager>,
    pub client: remote::Client,
}

impl FromRef<AppState> for Arc<Manager> {
    fn from_ref(s: &AppState) -> Self {
        s.manager.clone()
    }
}

/// Extracts the `{server}` path parameter and resolves it to a server.
///
/// Unknown servers are answered with the same 404 as Wings: the Panel relies on
/// that status, for instance to complete the deletion of a server that is
/// already gone from the node.
pub struct ServerParam(pub Arc<Server>);

impl FromRequestParts<AppState> for ServerParam {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Self::Rejection> {
        // Decoded as a map because nested routes carry other parameters too
        // (`{backup}`, `{download}`).
        let Path(params): Path<std::collections::HashMap<String, String>> = Path::from_request_parts(parts, state)
            .await
            .map_err(|_| ApiError::not_found("The requested resource does not exist on this instance."))?;
        let uuid = params.get("server").cloned().unwrap_or_default();
        state
            .manager
            .get(&uuid)
            .map(ServerParam)
            .ok_or_else(|| ApiError::not_found("The requested resource does not exist on this instance."))
    }
}

/// Constant time comparison of two byte strings.
///
/// Only the length check returns early: it reveals the length of the secret,
/// not its content.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Requires `Authorization: Bearer <node token>`.
///
/// A missing or malformed header is 401, a wrong token 403. The expected token
/// is read from the configuration on every request, so a token pushed through
/// `POST /api/update` applies at once. An empty configured token refuses every
/// request, so an unconfigured node cannot be driven with an empty bearer.
async fn require_token(req: Request, next: Next) -> Response {
    let header = req.headers().get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).unwrap_or("");
    let Some(token) = header.strip_prefix("Bearer ").or_else(|| header.strip_prefix("bearer ")) else {
        let mut r =
            ApiError::new(StatusCode::UNAUTHORIZED, "Missing or malformed Authorization header.").into_response();
        r.headers_mut().insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
        return r;
    };
    let expected = config::get().token.clone();
    if expected.is_empty() || !constant_time_eq(token.trim().as_bytes(), expected.as_bytes()) {
        return ApiError::new(StatusCode::FORBIDDEN, "You are not authorized to access this endpoint.").into_response();
    }
    next.run(req).await
}

/// Adds a request identifier and common headers to every response.
///
/// The identifier is not passed to handlers: it only ties a response to its
/// debug log line.
async fn common_headers(req: Request, next: Next) -> Response {
    let id = uuid::Uuid::new_v4().to_string();
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let started = std::time::Instant::now();
    let mut res = next.run(req).await;
    let h = res.headers_mut();
    if let Ok(v) = HeaderValue::from_str(&id) {
        h.insert("x-request-id", v);
    }
    h.insert(header::SERVER, HeaderValue::from_static("Photon Daemon"));
    tracing::debug!(%method, path, status = res.status().as_u16(), elapsed_ms = started.elapsed().as_millis() as u64, request_id = %id, "http request");
    res
}

/// Origin (`scheme://host[:port]`) of a URL. Default ports are omitted, as
/// browsers do in the `Origin` header. Unparsable values are returned as given,
/// minus a trailing slash.
pub fn origin_of(url: &str) -> String {
    match reqwest::Url::parse(url) {
        Ok(u) => u.origin().ascii_serialization(),
        Err(_) => url.trim_end_matches('/').to_string(),
    }
}

/// Returns true when a browser `Origin` is allowed (Panel or allowed_origins).
///
/// Comparisons are exact (scheme, host and port); a `*` entry in
/// `allowed_origins` allows every origin.
pub fn origin_allowed(origin: &str) -> bool {
    let cfg = config::get();
    let origin = origin.trim_end_matches('/');
    if !cfg.remote.is_empty() && origin == origin_of(&cfg.remote) {
        return true;
    }
    cfg.allowed_origins.iter().any(|o| o == "*" || o.trim_end_matches('/') == origin)
}

/// CORS policy for browsers calling the daemon directly. Only allowed origins
/// are echoed back (required with credentials); browsers cache a preflight for
/// 2 hours, the maximum Chromium honours.
fn cors() -> CorsLayer {
    let layer = CorsLayer::new()
        .allow_origin(AllowOrigin::predicate(|origin: &HeaderValue, _| {
            origin.to_str().map(origin_allowed).unwrap_or(false)
        }))
        .allow_methods([Method::GET, Method::POST, Method::PATCH, Method::PUT, Method::DELETE, Method::OPTIONS])
        .allow_headers([
            header::ACCEPT,
            header::ACCEPT_ENCODING,
            header::AUTHORIZATION,
            header::CACHE_CONTROL,
            header::CONTENT_TYPE,
            header::CONTENT_LENGTH,
            header::ORIGIN,
            header::HeaderName::from_static("x-real-ip"),
            header::HeaderName::from_static("x-csrf-token"),
        ])
        .allow_credentials(true)
        .max_age(Duration::from_secs(7200));
    if config::get().allow_cors_private_network { layer.allow_private_network(true) } else { layer }
}

/// Builds the application router.
pub fn build(state: AppState) -> Router {
    let server_routes = Router::new()
        .route("/", get(servers::get_server).delete(servers::delete_server))
        .route("/logs", get(servers::get_logs))
        .route("/install-logs", get(servers::get_install_logs))
        .route("/power", post(servers::post_power))
        .route("/commands", post(servers::post_commands))
        .route("/install", post(servers::post_install))
        .route("/reinstall", post(servers::post_reinstall))
        .route("/sync", post(servers::post_sync))
        .route("/ws/deny", post(servers::post_ws_deny))
        .route("/transfer", post(servers::post_transfer).delete(servers::delete_transfer))
        .route("/backup", post(servers::post_backup))
        .route("/backup/{backup}/restore", post(servers::post_restore_backup))
        .route("/backup/{backup}", delete(servers::delete_backup))
        .route("/deleteAllBackups", delete(servers::delete_all_backups))
        .route("/files/contents", get(files::get_contents))
        .route("/files/list-directory", get(files::list_directory))
        .route("/files/rename", put(files::rename))
        .route("/files/copy", post(files::copy))
        .route("/files/write", post(files::write).layer(DefaultBodyLimit::disable()))
        .route("/files/create-directory", post(files::create_directory))
        .route("/files/delete", post(files::delete))
        .route("/files/compress", post(files::compress))
        .route("/files/decompress", post(files::decompress))
        .route("/files/chmod", post(files::chmod))
        .route("/files/search", get(files::search))
        .route("/files/pull", get(files::list_pulls).post(files::pull))
        .route("/files/pull/{download}", delete(files::delete_pull));

    // Routes called by the Panel with the node token. `route_layer` only wraps
    // matched routes, so unknown paths still reach the 404 fallback instead of
    // being answered with 401.
    let protected = Router::new()
        .route("/api/system", get(system::get_system))
        .route("/api/diagnostics", get(system::get_diagnostics))
        .route("/api/backups/{server}/{backup}", delete(servers::delete_kept_backup))
        .route("/api/system/utilization", get(system::get_utilization))
        .route("/api/system/ips", get(system::get_ips))
        .route("/api/system/docker/disk", get(system::get_docker_disk))
        .route("/api/system/docker/image/prune", delete(system::prune_images))
        .route("/api/update", post(system::post_update))
        .route("/api/servers", get(system::list_servers).post(system::create_server))
        .route("/api/deauthorize-user", post(system::post_deauthorize))
        .route("/api/transfers/{server}", delete(transfer::cancel_incoming))
        .nest("/api/servers/{server}", server_routes)
        .route_layer(middleware::from_fn(require_token));

    // The routes below authenticate on their own (JWT in the first websocket
    // message, in the `token` query parameter or in `Authorization`). Request
    // bodies are limited to 8 MiB, except where they are streamed to disk: file
    // writes (disk quota only), uploads (`api.upload_limit` per file) and
    // transfer archives.
    Router::new()
        .route("/", get(|| async { (StatusCode::OK, "Photon Daemon") }))
        .route("/download/backup", get(download::get_backup))
        .route("/download/file", get(download::get_file))
        .route("/upload/file", post(download::post_upload).layer(DefaultBodyLimit::disable()))
        .route("/api/servers/{server}/ws", get(websocket::handler))
        .route("/api/transfers", post(transfer::post_incoming).layer(DefaultBodyLimit::disable()))
        .merge(protected)
        .fallback(|| async { ApiError::not_found("The requested resource does not exist on this instance.") })
        .layer(middleware::from_fn(common_headers))
        .layer(cors())
        .layer(DefaultBodyLimit::max(8 * 1024 * 1024))
        .with_state(state)
}

/// Serves the API until `shutdown` is cancelled.
///
/// The listen address and TLS settings are read once: changing them through
/// `POST /api/update` takes effect after a restart.
pub async fn serve(state: AppState, shutdown: CancellationToken) -> Result<()> {
    let cfg = config::get();
    // `api.host` may be a bare IPv6 address, which only parses once bracketed.
    let addr: SocketAddr = format!("{}:{}", cfg.api.host, cfg.api.port)
        .parse()
        .or_else(|_| format!("[{}]:{}", cfg.api.host, cfg.api.port).parse())
        .with_context(|| format!("invalid api.host / api.port: {}:{}", cfg.api.host, cfg.api.port))?;
    let app = build(state).into_make_service_with_connect_info::<SocketAddr>();

    let handle = axum_server::Handle::new();
    let h = handle.clone();
    // Open connections (downloads, websockets) get 10 seconds to finish, then
    // they are closed.
    tokio::spawn(async move {
        shutdown.cancelled().await;
        h.graceful_shutdown(Some(Duration::from_secs(10)));
    });

    if cfg.api.ssl.enabled {
        let tls = axum_server::tls_rustls::RustlsConfig::from_pem_file(&cfg.api.ssl.cert, &cfg.api.ssl.key)
            .await
            .with_context(|| format!("unable to load TLS certificate {} / {}", cfg.api.ssl.cert, cfg.api.ssl.key))?;
        spawn_certificate_reload(tls.clone(), cfg.api.ssl.cert.clone(), cfg.api.ssl.key.clone());
        tracing::info!(address = %addr, "https server listening");
        axum_server::bind_rustls(addr, tls).handle(handle).serve(app).await.context("https server error")?;
    } else {
        tracing::info!(address = %addr, "http server listening");
        axum_server::bind(addr).handle(handle).serve(app).await.context("http server error")?;
    }
    Ok(())
}

/// Reloads the TLS certificate when the files change (e.g. certbot renewal).
///
/// The modification times of both files are polled every hour, so a renewed
/// certificate (certbot or `--auto-tls`) is served within an hour. A failed
/// reload is retried at the next check. The task is detached and ends with the
/// runtime.
fn spawn_certificate_reload(tls: axum_server::tls_rustls::RustlsConfig, cert: String, key: String) {
    tokio::spawn(async move {
        let mtime = |p: &str| std::fs::metadata(p).and_then(|m| m.modified()).ok();
        let mut last = (mtime(&cert), mtime(&key));
        let mut tick = tokio::time::interval(Duration::from_secs(3600));
        tick.tick().await;
        loop {
            tick.tick().await;
            let now = (mtime(&cert), mtime(&key));
            if now != last {
                // On failure (e.g. the key was replaced but not the certificate yet), `last` is
                // kept so that the next check tries again.
                match tls.reload_from_pem_file(&cert, &key).await {
                    Ok(()) => {
                        tracing::info!("reloaded TLS certificate");
                        last = now;
                    }
                    Err(e) => tracing::warn!(error = %e, "unable to reload TLS certificate, retrying in an hour"),
                }
            }
        }
    });
}

/// IP of the client, honouring `X-Forwarded-For` from trusted proxies.
/// Empty when the peer address is unknown.
pub fn client_ip(headers: &axum::http::HeaderMap, peer: Option<SocketAddr>) -> String {
    let Some(peer_ip) = peer.map(|p| p.ip()) else { return String::new() };
    let cfg = config::get();
    resolve_client_ip(headers, peer_ip, &cfg.api.trusted_proxies).to_string()
}

/// `proxies` entries are CIDRs or single addresses; invalid entries never
/// match.
fn is_trusted(ip: &IpAddr, proxies: &[String]) -> bool {
    proxies.iter().any(|t| {
        t.parse::<ipnet::IpNet>().map(|n| n.contains(ip)).unwrap_or(false)
            || t.parse::<IpAddr>().map(|a| a == *ip).unwrap_or(false)
    })
}

/// Accepts a bare address or `address:port` (`[v6]:port`): some proxies append
/// the client port.
fn parse_ip(s: &str) -> Option<IpAddr> {
    let s = s.trim();
    s.parse::<IpAddr>().ok().or_else(|| s.parse::<SocketAddr>().ok().map(|a| a.ip()))
}

/// Every proxy appends the address it received the request from to
/// `X-Forwarded-For`, so only the entries added by trusted proxies can be
/// believed: the client is the rightmost address that is not a trusted proxy
/// (anything on its left may be forged by the client itself).
fn resolve_client_ip(headers: &axum::http::HeaderMap, peer: IpAddr, proxies: &[String]) -> IpAddr {
    if !is_trusted(&peer, proxies) {
        return peer;
    }
    let forwarded: Vec<&str> =
        headers.get_all("x-forwarded-for").iter().filter_map(|v| v.to_str().ok()).flat_map(|v| v.split(',')).collect();
    if !forwarded.is_empty() {
        // When every hop is trusted, the leftmost one is the client. An
        // unparsable entry stops the walk at the last address that parsed.
        let mut client = peer;
        for entry in forwarded.iter().rev() {
            let Some(ip) = parse_ip(entry) else { break };
            client = ip;
            if !is_trusted(&ip, proxies) {
                break;
            }
        }
        return client;
    }
    // Without `X-Forwarded-For`, a trusted proxy may pass the client address in
    // `X-Real-IP` instead.
    headers.get("x-real-ip").and_then(|v| v.to_str().ok()).and_then(parse_ip).unwrap_or(peer)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderMap;

    fn resolve(xff: &[&str], peer: &str) -> String {
        let mut h = HeaderMap::new();
        for v in xff {
            h.append("x-forwarded-for", v.parse().unwrap());
        }
        let proxies = vec!["10.0.0.0/8".to_string(), "192.168.1.1".to_string()];
        resolve_client_ip(&h, peer.parse().unwrap(), &proxies).to_string()
    }

    #[test]
    fn forwarded_for() {
        // Untrusted peers cannot set the client address.
        assert_eq!(resolve(&["1.1.1.1"], "8.8.8.8"), "8.8.8.8");
        assert_eq!(resolve(&["1.1.1.1"], "10.0.0.2"), "1.1.1.1");
        // A forged leftmost entry is ignored.
        assert_eq!(resolve(&["6.6.6.6, 1.1.1.1"], "10.0.0.2"), "1.1.1.1");
        assert_eq!(resolve(&["6.6.6.6", "1.1.1.1, 10.0.0.3"], "192.168.1.1"), "1.1.1.1");
        // Only trusted hops: the leftmost one.
        assert_eq!(resolve(&["10.0.0.4, 10.0.0.3"], "10.0.0.2"), "10.0.0.4");
        // Garbage stops the walk at the last trusted hop.
        assert_eq!(resolve(&["1.1.1.1, nope, 10.0.0.3"], "10.0.0.2"), "10.0.0.3");
        assert_eq!(resolve(&[], "10.0.0.2"), "10.0.0.2");
        assert_eq!(resolve(&["[2001:db8::1]:443"], "10.0.0.2"), "2001:db8::1");
    }
}
