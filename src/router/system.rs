//! Node level endpoints (`/api/system...`, `/api/servers`, `/api/update`,
//! `/api/deauthorize-user`), all called by the Panel with the node token.

use std::collections::HashMap;

use axum::Json;
use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::Deserialize;

use super::error::ApiResult;
use super::{ApiError, AppState};
use crate::config::{self, Config};
use crate::environment::docker;
use crate::events;
use crate::system;

/// `GET /api/system`: daemon version, architecture, CPU count and kernel;
/// `?v=2` returns the detailed form, Docker information included.
pub async fn get_system(Query(q): Query<HashMap<String, String>>) -> Response {
    if q.get("v").map(|v| v == "2").unwrap_or(false) {
        return Json(system::detailed().await).into_response();
    }
    Json(system::information()).into_response()
}

/// Diagnostics report (`GET /api/diagnostics`), same content as the
/// `photon-daemon diagnostics` command.
///
/// Query flags: `include_endpoints` (default false), `include_logs` (default
/// true) and `log_lines` (200 by default, clamped to 1..=500).
pub async fn get_diagnostics(Query(q): Query<HashMap<String, String>>) -> Response {
    let flag =
        |k: &str, default: bool| q.get(k).map_or(default, |v| matches!(v.as_str(), "1" | "true" | "TRUE" | "True"));
    let opts = crate::cli::diagnostics::ReportOptions {
        include_endpoints: flag("include_endpoints", false),
        include_logs: flag("include_logs", true),
        log_lines: q.get("log_lines").and_then(|v| v.parse().ok()).unwrap_or(200).clamp(1, 500),
    };
    let cfg = config::get();
    let report = crate::cli::diagnostics::report(&cfg, &config::path(), &opts).await;
    ([(axum::http::header::CONTENT_TYPE, "text/plain; charset=utf-8")], report).into_response()
}

/// `GET /api/system/utilization`: host CPU, memory and disk usage. Takes about
/// 250 ms, the CPU sampling window.
pub async fn get_utilization() -> Response {
    Json(system::utilization().await).into_response()
}

/// `GET /api/system/ips`: addresses configured on the host, loopback and
/// link-local excluded.
pub async fn get_ips() -> Response {
    Json(serde_json::json!({ "ip_addresses": system::ip_addresses() })).into_response()
}

/// `GET /api/system/docker/disk`: Docker disk usage, sizes in bytes.
pub async fn get_docker_disk() -> ApiResult<Response> {
    let d = docker::client();
    // Docker >= 29 (API 1.52) returns aggregated usage; older engines return
    // per-object lists that the current bollard models no longer parse, so we
    // fall back to listing images and containers.
    let df = d.df(None::<bollard::query_parameters::DataUsageOptions>).await.ok();
    if let Some(images) = df.as_ref().and_then(|df| df.image_usage.as_ref()) {
        let df = df.as_ref().unwrap();
        return Ok(Json(serde_json::json!({
            "images_total": images.total_count.unwrap_or(0),
            "images_active": images.active_count.unwrap_or(0),
            "images_size": images.total_size.unwrap_or(0),
            "containers_size": df.container_usage.as_ref().and_then(|c| c.total_size).unwrap_or(0),
            "build_cache_size": df.build_cache_usage.as_ref().and_then(|b| b.total_size).unwrap_or(0),
        }))
        .into_response());
    }
    let images = d
        .list_images(Some(bollard::query_parameters::ListImagesOptions { all: false, ..Default::default() }))
        .await
        .map_err(ApiError::internal)?;
    let containers = d
        .list_containers(Some(bollard::query_parameters::ListContainersOptions {
            all: true,
            size: true,
            ..Default::default()
        }))
        .await
        .map_err(ApiError::internal)?;
    Ok(Json(serde_json::json!({
        "images_total": images.len(),
        "images_active": images.iter().filter(|x| x.containers > 0).count(),
        "images_size": images.iter().map(|x| x.size).sum::<i64>(),
        "containers_size": containers.iter().filter_map(|x| x.size_rw).sum::<i64>(),
        "build_cache_size": 0,
    }))
    .into_response())
}

/// `DELETE /api/system/docker/image/prune`. The `dangling=false` filter removes
/// every image no container uses, not only untagged ones (like
/// `docker image prune -a`).
pub async fn prune_images() -> ApiResult<Response> {
    let mut filters = HashMap::new();
    filters.insert("dangling".to_string(), vec!["false".to_string()]);
    let res = docker::client()
        .prune_images(Some(bollard::query_parameters::PruneImagesOptions { filters: Some(filters) }))
        .await
        .map_err(ApiError::internal)?;
    Ok(Json(serde_json::json!({
        "images_deleted": res.images_deleted.map(|d| d.len()).unwrap_or(0),
        "space_reclaimed": res.space_reclaimed.unwrap_or(0),
    }))
    .into_response())
}

/// Recursively merges `patch` into `base`. Objects are merged key by key; any
/// other value, arrays included, replaces the existing one.
fn merge(base: &mut serde_json::Value, patch: serde_json::Value) {
    match (base, patch) {
        (serde_json::Value::Object(b), serde_json::Value::Object(p)) => {
            for (k, v) in p {
                merge(b.entry(k).or_insert(serde_json::Value::Null), v);
            }
        }
        (b, p) => *b = p,
    }
}

/// Configuration pushed by the Panel.
///
/// The body may be partial: it is merged over the current configuration, then
/// validated, saved and applied in memory. Settings that are only read at boot
/// (listen addresses, TLS, runtime size...) take effect after a restart. The
/// answer is `{"applied": false}` when `ignore_panel_config_updates` is set.
pub async fn post_update(Json(body): Json<serde_json::Value>) -> ApiResult<Response> {
    let current = config::get();
    if current.ignore_panel_config_updates {
        return Ok(Json(serde_json::json!({ "applied": false })).into_response());
    }
    let mut merged = serde_json::to_value(&*current).map_err(ApiError::internal)?;
    merge(&mut merged, body);
    let mut next: Config =
        serde_json::from_value(merged).map_err(|e| ApiError::unprocessable(format!("invalid configuration: {e}")))?;
    // Keep locally configured certificates: the Panel only knows the default
    // Let's Encrypt locations.
    if current.api.ssl.enabled && next.api.ssl.enabled {
        next.api.ssl.cert = current.api.ssl.cert.clone();
        next.api.ssl.key = current.api.ssl.key.clone();
    }
    // Values discovered at boot must not be reset by the Panel.
    next.system.user.uid = current.system.user.uid;
    next.system.user.gid = current.system.user.gid;
    if next.system.timezone.is_empty() {
        next.system.timezone = current.system.timezone.clone();
    }
    next.normalize();
    next.validate().map_err(|e| ApiError::unprocessable(e.to_string()))?;
    next.save(&config::path()).map_err(ApiError::internal)?;
    config::set(next);
    tracing::info!("configuration updated by the panel");
    Ok(Json(serde_json::json!({ "applied": true })).into_response())
}

/// `GET /api/servers`: state and usage of every server on the node.
pub async fn list_servers(State(state): State<AppState>) -> Response {
    let views: Vec<_> = state.manager.all().iter().map(|s| s.api_view()).collect();
    Json(views).into_response()
}

#[derive(Deserialize)]
pub struct CreateServer {
    uuid: String,
    /// Starts the server once its installation succeeds.
    #[serde(default)]
    start_on_completion: bool,
}

/// `POST /api/servers`: fetches the server definition from the Panel, creates
/// its data directory, then installs it in the background (the installer
/// reports the result to the Panel).
pub async fn create_server(State(state): State<AppState>, Json(body): Json<CreateServer>) -> ApiResult<Response> {
    if uuid::Uuid::parse_str(&body.uuid).is_err() {
        return Err(ApiError::unprocessable("invalid server uuid"));
    }
    if state.manager.get(&body.uuid).is_some() {
        return Err(ApiError::conflict("A server with this uuid already exists on this node."));
    }
    let server = state.manager.add_from_panel(&body.uuid).await?;
    server.filesystem().ensure_root().await?;
    tracing::info!(server = %body.uuid, "server created, starting installation");
    tokio::spawn(async move {
        match server.install(false).await {
            Ok(()) if body.start_on_completion => {
                if let Err(e) = server
                    .handle_power_action(crate::server::PowerAction::Start, Some(std::time::Duration::from_secs(30)))
                    .await
                {
                    tracing::error!(server = %server.uuid(), error = %e, "unable to start server after installation");
                }
            }
            Ok(()) => {}
            Err(e) => {
                tracing::warn!(server = %server.uuid(), error = format!("{e:#}"), "installation of new server failed")
            }
        }
    });
    Ok(StatusCode::ACCEPTED.into_response())
}

#[derive(Deserialize)]
pub struct Deauthorize {
    /// UUID of the user.
    user: String,
    /// Servers the revocation applies to; empty means every server.
    #[serde(default)]
    servers: Vec<String>,
}

/// `POST /api/deauthorize-user`: closes the user's websocket and SFTP sessions
/// and refuses the websocket tokens already issued to them.
pub async fn post_deauthorize(Json(body): Json<Deauthorize>) -> Response {
    tracing::debug!(user = %body.user, servers = body.servers.len(), "revoking user sessions");
    events::revoke(events::Revocation { user: Some(body.user), servers: body.servers, jtis: vec![] });
    StatusCode::NO_CONTENT.into_response()
}

#[cfg(test)]
mod tests {
    use super::merge;

    #[test]
    fn merging() {
        let mut a = serde_json::json!({ "api": { "port": 8080, "host": "0.0.0.0" }, "debug": false });
        merge(&mut a, serde_json::json!({ "api": { "port": 9090 }, "debug": true }));
        assert_eq!(a, serde_json::json!({ "api": { "port": 9090, "host": "0.0.0.0" }, "debug": true }));
    }
}
