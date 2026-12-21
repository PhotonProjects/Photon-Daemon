//! HTTP client used to talk to the Panel (`/api/remote/*`).

mod types;

pub use types::*;

use std::sync::OnceLock;
use std::time::Duration;

use anyhow::{Context, Result};
use reqwest::{Method, StatusCode};
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::config;

static INSECURE: OnceLock<bool> = OnceLock::new();

/// Must be called once at startup when `--ignore-certificate-errors` is set.
pub fn set_insecure(v: bool) {
    let _ = INSECURE.set(v);
}

pub fn insecure() -> bool {
    INSECURE.get().copied().unwrap_or(false)
}

/// Builds a generic HTTP client honouring the TLS settings of the daemon.
pub fn http_client(timeout: Option<Duration>) -> Result<reqwest::Client> {
    let mut b = reqwest::Client::builder()
        .user_agent(format!("Photon Daemon/v{} (id:{})", crate::VERSION, config::get().token_id))
        .connect_timeout(Duration::from_secs(15))
        .pool_idle_timeout(Duration::from_secs(60))
        .pool_max_idle_per_host(4);
    if let Some(t) = timeout {
        b = b.timeout(t);
    }
    if insecure() {
        b = b.danger_accept_invalid_certs(true);
    }
    b.build().context("unable to build HTTP client")
}

/// Error returned by the Panel.
#[derive(Debug, thiserror::Error)]
pub enum RemoteError {
    #[error("panel responded with HTTP {status}: {detail}")]
    Http { status: StatusCode, code: String, detail: String },
    #[error("unable to reach the panel: {0}")]
    Transport(#[from] reqwest::Error),
    #[error("invalid response from the panel: {0}")]
    Decode(String),
}

impl RemoteError {
    pub fn status(&self) -> Option<StatusCode> {
        match self {
            RemoteError::Http { status, .. } => Some(*status),
            RemoteError::Transport(e) => e.status(),
            _ => None,
        }
    }

    pub fn is_not_found(&self) -> bool {
        self.status() == Some(StatusCode::NOT_FOUND)
    }
}

/// Client for the Panel remote API.
///
/// Authentication data and the base URL are read from the global
/// configuration on every request so that `POST /api/update` takes effect
/// immediately.
#[derive(Clone)]
pub struct Client {
    http: reqwest::Client,
    retries: u32,
}

impl Client {
    pub fn new() -> Result<Self> {
        let timeout = config::get().remote_query.timeout.max(5);
        Ok(Self { http: http_client(Some(Duration::from_secs(timeout)))?, retries: 3 })
    }

    pub fn http(&self) -> &reqwest::Client {
        &self.http
    }

    fn url(path: &str) -> String {
        format!("{}/api/remote{}", config::get().remote, path)
    }

    async fn send<B: Serialize + ?Sized>(
        &self,
        method: Method,
        path: &str,
        query: &[(&str, String)],
        body: Option<&B>,
    ) -> Result<reqwest::Response, RemoteError> {
        let url = Self::url(path);
        let mut attempt = 0u32;
        loop {
            attempt += 1;
            let cfg = config::get();
            let mut req = self
                .http
                .request(method.clone(), &url)
                .header(reqwest::header::AUTHORIZATION, cfg.panel_authorization())
                .header(reqwest::header::ACCEPT, "application/vnd.photon.v1+json, application/json");
            if !query.is_empty() {
                req = req.query(query);
            }
            if let Some(b) = body {
                req = req.json(b);
            }
            let started = std::time::Instant::now();
            let res = req.send().await;
            match res {
                Ok(r) if r.status().is_success() => {
                    tracing::debug!(method = %method, url = %url, status = r.status().as_u16(), elapsed_ms = started.elapsed().as_millis() as u64, "panel request");
                    return Ok(r);
                }
                Ok(r) => {
                    let status = r.status();
                    let retryable = status.is_server_error() || status == StatusCode::TOO_MANY_REQUESTS;
                    if retryable && attempt <= self.retries {
                        let wait = retry_after(&r).unwrap_or_else(|| backoff(attempt));
                        tracing::warn!(method = %method, url = %url, status = status.as_u16(), attempt, "panel request failed, retrying");
                        tokio::time::sleep(wait).await;
                        continue;
                    }
                    return Err(parse_error(r).await);
                }
                Err(e) => {
                    if (e.is_connect() || e.is_timeout() || e.is_request()) && attempt <= self.retries {
                        tracing::warn!(method = %method, url = %url, error = %e, attempt, "unable to reach panel, retrying");
                        tokio::time::sleep(backoff(attempt)).await;
                        continue;
                    }
                    return Err(RemoteError::Transport(e));
                }
            }
        }
    }

    async fn get_json<T: DeserializeOwned>(&self, path: &str, query: &[(&str, String)]) -> Result<T, RemoteError> {
        let r = self.send::<()>(Method::GET, path, query, None).await?;
        let bytes = r.bytes().await?;
        serde_json::from_slice(&bytes).map_err(|e| RemoteError::Decode(e.to_string()))
    }

    async fn post<B: Serialize + ?Sized>(&self, path: &str, body: &B) -> Result<reqwest::Response, RemoteError> {
        self.send(Method::POST, path, &[], Some(body)).await
    }

    /// Fetches every server assigned to this node, `per_page` at a time.
    pub async fn get_servers(&self, per_page: u32) -> Result<Vec<RawServerData>, RemoteError> {
        let first: Paginated<RawServerData> =
            self.get_json("/servers", &[("page", "1".into()), ("per_page", per_page.to_string())]).await?;
        let mut out = first.data;
        let last = first.meta.last_page.max(1);
        if last > 1 {
            // Fetch the remaining pages with bounded concurrency.
            let mut set = tokio::task::JoinSet::new();
            let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(4));
            for page in 2..=last {
                let me = self.clone();
                let sem = sem.clone();
                set.spawn(async move {
                    let _p = sem.acquire_owned().await;
                    let r: Result<Paginated<RawServerData>, RemoteError> = me
                        .get_json("/servers", &[("page", page.to_string()), ("per_page", per_page.to_string())])
                        .await;
                    (page, r)
                });
            }
            let mut pages = Vec::new();
            while let Some(res) = set.join_next().await {
                let (page, r) = res.map_err(|e| RemoteError::Decode(e.to_string()))?;
                pages.push((page, r?.data));
            }
            pages.sort_by_key(|(p, _)| *p);
            for (_, data) in pages {
                out.extend(data);
            }
        }
        Ok(out)
    }

    /// Resets the state of every server stuck in "installing" or "restoring".
    pub async fn reset_servers_state(&self) -> Result<(), RemoteError> {
        self.post("/servers/reset", &serde_json::json!({})).await.map(|_| ())
    }

    pub async fn get_server_configuration(&self, uuid: &str) -> Result<RawServerData, RemoteError> {
        let mut raw: RawServerData = self.get_json(&format!("/servers/{uuid}"), &[]).await?;
        if raw.uuid.is_empty() {
            raw.uuid = uuid.to_string();
        }
        Ok(raw)
    }

    pub async fn get_installation_script(&self, uuid: &str) -> Result<InstallationScript, RemoteError> {
        self.get_json(&format!("/servers/{uuid}/install"), &[]).await
    }

    pub async fn set_installation_status(
        &self,
        uuid: &str,
        successful: bool,
        reinstall: bool,
    ) -> Result<(), RemoteError> {
        self.post(
            &format!("/servers/{uuid}/install"),
            &serde_json::json!({ "successful": successful, "reinstall": reinstall }),
        )
        .await
        .map(|_| ())
    }

    pub async fn set_archive_status(&self, uuid: &str, successful: bool) -> Result<(), RemoteError> {
        self.post(&format!("/servers/{uuid}/archive"), &serde_json::json!({ "successful": successful }))
            .await
            .map(|_| ())
    }

    pub async fn set_transfer_status(&self, uuid: &str, successful: bool) -> Result<(), RemoteError> {
        let state = if successful { "success" } else { "failure" };
        self.post(&format!("/servers/{uuid}/transfer/{state}"), &serde_json::json!({})).await.map(|_| ())
    }

    /// Validates SFTP credentials against the Panel.
    pub async fn validate_sftp_credentials(&self, req: &SftpAuthRequest) -> Result<SftpAuthResponse, SftpAuthError> {
        let r = match self.http_once(Method::POST, "/sftp/auth", req).await {
            Ok(r) => r,
            Err(e) => return Err(SftpAuthError::Remote(e)),
        };
        let status = r.status();
        if status == StatusCode::FORBIDDEN
            || status == StatusCode::UNAUTHORIZED
            || status == StatusCode::UNPROCESSABLE_ENTITY
        {
            return Err(SftpAuthError::InvalidCredentials);
        }
        if status == StatusCode::TOO_MANY_REQUESTS {
            return Err(SftpAuthError::RateLimited);
        }
        if !status.is_success() {
            return Err(SftpAuthError::Remote(parse_error(r).await));
        }
        let bytes = r.bytes().await.map_err(|e| SftpAuthError::Remote(e.into()))?;
        serde_json::from_slice(&bytes).map_err(|e| SftpAuthError::Remote(RemoteError::Decode(e.to_string())))
    }

    /// Single attempt request without retries (authentication must not be retried).
    async fn http_once<B: Serialize + ?Sized>(
        &self,
        method: Method,
        path: &str,
        body: &B,
    ) -> Result<reqwest::Response, RemoteError> {
        let cfg = config::get();
        Ok(self
            .http
            .request(method, Self::url(path))
            .header(reqwest::header::AUTHORIZATION, cfg.panel_authorization())
            .header(reqwest::header::ACCEPT, "application/vnd.photon.v1+json, application/json")
            .json(body)
            .send()
            .await?)
    }

    pub async fn get_backup_remote_upload_urls(
        &self,
        backup: &str,
        size: u64,
    ) -> Result<BackupRemoteUploadResponse, RemoteError> {
        self.get_json(&format!("/backups/{backup}"), &[("size", size.to_string())]).await
    }

    pub async fn set_backup_status(&self, backup: &str, data: &BackupRequest) -> Result<(), RemoteError> {
        self.post(&format!("/backups/{backup}"), data).await.map(|_| ())
    }

    pub async fn send_restoration_status(&self, backup: &str, successful: bool) -> Result<(), RemoteError> {
        self.post(&format!("/backups/{backup}/restore"), &serde_json::json!({ "successful": successful }))
            .await
            .map(|_| ())
    }

    pub async fn send_activity_logs(&self, data: &[crate::activity::Activity]) -> Result<(), RemoteError> {
        self.post("/activity", &serde_json::json!({ "data": data })).await.map(|_| ())
    }
}

#[derive(Debug, thiserror::Error)]
pub enum SftpAuthError {
    #[error("invalid credentials")]
    InvalidCredentials,
    #[error("too many authentication attempts")]
    RateLimited,
    #[error(transparent)]
    Remote(RemoteError),
}

fn backoff(attempt: u32) -> Duration {
    Duration::from_millis(500u64.saturating_mul(1 << attempt.min(6)))
}

fn retry_after(r: &reqwest::Response) -> Option<Duration> {
    r.headers()
        .get(reqwest::header::RETRY_AFTER)?
        .to_str()
        .ok()?
        .parse::<u64>()
        .ok()
        .map(|s| Duration::from_secs(s.min(30)))
}

async fn parse_error(r: reqwest::Response) -> RemoteError {
    let status = r.status();
    let body = r.bytes().await.unwrap_or_default();
    if let Ok(e) = serde_json::from_slice::<PanelErrors>(&body)
        && let Some(first) = e.errors.into_iter().next()
    {
        return RemoteError::Http { status, code: first.code, detail: first.detail };
    }
    let detail = String::from_utf8_lossy(&body).chars().take(256).collect::<String>();
    RemoteError::Http {
        status,
        code: String::new(),
        detail: if detail.trim().is_empty() {
            status.canonical_reason().unwrap_or("error").to_string()
        } else {
            detail
        },
    }
}
