//! Remote file downloads ("pull" feature of the file manager), with SSRF
//! protection: private, loopback and link-local addresses are refused unless
//! explicitly allowed.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use futures_util::TryStreamExt;
use serde::Serialize;
use tokio::io::{AsyncRead, ReadBuf};
use tokio_util::sync::CancellationToken;

use super::Server;
use crate::config;
use crate::filesystem::FileStat;

/// Maximum concurrent downloads per server.
const MAX_PER_SERVER: usize = 3;

pub struct Download {
    pub id: String,
    pub server: String,
    pub url: String,
    progress: AtomicU64,
    total: AtomicU64,
    cancel: CancellationToken,
}

#[derive(Serialize)]
pub struct DownloadView {
    pub identifier: String,
    pub url: String,
    /// Progress between 0 and 1 (0 when the size is unknown).
    pub progress: f64,
    pub downloaded_bytes: u64,
    pub total_bytes: u64,
}

impl Download {
    pub fn view(&self) -> DownloadView {
        let done = self.progress.load(Ordering::Relaxed);
        let total = self.total.load(Ordering::Relaxed);
        DownloadView {
            identifier: self.id.clone(),
            url: self.url.clone(),
            progress: if total > 0 { (done as f64 / total as f64).min(1.0) } else { 0.0 },
            downloaded_bytes: done,
            total_bytes: total,
        }
    }

    pub fn cancel(&self) {
        self.cancel.cancel();
    }
}

#[derive(Default)]
pub struct Downloads {
    map: Mutex<HashMap<String, Arc<Download>>>,
}

/// Parameters of a remote download.
pub struct DownloadRequest {
    pub url: String,
    pub directory: String,
    pub file_name: Option<String>,
    pub use_header: bool,
}

impl Downloads {
    pub fn for_server(&self, server: &str) -> Vec<Arc<Download>> {
        self.map.lock().expect("downloads lock poisoned").values().filter(|d| d.server == server).cloned().collect()
    }

    pub fn get(&self, id: &str) -> Option<Arc<Download>> {
        self.map.lock().expect("downloads lock poisoned").get(id).cloned()
    }

    pub fn cancel_server(&self, server: &str) {
        for d in self.for_server(server) {
            d.cancel();
        }
    }

    fn register(&self, server: &str, url: &str) -> Result<Arc<Download>> {
        let mut map = self.map.lock().expect("downloads lock poisoned");
        if map.values().filter(|d| d.server == server).count() >= MAX_PER_SERVER {
            bail!("too many downloads in progress for this server, wait for one to finish");
        }
        let d = Arc::new(Download {
            id: uuid::Uuid::new_v4().to_string(),
            server: server.to_string(),
            url: url.to_string(),
            progress: AtomicU64::new(0),
            total: AtomicU64::new(0),
            cancel: CancellationToken::new(),
        });
        map.insert(d.id.clone(), d.clone());
        Ok(d)
    }

    fn remove(&self, id: &str) {
        self.map.lock().expect("downloads lock poisoned").remove(id);
    }

    /// Validates the request and registers the download. The returned future
    /// performs the transfer.
    pub fn start(
        self: &Arc<Self>,
        server: Arc<Server>,
        req: DownloadRequest,
    ) -> Result<(Arc<Download>, impl std::future::Future<Output = Result<FileStat>> + Send + 'static)> {
        let url = reqwest::Url::parse(req.url.trim()).context("invalid URL")?;
        if url.scheme() != "http" && url.scheme() != "https" {
            bail!("only http and https URLs can be downloaded");
        }
        check_url_host(&url)?;
        let d = self.register(server.uuid(), url.as_str())?;
        let me = self.clone();
        let dl = d.clone();
        let fut = async move {
            let res = run(&server, &dl, url, req).await;
            me.remove(&dl.id);
            res
        };
        Ok((d, fut))
    }
}

/// Rejects hosts that are literal private addresses or not in the allowlist.
fn check_url_host(url: &reqwest::Url) -> Result<()> {
    let host = url.host_str().ok_or_else(|| anyhow!("URL has no host"))?;
    let allow = &config::get().api.remote_download_allowlist;
    let host_ip = host.trim_start_matches('[').trim_end_matches(']').parse::<IpAddr>().ok();
    if let Some(ip) = host_ip {
        if !ip_allowed(ip, allow) {
            bail!("downloading from {ip} is not allowed");
        }
    } else if !allow.is_empty()
        && !host_in_allowlist(host, allow)
        && !allow.iter().any(|a| a.contains('/') || a.parse::<IpAddr>().is_ok())
    {
        bail!("downloading from {host} is not allowed by the remote download allowlist");
    }
    Ok(())
}

fn host_in_allowlist(host: &str, allow: &[String]) -> bool {
    allow.iter().any(|a| {
        let a = a.trim().trim_start_matches("*.");
        host.eq_ignore_ascii_case(a) || host.to_ascii_lowercase().ends_with(&format!(".{}", a.to_ascii_lowercase()))
    })
}

fn in_cidr_list(ip: IpAddr, allow: &[String]) -> bool {
    allow.iter().any(|a| {
        if let Ok(net) = a.parse::<ipnet::IpNet>() {
            net.contains(&ip)
        } else if let Ok(single) = a.parse::<IpAddr>() {
            single == ip
        } else {
            false
        }
    })
}

/// Returns true when `ip` may be contacted.
pub fn ip_allowed(ip: IpAddr, allow: &[String]) -> bool {
    if in_cidr_list(ip, allow) {
        return true;
    }
    let has_ip_rules = allow.iter().any(|a| a.contains('/') || a.parse::<IpAddr>().is_ok());
    let has_host_rules = allow.iter().any(|a| !(a.contains('/') || a.parse::<IpAddr>().is_ok()));
    if has_ip_rules && !has_host_rules {
        // Strict IP allowlist: anything not listed is refused.
        return false;
    }
    is_public(ip)
}

/// Returns true for globally routable unicast addresses.
pub fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            !(v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || v4.is_documentation()
                || o[0] == 0
                || (o[0] == 100 && (o[1] & 0xc0) == 64) // 100.64.0.0/10 (CGNAT)
                || (o[0] == 192 && o[1] == 0 && o[2] == 0) // 192.0.0.0/24
                || (o[0] == 198 && (o[1] & 0xfe) == 18) // 198.18.0.0/15
                || o[0] >= 240)
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_public(IpAddr::V4(v4));
            }
            let seg = v6.segments();
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (seg[0] & 0xfe00) == 0xfc00 // unique local
                || (seg[0] & 0xffc0) == 0xfe80 // link local
                || (seg[0] & 0xffc0) == 0xfec0 // site local
                || (seg[0] == 0x2001 && seg[1] == 0x0db8)) // documentation
        }
    }
}

/// DNS resolver refusing to connect to non public addresses (covers
/// redirects and DNS rebinding since every connection goes through it).
struct SafeResolver;

impl reqwest::dns::Resolve for SafeResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().to_string();
        Box::pin(async move {
            let allow = config::get().api.remote_download_allowlist.clone();
            let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), 0)).await?.collect();
            let allowed: Vec<SocketAddr> = addrs.into_iter().filter(|a| ip_allowed(a.ip(), &allow)).collect();
            if allowed.is_empty() {
                return Err(format!("{host} resolves to a forbidden address").into());
            }
            Ok(Box::new(allowed.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

fn download_client() -> Result<reqwest::Client> {
    crate::utils::init_crypto();
    let policy = reqwest::redirect::Policy::custom(|attempt| {
        if attempt.previous().len() >= 10 {
            return attempt.error("too many redirects");
        }
        match check_url_host(attempt.url()) {
            Ok(()) => attempt.follow(),
            Err(e) => attempt.error(e.to_string()),
        }
    });
    let mut b = reqwest::Client::builder()
        .user_agent(format!("Photon Daemon/v{}", crate::VERSION))
        .dns_resolver(Arc::new(SafeResolver))
        .redirect(policy)
        .connect_timeout(Duration::from_secs(15))
        .read_timeout(Duration::from_secs(60));
    if crate::remote::insecure() {
        b = b.danger_accept_invalid_certs(true);
    }
    Ok(b.build()?)
}

/// Extracts a file name from a `Content-Disposition` header.
fn filename_from_header(v: &str) -> Option<String> {
    for part in v.split(';') {
        let part = part.trim();
        if let Some(rest) = part.strip_prefix("filename*=") {
            let rest = rest.trim_matches('"');
            let encoded = rest.split("''").nth(1).unwrap_or(rest);
            return percent_encoding::percent_decode_str(encoded).decode_utf8().ok().map(|s| s.to_string());
        }
    }
    for part in v.split(';') {
        if let Some(rest) = part.trim().strip_prefix("filename=") {
            return Some(rest.trim_matches('"').to_string());
        }
    }
    None
}

fn sanitize_file_name(name: &str) -> Option<String> {
    let name = name.rsplit(['/', '\\']).next().unwrap_or("").trim();
    if name.is_empty() || name == "." || name == ".." || name.contains('\0') {
        return None;
    }
    Some(name.chars().take(255).collect())
}

/// Counts bytes read and aborts when the download is cancelled.
struct Progress<R> {
    inner: R,
    dl: Arc<Download>,
}

impl<R: AsyncRead + Unpin> AsyncRead for Progress<R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.dl.cancel.is_cancelled() {
            return Poll::Ready(Err(std::io::Error::other("download cancelled")));
        }
        let before = buf.filled().len();
        let res = Pin::new(&mut self.inner).poll_read(cx, buf);
        let n = buf.filled().len() - before;
        self.dl.progress.fetch_add(n as u64, Ordering::Relaxed);
        res
    }
}

async fn run(server: &Arc<Server>, dl: &Arc<Download>, url: reqwest::Url, req: DownloadRequest) -> Result<FileStat> {
    let client = download_client()?;
    let res = client.get(url.clone()).send().await.context("unable to download the file")?;
    if !res.status().is_success() {
        bail!("remote server responded with HTTP {}", res.status());
    }
    let mut name = req.file_name.as_deref().and_then(sanitize_file_name);
    if name.is_none() && req.use_header {
        name = res
            .headers()
            .get(reqwest::header::CONTENT_DISPOSITION)
            .and_then(|v| v.to_str().ok())
            .and_then(filename_from_header)
            .and_then(|n| sanitize_file_name(&n));
    }
    let name = name
        .or_else(|| url.path_segments().and_then(|mut s| s.next_back()).and_then(sanitize_file_name))
        .unwrap_or_else(|| "download".to_string());
    if let Some(len) = res.content_length() {
        dl.total.store(len, Ordering::Relaxed);
        server.filesystem().has_space_for(len as i64)?;
    }
    let dir = if req.directory.trim().is_empty() { "/" } else { req.directory.as_str() };
    let path = format!("{}/{}", dir.trim_end_matches('/'), name);

    let stream = res.bytes_stream().map_err(std::io::Error::other);
    let reader = Progress { inner: tokio_util::io::StreamReader::new(stream), dl: dl.clone() };
    tracing::info!(server = %server.uuid(), url = %url, path = %path, "downloading remote file");
    server.filesystem().write_file(&path, reader).await?;
    Ok(server.filesystem().stat(&path).await?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_addresses() {
        for ip in [
            "127.0.0.1",
            "10.0.0.1",
            "192.168.1.1",
            "172.16.0.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "::1",
            "fd00::1",
            "fe80::1",
            "::ffff:127.0.0.1",
        ] {
            assert!(!is_public(ip.parse().unwrap()), "{ip} must be refused");
        }
        for ip in ["1.1.1.1", "8.8.8.8", "2606:4700:4700::1111"] {
            assert!(is_public(ip.parse().unwrap()), "{ip} must be allowed");
        }
    }

    #[test]
    fn allowlist() {
        let allow = vec!["10.0.0.0/8".to_string()];
        assert!(ip_allowed("10.1.2.3".parse().unwrap(), &allow));
        assert!(!ip_allowed("1.1.1.1".parse().unwrap(), &allow));
        assert!(host_in_allowlist("cdn.example.com", &["example.com".to_string()]));
        assert!(!host_in_allowlist("example.com.evil.net", &["example.com".to_string()]));
    }

    #[test]
    fn file_names() {
        assert_eq!(filename_from_header("attachment; filename=\"server.jar\"").as_deref(), Some("server.jar"));
        assert_eq!(filename_from_header("attachment; filename*=UTF-8''my%20file.zip").as_deref(), Some("my file.zip"));
        assert_eq!(sanitize_file_name("../../etc/passwd").as_deref(), Some("passwd"));
        assert_eq!(sanitize_file_name(".."), None);
    }
}
