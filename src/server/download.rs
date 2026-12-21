//! Remote file downloads ("pull" feature of the file manager), with SSRF
//! protection: private, loopback and link-local addresses are refused unless
//! explicitly allowed.
//!
//! Destinations are checked twice: literal IP addresses by [`check_url_host`] (on the first
//! request and on every redirect), host names by [`SafeResolver`] when they are resolved, so
//! a DNS answer cannot change between the check and the connection.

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

/// A remote download in progress. It stays registered for as long as its future lives.
pub struct Download {
    pub id: String,
    pub server: String,
    pub url: String,
    /// Bytes received so far.
    progress: AtomicU64,
    /// Announced size (`Content-Length`) in bytes, 0 when unknown.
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

/// Downloads in progress on the node, keyed by download identifier.
#[derive(Default)]
pub struct Downloads {
    map: Mutex<HashMap<String, Arc<Download>>>,
}

/// Parameters of a remote download.
pub struct DownloadRequest {
    pub url: String,
    /// Destination directory, relative to the server root (empty means the root).
    pub directory: String,
    /// Explicit file name; wins over the response header and the URL.
    pub file_name: Option<String>,
    /// Takes the name from `Content-Disposition` when no explicit name is given.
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
    ///
    /// The checks done here are synchronous so that the API can reject a request before
    /// answering; resolved addresses are only checked once the future runs.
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
        // Unregisters the download even if the future is dropped early.
        let registration = Registration { downloads: self.clone(), id: d.id.clone() };
        let dl = d.clone();
        let fut = async move {
            let _registration = registration;
            run(&server, &dl, url, req).await
        };
        Ok((d, fut))
    }
}

/// Removes a download from the registry when dropped.
struct Registration {
    downloads: Arc<Downloads>,
    id: String,
}

impl Drop for Registration {
    fn drop(&mut self) {
        self.downloads.remove(&self.id);
    }
}

/// Early URL check. Literal addresses are fully checked here; host names are
/// checked again against their resolved addresses by [`SafeResolver`].
fn check_url_host(url: &reqwest::Url) -> Result<()> {
    let host = url.host_str().ok_or_else(|| anyhow!("URL has no host"))?;
    let allow = &config::get().api.remote_download_allowlist;
    match host.trim_start_matches('[').trim_end_matches(']').parse::<IpAddr>() {
        Ok(ip) if !destination_allowed(None, ip, allow) => bail!("downloading from {ip} is not allowed"),
        Ok(_) => Ok(()),
        // A host name can only be refused this early when no host rule matches it and no
        // IP rule exists, since an IP rule may match one of its resolved addresses.
        Err(_) if !allow.is_empty() && !host_in_allowlist(host, allow) && !allow.iter().any(|a| is_ip_rule(a)) => {
            bail!("downloading from {host} is not allowed by the remote download allowlist")
        }
        Err(_) => Ok(()),
    }
}

/// Returns true for allowlist entries that are an IP address or a CIDR range.
fn is_ip_rule(rule: &str) -> bool {
    let rule = rule.trim();
    rule.parse::<ipnet::IpNet>().is_ok() || rule.parse::<IpAddr>().is_ok()
}

/// Returns true when `host` matches a host rule, subdomains included (case-insensitive; a
/// leading `*.` in a rule is optional).
fn host_in_allowlist(host: &str, allow: &[String]) -> bool {
    let host = host.to_ascii_lowercase();
    allow.iter().filter(|a| !is_ip_rule(a)).any(|a| {
        let a = a.trim().trim_start_matches("*.").to_ascii_lowercase();
        !a.is_empty() && (host == a || host.ends_with(&format!(".{a}")))
    })
}

/// Returns true when `ip` matches one of the IP/CIDR rules of the allowlist.
fn in_cidr_list(ip: IpAddr, allow: &[String]) -> bool {
    allow.iter().any(|a| {
        let a = a.trim();
        if let Ok(net) = a.parse::<ipnet::IpNet>() {
            net.contains(&ip)
        } else if let Ok(single) = a.parse::<IpAddr>() {
            single == ip
        } else {
            false
        }
    })
}

/// Returns true when `ip`, reached through `host` (`None` for literal
/// addresses), may be contacted.
///
/// - Empty allowlist: any public address.
/// - Otherwise the allowlist is exhaustive: addresses matching one of its
///   IP/CIDR rules, or public addresses of a host matching one of its host
///   rules (`example.com` also covers its subdomains). Private addresses are
///   only reachable through IP/CIDR rules.
pub fn destination_allowed(host: Option<&str>, ip: IpAddr, allow: &[String]) -> bool {
    if allow.is_empty() {
        return is_public(ip);
    }
    if in_cidr_list(ip, allow) {
        return true;
    }
    host.is_some_and(|h| host_in_allowlist(h, allow)) && is_public(ip)
}

/// Returns true for globally routable unicast addresses.
///
/// IPv4-mapped IPv6 addresses are judged by their IPv4 address. Other IPv6 ranges embedding
/// an IPv4 address (NAT64 `64:ff9b::/96`, 6to4 `2002::/16`) are not unpacked.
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
            let embedded = |hi: u16, lo: u16| IpAddr::V4(std::net::Ipv4Addr::from(((hi as u32) << 16) | lo as u32));
            // Translation prefixes reach the IPv4 address they embed, which must be public too:
            // NAT64 (64:ff9b::/96) and 6to4 (2002::/16).
            if seg[..6] == [0x64, 0xff9b, 0, 0, 0, 0] {
                return is_public(embedded(seg[6], seg[7]));
            }
            if seg[0] == 0x2002 {
                return is_public(embedded(seg[1], seg[2]));
            }
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                // IPv4-compatible (::a.b.c.d, deprecated), local-use NAT64 (64:ff9b:1::/48)
                // and Teredo (2001::/32): the IPv4 side cannot be checked, refuse them.
                || seg[..6] == [0, 0, 0, 0, 0, 0]
                || (seg[0] == 0x64 && seg[1] == 0xff9b && seg[2] == 1)
                || (seg[0] == 0x2001 && seg[1] == 0)
                || (seg[0] & 0xfe00) == 0xfc00 // unique local
                || (seg[0] & 0xffc0) == 0xfe80 // link local
                || (seg[0] & 0xffc0) == 0xfec0 // site local
                || (seg[0] == 0x2001 && seg[1] == 0x0db8)) // documentation
        }
    }
}

/// DNS resolver refusing to connect to non public addresses (covers
/// redirects and DNS rebinding since every connection goes through it).
///
/// Forbidden addresses are filtered out of the answer; the lookup only fails when none is
/// left. IP literals never reach the resolver, hence [`check_url_host`].
struct SafeResolver;

impl reqwest::dns::Resolve for SafeResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().to_string();
        Box::pin(async move {
            let allow = config::get().api.remote_download_allowlist.clone();
            let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), 0)).await?.collect();
            let allowed: Vec<SocketAddr> =
                addrs.into_iter().filter(|a| destination_allowed(Some(&host), a.ip(), &allow)).collect();
            if allowed.is_empty() {
                return Err(format!("{host} resolves to a forbidden address").into());
            }
            Ok(Box::new(allowed.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

/// HTTP client of remote downloads: safe resolver, redirects re-checked, no overall timeout
/// (files may be large) but a 60 s read timeout against stalled connections.
///
/// Proxies from the environment (`HTTP_PROXY`, `HTTPS_PROXY`...) are not disabled: through a
/// proxy, the resolver only sees the proxy host and the target is resolved by the proxy.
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
        // A proxy from the environment would resolve the target itself, bypassing the
        // address checks of the resolver below.
        .no_proxy()
        .dns_resolver(Arc::new(SafeResolver))
        .redirect(policy)
        .connect_timeout(Duration::from_secs(15))
        .read_timeout(Duration::from_secs(60));
    if crate::remote::insecure() {
        b = b.danger_accept_invalid_certs(true);
    }
    Ok(b.build()?)
}

/// Extracts a file name from a `Content-Disposition` header. The RFC 5987 form
/// (`filename*=charset''value`) wins over `filename=`; its charset is ignored and the value is
/// decoded as UTF-8.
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

/// Keeps only the last path component of `name`, so that it cannot leave the target
/// directory. Truncated to 255 bytes (the usual file name limit), on a character boundary.
fn sanitize_file_name(name: &str) -> Option<String> {
    let name = name.rsplit(['/', '\\']).next().unwrap_or("").trim();
    if name.is_empty() || name == "." || name == ".." || name.contains('\0') {
        return None;
    }
    let mut end = name.len().min(255);
    while !name.is_char_boundary(end) {
        end -= 1;
    }
    Some(name[..end].to_string())
}

/// Counts bytes read and aborts when the download is cancelled.
///
/// Cancellation is only noticed on the next read: on a stalled connection it takes effect
/// when data arrives or the read timeout of the client fires.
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

/// Performs the download into `<directory>/<name>`.
///
/// The name comes from the request, then from `Content-Disposition` when allowed, then from
/// the last URL segment, and defaults to `download`. When the size is announced, the quota is
/// checked before writing; the write enforces it in any case.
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
            "64:ff9b::7f00:1",
            "64:ff9b::a9fe:a9fe",
            "2002:c0a8:0101::1",
            "64:ff9b:1::1",
            "2001:0:4136:e378:8000:63bf:3fff:fdd2",
            "::10.0.0.1",
        ] {
            assert!(!is_public(ip.parse().unwrap()), "{ip} must be refused");
        }
        for ip in ["1.1.1.1", "8.8.8.8", "2606:4700:4700::1111", "64:ff9b::808:808", "2002:0101:0101::1"] {
            assert!(is_public(ip.parse().unwrap()), "{ip} must be allowed");
        }
    }

    #[test]
    fn allowlist() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let none: Vec<String> = vec![];
        assert!(destination_allowed(Some("a.com"), ip("1.1.1.1"), &none));
        assert!(!destination_allowed(Some("a.com"), ip("10.0.0.1"), &none));

        let cidr = vec!["10.0.0.0/8".to_string()];
        assert!(destination_allowed(Some("any.host"), ip("10.1.2.3"), &cidr));
        assert!(destination_allowed(None, ip("10.1.2.3"), &cidr));
        assert!(!destination_allowed(Some("any.host"), ip("1.1.1.1"), &cidr));

        let mixed = vec!["example.com".to_string(), "10.0.0.0/8".to_string()];
        assert!(destination_allowed(Some("cdn.example.com"), ip("1.1.1.1"), &mixed));
        assert!(destination_allowed(Some("other.net"), ip("10.0.0.7"), &mixed));
        // A host rule does not open the whole internet, nor private networks.
        assert!(!destination_allowed(Some("other.net"), ip("1.1.1.1"), &mixed));
        assert!(!destination_allowed(Some("example.com"), ip("192.168.0.1"), &mixed));
        // Literal public addresses are not covered by host rules.
        assert!(!destination_allowed(None, ip("1.1.1.1"), &["example.com".to_string()]));

        assert!(host_in_allowlist("cdn.example.com", &["example.com".to_string()]));
        assert!(host_in_allowlist("CDN.Example.com", &["*.example.com".to_string()]));
        assert!(!host_in_allowlist("example.com.evil.net", &["example.com".to_string()]));
        assert!(!host_in_allowlist("anything", &["".to_string()]));
    }

    #[test]
    fn file_names() {
        assert_eq!(filename_from_header("attachment; filename=\"server.jar\"").as_deref(), Some("server.jar"));
        assert_eq!(filename_from_header("attachment; filename*=UTF-8''my%20file.zip").as_deref(), Some("my file.zip"));
        assert_eq!(sanitize_file_name("../../etc/passwd").as_deref(), Some("passwd"));
        assert_eq!(sanitize_file_name(".."), None);
        assert_eq!(sanitize_file_name(&"é".repeat(200)).unwrap().len(), 254);
    }
}
