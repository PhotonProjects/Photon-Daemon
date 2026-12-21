//! Automatic TLS certificates through ACME (`--auto-tls`), e.g. Let's Encrypt.
//!
//! The certificate is obtained with the HTTP-01 challenge: a temporary HTTP
//! listener serves `/.well-known/acme-challenge/<token>` on port 80 while an
//! order is being validated, then shuts down. Certificates are cached under
//! `<root_directory>/.tls/<hostname>/` and renewed in the background; the API
//! server picks renewed files up automatically.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use axum::extract::{Path as UrlPath, State};
use axum::http::StatusCode;
use axum::routing::get;
use bytes::Bytes;
use http_body_util::BodyExt;
use instant_acme::{
    Account, AccountCredentials, AuthorizationStatus, BodyWrapper, BytesResponse, ChallengeType, HttpClient,
    Identifier, NewAccount, NewOrder, OrderStatus, RetryPolicy,
};
use tokio_util::sync::CancellationToken;

use crate::config;

/// Let's Encrypt production directory.
pub const LETS_ENCRYPT: &str = "https://acme-v02.api.letsencrypt.org/directory";

/// Certificates are renewed when less than this fraction of their lifetime
/// remains (one third, i.e. 30 days for a 90 days certificate).
const RENEW_REMAINING_FRACTION: f64 = 1.0 / 3.0;
/// How often the background task checks whether renewal is due. A failed
/// renewal is retried at the next check.
const CHECK_INTERVAL: Duration = Duration::from_secs(12 * 3600);

/// ACME settings, from the `--auto-tls` command line options.
#[derive(Debug, Clone)]
pub struct Options {
    /// Public DNS name of the node; also the name of the cache directory.
    pub hostname: String,
    /// ACME directory URL. The cached account is tied to it.
    pub directory_url: String,
    /// Contact address of the account, sent as a `mailto:` URI.
    pub email: Option<String>,
    /// Extra root certificate trusted for the ACME server (tests with Pebble).
    pub ca_root: Option<PathBuf>,
    /// Port of the HTTP-01 challenge listener (80 for public CAs).
    pub http_port: u16,
}

/// Files of the cached certificate.
pub struct CertPaths {
    pub cert: PathBuf,
    pub key: PathBuf,
}

fn cache_dir(hostname: &str) -> PathBuf {
    Path::new(&config::get().system.root_directory).join(".tls").join(hostname)
}

/// Checks that a hostname is a plain DNS name (it is used as a directory name).
fn valid_hostname(h: &str) -> bool {
    !h.is_empty()
        && h.len() <= 253
        && h.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

/// Returns a valid certificate for the hostname, obtaining one if needed.
///
/// Runs at boot before the API listens: when the cached certificate is missing
/// or due for renewal, the boot waits for the order, so the challenge port must
/// be reachable then. The cached key is only checked for existence.
pub async fn ensure_certificate(opts: &Options) -> Result<CertPaths> {
    if !valid_hostname(&opts.hostname) {
        bail!("--tls-hostname must be a valid DNS name, got {:?}", opts.hostname);
    }
    let dir = cache_dir(&opts.hostname);
    let paths = CertPaths { cert: dir.join("fullchain.pem"), key: dir.join("privkey.pem") };
    if !needs_renewal(&paths.cert) && paths.key.exists() {
        tracing::info!(hostname = %opts.hostname, "using cached TLS certificate");
        return Ok(paths);
    }
    obtain(opts, &dir, &paths).await?;
    Ok(paths)
}

/// Renews the certificate in the background when it gets close to expiry.
///
/// Only the files are replaced; the API server notices the new modification
/// times and reloads them within an hour (`router::spawn_certificate_reload`).
pub fn spawn_renewal(opts: Options, shutdown: CancellationToken) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(CHECK_INTERVAL);
        tick.tick().await;
        loop {
            tokio::select! {
                _ = tick.tick() => {}
                _ = shutdown.cancelled() => return,
            }
            let dir = cache_dir(&opts.hostname);
            let paths = CertPaths { cert: dir.join("fullchain.pem"), key: dir.join("privkey.pem") };
            if needs_renewal(&paths.cert)
                && let Err(e) = obtain(&opts, &dir, &paths).await
            {
                tracing::error!(hostname = %opts.hostname, error = format!("{e:#}"), "unable to renew the TLS certificate");
            }
        }
    });
}

/// True when the certificate is missing, unreadable, or past the renewal point
/// of its lifetime. Only the first certificate of the chain (the leaf) is
/// considered.
fn needs_renewal(cert: &Path) -> bool {
    let Ok(pem) = std::fs::read_to_string(cert) else { return true };
    let Some((not_before, not_after)) = first_certificate_validity(&pem) else { return true };
    let now = chrono::Utc::now().timestamp();
    let lifetime = (not_after - not_before).max(1) as f64;
    ((not_after - now) as f64) < lifetime * RENEW_REMAINING_FRACTION
}

/// Runs a complete ACME order (HTTP-01) and writes the new key and chain to
/// `paths`. The files are only replaced once the certificate is issued.
async fn obtain(opts: &Options, dir: &Path, paths: &CertPaths) -> Result<()> {
    tracing::info!(hostname = %opts.hostname, directory = %opts.directory_url, "requesting a TLS certificate");
    create_private_dir(dir)?;
    let http = ReqwestClient::new(opts.ca_root.as_deref())?;
    let account = load_or_create_account(opts, dir, http).await?;

    let identifiers = [Identifier::Dns(opts.hostname.clone())];
    let mut order = account.new_order(&NewOrder::new(&identifiers)).await.context("unable to create the ACME order")?;

    // Challenge token -> key authorization, served by the HTTP-01 listener.
    let tokens: Arc<Mutex<HashMap<String, String>>> = Arc::default();
    let listener_stop = CancellationToken::new();
    // Stops the challenge listener on every exit path, errors included.
    let _stop_on_exit = listener_stop.clone().drop_guard();
    // An order whose authorizations are still valid from a recent order is
    // already `Ready` and needs no challenge.
    if order.state().status == OrderStatus::Pending {
        spawn_challenge_listener(opts.http_port, tokens.clone(), listener_stop.clone()).await?;
        let mut authorizations = order.authorizations();
        while let Some(authz) = authorizations.next().await {
            let mut authz = authz.context("unable to fetch the ACME authorization")?;
            match authz.status {
                AuthorizationStatus::Pending => {}
                AuthorizationStatus::Valid => continue,
                other => bail!("unexpected ACME authorization status {other:?}"),
            }
            let mut challenge =
                authz.challenge(ChallengeType::Http01).context("the ACME server did not offer an HTTP-01 challenge")?;
            // Published before telling the CA the challenge is ready: it may
            // fetch the token right away.
            tokens
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(challenge.token.clone(), challenge.key_authorization().as_str().to_string());
            challenge.set_ready().await.context("unable to validate the ACME challenge")?;
        }
    }
    let retry = RetryPolicy::default().timeout(Duration::from_secs(120));
    let status = order.poll_ready(&retry).await.context("ACME order validation failed")?;
    if status != OrderStatus::Ready {
        bail!(
            "ACME order validation failed (status {status:?}), is port {} reachable from the internet?",
            opts.http_port
        );
    }
    // `finalize` generates a fresh private key and CSR for every order.
    let key_pem = order.finalize().await.context("unable to finalize the ACME order")?;
    let chain_pem = order.poll_certificate(&retry).await.context("unable to download the certificate")?;
    write_private(&paths.key, key_pem.as_bytes())?;
    write_private(&paths.cert, chain_pem.as_bytes())?;
    tracing::info!(hostname = %opts.hostname, path = %paths.cert.display(), "obtained a new TLS certificate");
    Ok(())
}

/// Reuses the account stored in `account.json` while the directory URL is
/// unchanged; switching CA (e.g. staging to production) creates a new account.
/// The terms of service are accepted on the operator's behalf, as using
/// `--auto-tls` implies.
async fn load_or_create_account(opts: &Options, dir: &Path, http: ReqwestClient) -> Result<Account> {
    let file = dir.join("account.json");
    #[derive(serde::Serialize, serde::Deserialize)]
    struct Stored {
        directory: String,
        credentials: AccountCredentials,
    }
    if let Ok(raw) = std::fs::read(&file)
        && let Ok(stored) = serde_json::from_slice::<Stored>(&raw)
        && stored.directory == opts.directory_url
    {
        return Account::builder_with_http(Box::new(http))
            .from_credentials(stored.credentials)
            .await
            .context("unable to load the ACME account");
    }
    let contact = opts.email.as_ref().map(|e| format!("mailto:{e}"));
    let contacts: Vec<&str> = contact.iter().map(String::as_str).collect();
    let (account, credentials) = Account::builder_with_http(Box::new(http))
        .create(
            &NewAccount { contact: &contacts, terms_of_service_agreed: true, only_return_existing: false },
            opts.directory_url.clone(),
            None,
        )
        .await
        .context("unable to create the ACME account")?;
    let stored = Stored { directory: opts.directory_url.clone(), credentials };
    write_private(&file, &serde_json::to_vec(&stored)?)?;
    Ok(account)
}

/// Serves HTTP-01 challenge responses until `stop` is cancelled.
///
/// The port is bound before returning, so a conflict fails the order at once.
/// It listens on `[::]`, which also accepts IPv4 on Linux (unless
/// `net.ipv6.bindv6only` is set), and falls back to `0.0.0.0` on hosts without
/// IPv6: Let's Encrypt validates over IPv6 when the name has an AAAA record.
async fn spawn_challenge_listener(
    port: u16,
    tokens: Arc<Mutex<HashMap<String, String>>>,
    stop: CancellationToken,
) -> Result<()> {
    async fn answer(
        State(tokens): State<Arc<Mutex<HashMap<String, String>>>>,
        UrlPath(token): UrlPath<String>,
    ) -> (StatusCode, String) {
        match tokens.lock().unwrap_or_else(|e| e.into_inner()).get(&token) {
            Some(v) => (StatusCode::OK, v.clone()),
            None => (StatusCode::NOT_FOUND, String::new()),
        }
    }
    let app = axum::Router::new().route("/.well-known/acme-challenge/{token}", get(answer)).with_state(tokens);
    let listener = match tokio::net::TcpListener::bind(("::", port)).await {
        Ok(l) => l,
        Err(_) => tokio::net::TcpListener::bind(("0.0.0.0", port))
            .await
            .with_context(|| format!("unable to listen on port {port} for the ACME HTTP-01 challenge"))?,
    };
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).with_graceful_shutdown(async move { stop.cancelled().await }).await;
    });
    Ok(())
}

/// The cache directory holds private keys and account credentials: mode 0700,
/// also enforced on an existing directory.
fn create_private_dir(dir: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::create_dir_all(dir).with_context(|| format!("unable to create {}", dir.display()))?;
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    Ok(())
}

/// Atomically writes a file readable by root only.
fn write_private(path: &Path, data: &[u8]) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let tmp = path.with_extension("tmp");
    let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&tmp)?;
    f.write_all(data)?;
    f.sync_all()?;
    std::fs::rename(&tmp, path).with_context(|| format!("unable to write {}", path.display()))?;
    Ok(())
}

/// ACME HTTP transport built on the daemon's reqwest stack.
///
/// Certificates of the ACME server are always verified:
/// `--ignore-certificate-errors` does not apply here, only the optional extra
/// root (`ca_root`).
struct ReqwestClient(reqwest::Client);

impl ReqwestClient {
    fn new(ca_root: Option<&Path>) -> Result<Self> {
        let mut b = reqwest::Client::builder()
            .user_agent(format!("Photon Daemon/v{} (acme)", crate::VERSION))
            .connect_timeout(Duration::from_secs(15))
            .timeout(Duration::from_secs(60));
        if let Some(p) = ca_root {
            let pem = std::fs::read(p).with_context(|| format!("unable to read {}", p.display()))?;
            b = b.add_root_certificate(reqwest::Certificate::from_pem(&pem)?);
        }
        Ok(Self(b.build()?))
    }
}

impl HttpClient for ReqwestClient {
    /// Both bodies are buffered in memory: ACME messages are small JSON
    /// documents and PEM chains.
    fn request(
        &self,
        req: http::Request<BodyWrapper<Bytes>>,
    ) -> Pin<Box<dyn Future<Output = Result<BytesResponse, instant_acme::Error>> + Send>> {
        let client = self.0.clone();
        Box::pin(async move {
            let other = |e: Box<dyn std::error::Error + Send + Sync>| instant_acme::Error::Other(e);
            let (parts, body) = req.into_parts();
            let body = body.collect().await.map(|b| b.to_bytes()).unwrap_or_default();
            let res = client
                .request(parts.method, parts.uri.to_string())
                .headers(parts.headers)
                .body(body)
                .send()
                .await
                .map_err(|e| other(Box::new(e)))?;
            let mut builder = http::Response::builder().status(res.status());
            if let Some(h) = builder.headers_mut() {
                *h = res.headers().clone();
            }
            let bytes = res.bytes().await.map_err(|e| other(Box::new(e)))?;
            let (parts, ()) = builder.body(()).map_err(|e| other(Box::new(e)))?.into_parts();
            Ok(BytesResponse { parts, body: Box::new(bytes) })
        })
    }
}

/// Extracts `(notBefore, notAfter)` (unix seconds) of the first certificate
/// of a PEM bundle. Minimal DER walk, enough for X.509 certificates.
fn first_certificate_validity(pem: &str) -> Option<(i64, i64)> {
    use base64::Engine;
    let start = pem.find("-----BEGIN CERTIFICATE-----")? + "-----BEGIN CERTIFICATE-----".len();
    let end = start + pem[start..].find("-----END CERTIFICATE-----")?;
    let b64: String = pem[start..end].chars().filter(|c| !c.is_whitespace()).collect();
    let der = base64::engine::general_purpose::STANDARD.decode(b64).ok()?;

    let (_, cert, _) = der_element(&der)?; // Certificate ::= SEQUENCE
    let (_, tbs, _) = der_element(cert)?; // TBSCertificate ::= SEQUENCE
    let mut rest = tbs;
    let (tag, _, after) = der_element(rest)?;
    if tag == 0xa0 {
        rest = after; // [0] version
    }
    for _ in 0..3 {
        rest = der_element(rest)?.2; // serialNumber, signature, issuer
    }
    let (_, validity, _) = der_element(rest)?;
    let (t1, v1, after) = der_element(validity)?;
    let (t2, v2, _) = der_element(after)?;
    Some((der_time(t1, v1)?, der_time(t2, v2)?))
}

/// Splits one DER element: `(tag, content, remaining input)`.
///
/// Single byte tags and definite lengths of up to 4 bytes only, which covers
/// certificates. Truncated input yields `None`.
fn der_element(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let tag = *input.first()?;
    let first = *input.get(1)? as usize;
    let (len, header) = if first < 0x80 {
        (first, 2)
    } else {
        let n = first & 0x7f;
        if n == 0 || n > 4 {
            return None;
        }
        let mut len = 0usize;
        for i in 0..n {
            len = (len << 8) | *input.get(2 + i)? as usize;
        }
        (len, 2 + n)
    };
    let content = input.get(header..header + len)?;
    Some((tag, content, &input[header + len..]))
}

/// Decodes UTCTime (0x17) / GeneralizedTime (0x18) values.
///
/// Only UTC (`Z`) times are accepted, as RFC 5280 requires. Two digit years
/// 50-99 mean 19xx and 00-49 mean 20xx (RFC 5280); fractional seconds are
/// ignored.
fn der_time(tag: u8, v: &[u8]) -> Option<i64> {
    let s = std::str::from_utf8(v).ok()?.strip_suffix('Z')?;
    let full = match tag {
        0x17 => {
            let yy: i32 = s.get(0..2)?.parse().ok()?;
            format!("{}{}", if yy >= 50 { 1900 + yy } else { 2000 + yy }, s.get(2..)?)
        }
        0x18 => s.to_string(),
        _ => return None,
    };
    chrono::NaiveDateTime::parse_from_str(full.get(0..14)?, "%Y%m%d%H%M%S").ok().map(|t| t.and_utc().timestamp())
}

#[cfg(test)]
mod tests {
    use super::*;

    // Self-signed test certificate, valid 2026-01-01 .. 2026-04-01 (90 days).
    fn sample() -> String {
        let key = rcgen_key();
        let mut params = rcgen::CertificateParams::new(vec!["node.example.com".into()]).unwrap();
        params.not_before = rcgen::date_time_ymd(2026, 1, 1);
        params.not_after = rcgen::date_time_ymd(2026, 4, 1);
        params.self_signed(&key).unwrap().pem()
    }

    fn rcgen_key() -> rcgen::KeyPair {
        rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap()
    }

    #[test]
    fn parses_validity() {
        let (nb, na) = first_certificate_validity(&sample()).unwrap();
        assert_eq!(
            nb,
            chrono::NaiveDate::from_ymd_opt(2026, 1, 1).unwrap().and_hms_opt(0, 0, 0).unwrap().and_utc().timestamp()
        );
        assert_eq!(na - nb, 90 * 86400);
    }

    #[test]
    fn renewal_threshold() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("c.pem");
        assert!(needs_renewal(&p), "missing certificate");
        std::fs::write(&p, sample()).unwrap();
        assert!(needs_renewal(&p), "expired certificate");
        std::fs::write(&p, "garbage").unwrap();
        assert!(needs_renewal(&p));
    }

    #[test]
    fn hostnames() {
        assert!(valid_hostname("node-1.example.com"));
        assert!(!valid_hostname("../etc"));
        assert!(!valid_hostname("a/b"));
        assert!(!valid_hostname(""));
        assert!(!valid_hostname("-bad.example.com"));
    }
}
