//! Daemon configuration (`/etc/photon/config.yml`).
//!
//! The layout is intentionally compatible with the node configuration that
//! panels generate, so a configuration produced by Photon Panel (or copied from
//! a "configure" token) can be dropped in as is. Every key has a sane default.
//!
//! Every struct is `#[serde(default)]`: missing keys take their default and
//! unknown keys are ignored, so files written by other Wings-compatible tools
//! load unchanged. Some keys are accepted only for that compatibility and
//! have no effect; their documentation says so.
//!
//! The loaded configuration lives in a process-wide `Arc` snapshot (see
//! [`get`]). The daemon changes it at boot (discovered uid/gid, timezone,
//! Docker network gateway, ACME certificate paths) and when the Panel pushes
//! a new configuration (`POST /api/update`). Writers replace the whole
//! snapshot; readers never see a partial update.

mod docker;

pub use docker::*;

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock, RwLock};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

pub const DEFAULT_CONFIG_PATH: &str = "/etc/photon/config.yml";

static CONFIG: OnceLock<RwLock<Arc<Config>>> = OnceLock::new();
static CONFIG_PATH: OnceLock<PathBuf> = OnceLock::new();

/// Returns the currently loaded configuration.
///
/// The returned `Arc` is a cheap snapshot: callers should not hold it for a
/// long time if they want to observe configuration updates.
pub fn get() -> Arc<Config> {
    CONFIG.get_or_init(|| RwLock::new(Arc::new(Config::default()))).read().expect("config lock poisoned").clone()
}

/// Replaces the global configuration (in memory only).
pub fn set(cfg: Config) {
    let lock = CONFIG.get_or_init(|| RwLock::new(Arc::new(Config::default())));
    *lock.write().expect("config lock poisoned") = Arc::new(cfg);
}

/// Applies a mutation to the global configuration and returns the new
/// snapshot. The change is in memory only (see [`save_current`]).
///
/// `f` runs on a copy while the write lock is held, so concurrent updates
/// are serialised. It must not call [`get`], [`set`] or [`update`]: the lock
/// is not reentrant and the call would deadlock.
pub fn update<F: FnOnce(&mut Config)>(f: F) -> Arc<Config> {
    let lock = CONFIG.get_or_init(|| RwLock::new(Arc::new(Config::default())));
    let mut guard = lock.write().expect("config lock poisoned");
    let mut next = (**guard).clone();
    f(&mut next);
    *guard = Arc::new(next);
    guard.clone()
}

/// Path of the configuration file that was loaded.
pub fn path() -> PathBuf {
    CONFIG_PATH.get().cloned().unwrap_or_else(|| PathBuf::from(DEFAULT_CONFIG_PATH))
}

/// Records the path of the configuration file, used by [`path`] and
/// [`save_current`]. Only the first call has an effect.
pub fn set_path(p: PathBuf) {
    let _ = CONFIG_PATH.set(p);
}

/// Persists the current global configuration to disk.
pub fn save_current() -> Result<()> {
    get().save(&path())
}

/// Root of `config.yml`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    /// Enables debug logging (also enabled by `--debug`).
    pub debug: bool,
    /// Value of the `Service` label set on server and installer containers.
    /// An empty value is replaced by `Photon` when loading.
    pub app_name: String,
    /// Unique identifier of this node.
    pub uuid: String,
    /// Identifier of the token used to authenticate against the Panel.
    pub token_id: String,
    /// Secret token shared with the Panel. Used to authenticate API requests
    /// and to sign/verify JWTs.
    pub token: String,
    pub api: ApiConfiguration,
    pub system: SystemConfiguration,
    pub docker: DockerConfiguration,
    pub throttles: ConsoleThrottles,
    /// Base URL of the Panel (e.g. `https://panel.example.com`). Surrounding
    /// whitespace and trailing slashes are removed when loading. Its origin
    /// is always allowed to use the websocket and the API from a browser.
    pub remote: String,
    pub remote_query: RemoteQueryConfiguration,
    /// Host directories that eggs/servers are allowed to mount. A mount source
    /// must be absolute, contain no `..` and be equal to or below one of these
    /// paths; other mounts are dropped with a warning. Empty allows none.
    pub allowed_mounts: Vec<String>,
    /// Extra origins allowed to connect to the websocket / API from a browser,
    /// compared exactly (trailing slash ignored). `*` allows any origin.
    pub allowed_origins: Vec<String>,
    /// Sends `Access-Control-Allow-Private-Network: true` on CORS preflights.
    pub allow_cors_private_network: bool,
    /// Ignores configuration pushed by the Panel through `POST /api/update`.
    /// When `false`, a pushed configuration is merged into the current one,
    /// validated and saved to disk. The discovered uid/gid are kept, as are
    /// the current timezone when the Panel sends none and the local
    /// certificate paths while TLS stays enabled.
    pub ignore_panel_config_updates: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            debug: false,
            app_name: "Photon".into(),
            uuid: String::new(),
            token_id: String::new(),
            token: String::new(),
            api: ApiConfiguration::default(),
            system: SystemConfiguration::default(),
            docker: DockerConfiguration::default(),
            throttles: ConsoleThrottles::default(),
            remote: String::new(),
            remote_query: RemoteQueryConfiguration::default(),
            allowed_mounts: Vec::new(),
            allowed_origins: Vec::new(),
            allow_cors_private_network: false,
            ignore_panel_config_updates: false,
        }
    }
}

/// HTTP API listener (`api`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ApiConfiguration {
    /// IP address the API listens on (IPv4 or IPv6, brackets optional). Host
    /// names are not resolved.
    pub host: String,
    pub port: u16,
    pub ssl: SslConfiguration,
    /// Disables the "pull remote file" feature entirely.
    pub disable_remote_download: bool,
    /// Optional allowlist for remote downloads. When empty any public address
    /// is allowed. Otherwise only the listed destinations are: IP/CIDR rules
    /// match the resolved address (the only way to reach private networks),
    /// host rules (`example.com`, also covering subdomains) allow the public
    /// addresses of matching hosts.
    pub remote_download_allowlist: Vec<String>,
    /// Maximum size of an uploaded file, in MiB. Values below 1 are treated
    /// as 1 MiB (there is no "unlimited").
    pub upload_limit: u64,
    /// Reverse proxies (IPs or CIDRs) allowed to set `X-Forwarded-For` /
    /// `X-Real-IP`. The client address is the rightmost forwarded entry that
    /// is not a trusted proxy. Empty trusts no proxy: the peer address is
    /// used.
    pub trusted_proxies: Vec<String>,
    /// Number of worker threads of the async runtime (0 = automatic: the CPU
    /// count clamped to 2..=4). Read once at startup.
    pub worker_threads: usize,
}

impl Default for ApiConfiguration {
    fn default() -> Self {
        Self {
            host: "0.0.0.0".into(),
            port: 8080,
            ssl: SslConfiguration::default(),
            disable_remote_download: false,
            remote_download_allowlist: Vec::new(),
            upload_limit: 100,
            trusted_proxies: Vec::new(),
            worker_threads: 0,
        }
    }
}

/// TLS of the HTTP API (`api.ssl`). With `--auto-tls`, these fields are set
/// to the ACME certificate at startup.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct SslConfiguration {
    pub enabled: bool,
    /// Path of the PEM certificate chain. Required when `enabled`.
    pub cert: String,
    /// Path of the PEM private key. Required when `enabled`.
    pub key: String,
}

/// Requests made to the Panel (`remote_query`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct RemoteQueryConfiguration {
    /// Timeout of requests made to the Panel, in seconds (at least 5; `0` is
    /// reset to 30 when loading).
    pub timeout: u64,
    /// Number of servers fetched per page when booting (`0` is reset to 50
    /// when loading).
    pub boot_servers_per_page: u32,
}

impl Default for RemoteQueryConfiguration {
    fn default() -> Self {
        Self { timeout: 30, boot_servers_per_page: 50 }
    }
}

/// Console flood protection (`throttles`). Within each window, output beyond
/// either limit is dropped (not delayed) and a single warning is sent to the
/// console. Startup detection still sees dropped lines.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ConsoleThrottles {
    /// When `false`, every console line is forwarded.
    pub enabled: bool,
    /// Maximum number of lines allowed per `line_reset_interval` (values
    /// below 1 count as 1).
    pub lines: u64,
    /// Maximum number of bytes allowed per `line_reset_interval`, so that
    /// huge lines or binary output cannot flood the websockets. 0 means
    /// `lines` x 256.
    pub bytes: u64,
    /// Window of the throttle, in milliseconds (`0` is reset to 100 when
    /// loading).
    pub line_reset_interval: u64,
}

impl ConsoleThrottles {
    /// Effective byte limit per window, resolving `bytes = 0`.
    pub fn byte_limit(&self) -> u64 {
        if self.bytes > 0 { self.bytes } else { self.lines.max(1).saturating_mul(256) }
    }
}

impl Default for ConsoleThrottles {
    fn default() -> Self {
        Self { enabled: true, lines: 2000, bytes: 0, line_reset_interval: 100 }
    }
}

/// Host paths, system user and background tasks (`system`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SystemConfiguration {
    /// Root directory of the daemon's own data (`states.json`,
    /// `activity.jsonl`, ACME certificate cache). Must be absolute.
    pub root_directory: String,
    /// Directory of `daemon.log` and of the installation logs (`install/`).
    pub log_directory: String,
    /// Directory containing the server volumes, one `<data>/<server uuid>`
    /// directory per server. Must be absolute.
    pub data: String,
    /// Directory used to store transfer archives.
    pub archive_directory: String,
    /// Directory used to store local backups (`<backup_directory>/<server>/`).
    /// Must be absolute.
    pub backup_directory: String,
    /// Directory for temporary files (installation scripts, S3 uploads...).
    pub tmp_directory: String,
    /// System user owning the server files. Created at boot if missing
    /// (unless rootless mode is enabled).
    pub username: String,
    /// Timezone passed to the containers (`TZ`). Empty means detected from
    /// the host at boot (see `system::configure_timezone`).
    pub timezone: String,
    pub user: SystemUser,
    pub passwd: PasswdConfiguration,
    pub machine_id: MachineIdConfiguration,
    /// Interval (seconds) between two disk usage computations of a server.
    /// Between two walks, usage is tracked incrementally. `0` is reset to 150
    /// when loading.
    pub disk_check_interval: u64,
    /// Interval (seconds) between two flushes of activity logs to the Panel
    /// (at least 5).
    pub activity_send_interval: u64,
    /// Maximum number of activity entries sent per request (at least 1).
    pub activity_send_count: usize,
    /// Fixes file ownership of every server on boot (recursive chown to
    /// `user.uid`/`user.gid`).
    pub check_permissions_on_boot: bool,
    /// Installs a logrotate configuration for the daemon logs, unless one
    /// already exists or `/etc/logrotate.d` is missing.
    pub enable_log_rotate: bool,
    /// Number of console lines sent to a websocket when it requests logs (at
    /// least 1).
    pub websocket_log_count: u32,
    pub sftp: SftpConfiguration,
    pub crash_detection: CrashDetection,
    pub backups: Backups,
    pub transfers: Transfers,
    /// `auto`, `openat2` or `openat` (kept for compatibility, Photon always
    /// uses `openat2` when the kernel supports it).
    pub openat_mode: String,
}

impl Default for SystemConfiguration {
    fn default() -> Self {
        Self {
            root_directory: "/var/lib/photon".into(),
            log_directory: "/var/log/photon".into(),
            data: "/var/lib/photon/volumes".into(),
            archive_directory: "/var/lib/photon/archives".into(),
            backup_directory: "/var/lib/photon/backups".into(),
            tmp_directory: "/tmp/photon".into(),
            username: "photon".into(),
            timezone: String::new(),
            user: SystemUser::default(),
            passwd: PasswdConfiguration::default(),
            machine_id: MachineIdConfiguration::default(),
            disk_check_interval: 150,
            activity_send_interval: 60,
            activity_send_count: 100,
            check_permissions_on_boot: true,
            enable_log_rotate: true,
            websocket_log_count: 150,
            sftp: SftpConfiguration::default(),
            crash_detection: CrashDetection::default(),
            backups: Backups::default(),
            transfers: Transfers::default(),
            openat_mode: "auto".into(),
        }
    }
}

/// Owner of server files (`system.user`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct SystemUser {
    pub rootless: RootlessConfiguration,
    /// Owner of server files and, outside rootless mode, user of container
    /// processes. Resolved at boot from `username` (or the daemon's own ids
    /// in rootless mode): values in the file or pushed by the Panel are
    /// overwritten.
    pub uid: u32,
    /// Group of `uid`, resolved the same way.
    pub gid: u32,
}

/// Rootless mode (`system.user.rootless`), for a daemon running without root
/// privileges (typically with rootless Docker).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct RootlessConfiguration {
    /// Uses the daemon's own uid/gid as file owner and skips the creation of
    /// the system user.
    pub enabled: bool,
    /// User container processes run as in rootless mode.
    pub container_uid: u32,
    /// Group container processes run as in rootless mode.
    pub container_gid: u32,
}

/// Generated account files for containers (`system.passwd`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct PasswdConfiguration {
    /// Mounts generated `/etc/passwd` and `/etc/group` files in containers.
    pub enable: bool,
    /// Host directory where the `passwd` and `group` files are written.
    pub directory: String,
}

impl Default for PasswdConfiguration {
    fn default() -> Self {
        Self { enable: false, directory: "/run/photon/etc".into() }
    }
}

/// Per-server machine ids (`system.machine_id`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct MachineIdConfiguration {
    /// Mounts a per-server `/etc/machine-id` in containers.
    pub enable: bool,
    /// Host directory holding one machine-id file per server, named after the
    /// server UUID.
    pub directory: String,
}

impl Default for MachineIdConfiguration {
    fn default() -> Self {
        Self { enable: true, directory: "/run/photon/machine-id".into() }
    }
}

/// Built-in SFTP server (`system.sftp`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SftpConfiguration {
    /// Address the SFTP server listens on (an IP address, or a host name
    /// resolved at startup).
    pub bind_address: String,
    /// Listen port (`0` picks a free port).
    pub bind_port: u16,
    /// Forces every SFTP session to be read only.
    pub read_only: bool,
    /// Maximum concurrent SFTP sessions per user (0 = unlimited).
    pub max_connections_per_user: u32,
    /// Maximum concurrent unauthenticated connections per IP (0 = unlimited).
    pub max_authenticating_connections_per_ip: u32,
}

impl Default for SftpConfiguration {
    fn default() -> Self {
        Self {
            bind_address: "0.0.0.0".into(),
            bind_port: 2022,
            read_only: false,
            max_connections_per_user: 0,
            max_authenticating_connections_per_ip: 10,
        }
    }
}

/// Automatic restart of crashed servers (`system.crash_detection`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct CrashDetection {
    /// Restarts servers whose process exits without being stopped through the
    /// daemon. Each server can also opt out in its own configuration.
    pub enabled: bool,
    /// Treats an exit code of 0 as a crash when the server was not stopped
    /// through the daemon. An out-of-memory kill is always a crash.
    pub detect_clean_exit_as_crash: bool,
    /// Minimum time (seconds) between two automatic restarts: a server that
    /// crashes again sooner is left offline, to avoid restart loops.
    pub timeout: u64,
}

impl Default for CrashDetection {
    fn default() -> Self {
        Self { enabled: true, detect_clean_exit_as_crash: true, timeout: 60 }
    }
}

/// Backups (`system.backups`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Backups {
    /// Write speed limit when creating a backup, in MiB/s (0 = unlimited),
    /// measured on the compressed archive.
    pub write_limit: u64,
    /// `none`, `best_speed` or `best_compression` (see
    /// [`Backups::gzip_level`]). Also used for transfers and for archives
    /// created through the file manager.
    pub compression_level: String,
    /// Hosts the daemon is allowed to download backups from when restoring a
    /// remote (S3) backup. An entry matches the host itself and its
    /// subdomains. Empty allows any host.
    pub restore_host_allowlist: Vec<String>,
    /// Deletes the local backups of a server when the server is deleted
    /// (unless the Panel asks to keep them with `?keep_backups=true`).
    pub remove_backups_on_server_delete: bool,
}

impl Default for Backups {
    fn default() -> Self {
        Self {
            write_limit: 0,
            compression_level: "best_speed".into(),
            restore_host_allowlist: Vec::new(),
            remove_backups_on_server_delete: false,
        }
    }
}

impl Backups {
    /// Maps the textual compression level to a gzip level: `none` = 0,
    /// `best_compression` = 9, anything else (including `best_speed` and
    /// unknown values) = 1.
    pub fn gzip_level(&self) -> u32 {
        match self.compression_level.as_str() {
            "none" => 0,
            "best_compression" => 9,
            _ => 1,
        }
    }
}

/// Server transfers between nodes (`system.transfers`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Transfers {
    /// Upload speed limit when transferring a server, in MiB/s (0 = unlimited).
    /// Applied by the source node to the compressed archive it sends; the key
    /// name comes from the Wings format.
    pub download_limit: u64,
}

impl Config {
    /// Loads a configuration file from disk.
    pub fn load(path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("unable to read configuration file {}", path.display()))?;
        Self::parse(&raw).with_context(|| format!("unable to parse configuration file {}", path.display()))
    }

    /// Parses the content of a configuration file and normalises it, as
    /// [`Config::load`] does.
    pub fn parse(raw: &str) -> Result<Self> {
        let mut cfg: Config = serde_yaml::from_str(raw)?;
        cfg.normalize();
        Ok(cfg)
    }

    /// Writes the configuration to disk (see [`write_atomic`]).
    pub fn save(&self, path: &Path) -> Result<()> {
        let data = serde_yaml::to_string(self).context("unable to serialize configuration")?;
        write_atomic(path, data.as_bytes())
    }

    /// Cleans up values that are commonly entered in a slightly wrong format,
    /// and resets to their default the zero values that would make no sense
    /// (intervals, timeouts, page size). Called after loading and on Panel
    /// updates.
    pub fn normalize(&mut self) {
        self.remote = self.remote.trim().trim_end_matches('/').to_string();
        if self.app_name.trim().is_empty() {
            self.app_name = "Photon".into();
        }
        if self.throttles.line_reset_interval == 0 {
            self.throttles.line_reset_interval = 100;
        }
        if self.remote_query.timeout == 0 {
            self.remote_query.timeout = 30;
        }
        if self.remote_query.boot_servers_per_page == 0 {
            self.remote_query.boot_servers_per_page = 50;
        }
        if self.system.disk_check_interval == 0 {
            self.system.disk_check_interval = 150;
        }
    }

    /// Validates that the configuration contains what the daemon needs to boot.
    /// Fatal problems are returned as an error; the `Ok` value lists
    /// non-fatal warnings to log.
    pub fn validate(&self) -> Result<Vec<String>> {
        if self.token.is_empty() || self.token_id.is_empty() {
            bail!("the node token is missing (token / token_id), run `photon-daemon configure`");
        }
        if self.remote.is_empty() {
            bail!("the Panel URL (remote) is missing, run `photon-daemon configure`");
        }
        self.validate_values()
    }

    /// The checks of [`Config::validate`] that apply to the values present,
    /// without requiring the node token and the Panel URL. A configuration
    /// written by `config init` has neither and is filled in one `config set`
    /// at a time, which must still refuse malformed values.
    pub fn validate_values(&self) -> Result<Vec<String>> {
        let mut warnings = Vec::new();
        if !self.remote.is_empty() && !(self.remote.starts_with("http://") || self.remote.starts_with("https://")) {
            bail!("the Panel URL must start with http:// or https:// (got {:?})", self.remote);
        }
        if self.api.ssl.enabled && (self.api.ssl.cert.is_empty() || self.api.ssl.key.is_empty()) {
            bail!("api.ssl is enabled but api.ssl.cert / api.ssl.key are not set");
        }
        if self.remote.starts_with("http://") {
            warnings.push("the Panel is reached over plain HTTP, tokens are sent unencrypted".into());
        }
        if !self.token.is_empty() && self.token.len() < 32 {
            warnings.push("the node token is unusually short".into());
        }
        for dir in [&self.system.root_directory, &self.system.data, &self.system.backup_directory] {
            if !dir.starts_with('/') {
                bail!("system directories must be absolute paths (got {dir:?})");
            }
        }
        match self.system.backups.compression_level.as_str() {
            "none" | "best_speed" | "best_compression" => {}
            other => {
                warnings.push(format!("unknown system.backups.compression_level {other:?}, falling back to best_speed"))
            }
        }
        Ok(warnings)
    }

    /// Value of the `Authorization` header used for Panel requests.
    pub fn panel_authorization(&self) -> String {
        format!("Bearer {}.{}", self.token_id, self.token)
    }

    /// Directory of the per-server installation logs.
    pub fn install_log_directory(&self) -> PathBuf {
        Path::new(&self.system.log_directory).join("install")
    }

    /// Last known state of every server, used to restart servers that were
    /// running when the node boots.
    pub fn states_file(&self) -> PathBuf {
        Path::new(&self.system.root_directory).join("states.json")
    }

    /// Activity entries waiting to be sent to the Panel (one JSON object per
    /// line).
    pub fn activity_file(&self) -> PathBuf {
        Path::new(&self.system.root_directory).join("activity.jsonl")
    }

    /// Daemon log file.
    pub fn daemon_log_file(&self) -> PathBuf {
        Path::new(&self.system.log_directory).join("daemon.log")
    }

    /// Returns a copy of the configuration with secrets masked (node token and
    /// registry passwords), for display by `config show` and `config get`.
    pub fn redacted(&self) -> Config {
        let mut c = self.clone();
        if !c.token.is_empty() {
            c.token = mask(&c.token);
        }
        for r in c.docker.registries.values_mut() {
            r.password = mask(&r.password);
        }
        c
    }

    /// Returns the configuration as a generic JSON value, used to resolve
    /// `{{config.*}}` placeholders in egg configuration files.
    ///
    /// Those files end up in the server directory, readable by the server
    /// owner, so secrets (node token, registry credentials, TLS key path) are
    /// removed: a malicious egg must not be able to exfiltrate them.
    pub fn as_json(&self) -> serde_json::Value {
        let mut v = serde_json::to_value(self).unwrap_or(serde_json::Value::Null);
        if let Some(root) = v.as_object_mut() {
            root.remove("token");
            root.remove("token_id");
            if let Some(docker) = root.get_mut("docker").and_then(|d| d.as_object_mut()) {
                docker.remove("registries");
            }
            if let Some(api) = root.get_mut("api").and_then(|d| d.as_object_mut()) {
                api.remove("ssl");
            }
        }
        v
    }
}

#[cfg(test)]
mod secrets_tests {
    #[test]
    fn placeholders_never_expose_secrets() {
        let mut c = super::Config { token: "very-secret".into(), token_id: "tid".into(), ..Default::default() };
        c.docker
            .registries
            .insert("r".into(), super::RegistryConfiguration { username: "u".into(), password: "pw".into() });
        let s = c.as_json().to_string();
        assert!(!s.contains("very-secret") && !s.contains("\"pw\"") && !s.contains("tid"));
        assert!(c.as_json()["docker"]["network"]["interface"].is_string());
    }
}

/// Replaces the configuration file at `path` with `data`, atomically and with
/// mode `0600` since it holds the node token: the content goes to a sibling
/// file with the `.yml.tmp` extension, is synced, then renamed over the
/// target, so a crash leaves either the old or the new file. Missing parent
/// directories are created.
pub fn write_atomic(path: &Path, data: &[u8]) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).with_context(|| format!("unable to create directory {}", parent.display()))?;
    }
    let tmp = path.with_extension("yml.tmp");
    // A temporary file left behind by an interrupted write keeps its owner and
    // mode, and the rename would carry them over to the configuration: always
    // start from a new file (`create_new` also refuses to follow a symlink).
    match std::fs::remove_file(&tmp) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e).with_context(|| format!("unable to remove {}", tmp.display())),
    }
    {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)
            .with_context(|| format!("unable to write {}", tmp.display()))?;
        // The creation mode is filtered by the umask.
        f.set_permissions(std::fs::Permissions::from_mode(0o600))
            .with_context(|| format!("unable to set the permissions of {}", tmp.display()))?;
        f.write_all(data)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, path).with_context(|| format!("unable to write {}", path.display()))?;
    Ok(())
}

/// Keeps the first four characters followed by a fixed run of asterisks, so
/// the secret can be recognised without revealing its length.
fn mask(s: &str) -> String {
    if s.is_empty() {
        return String::new();
    }
    let keep = s.chars().take(4).collect::<String>();
    format!("{keep}{}", "*".repeat(12))
}

/// Sets the dotted `key` (e.g. `api.port`) to `value` in a YAML document,
/// creating missing intermediate mappings. Fails when an intermediate value
/// exists but is not a mapping. Used by the `config set` command.
pub fn yaml_set(root: &mut serde_yaml::Value, key: &str, value: serde_yaml::Value) -> Result<()> {
    let mut cur = root;
    let parts: Vec<&str> = key.split('.').collect();
    for (i, part) in parts.iter().enumerate() {
        let map = match cur {
            serde_yaml::Value::Mapping(m) => m,
            _ => bail!("{} is not a mapping", parts[..i].join(".")),
        };
        let k = serde_yaml::Value::String(part.to_string());
        if i == parts.len() - 1 {
            map.insert(k, value);
            return Ok(());
        }
        if !map.contains_key(&k) {
            map.insert(k.clone(), serde_yaml::Value::Mapping(Default::default()));
        }
        cur = map.get_mut(&k).expect("inserted above");
    }
    Ok(())
}

/// Looks up a dotted key in a YAML document. Numeric parts index sequences
/// (`allowed_mounts.0`).
pub fn yaml_get<'a>(root: &'a serde_yaml::Value, key: &str) -> Option<&'a serde_yaml::Value> {
    let mut cur = root;
    for part in key.split('.') {
        cur = match cur {
            serde_yaml::Value::Mapping(m) => m.get(serde_yaml::Value::String(part.to_string()))?,
            serde_yaml::Value::Sequence(s) => s.get(part.parse::<usize>().ok()?)?,
            _ => return None,
        };
    }
    Some(cur)
}

/// Converts loosely typed CLI input into the most appropriate YAML scalar
/// (`8080` becomes a number, `true` a boolean). Input that does not parse,
/// or parses as a mapping, is kept as a plain string; sequences (`[a, b]`)
/// are accepted.
pub fn parse_scalar(input: &str) -> serde_yaml::Value {
    serde_yaml::from_str::<serde_yaml::Value>(input)
        .ok()
        .filter(|v| !matches!(v, serde_yaml::Value::Mapping(_)))
        .unwrap_or_else(|| serde_yaml::Value::String(input.to_string()))
}

/// Registry credentials (`docker.registries`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct RegistryConfiguration {
    pub username: String,
    /// Secret: masked by [`Config::redacted`] and removed from
    /// [`Config::as_json`].
    pub password: String,
}

/// Registry credentials keyed by registry host. A key is used for an image
/// whose reference starts with it (e.g. `ghcr.io` for `ghcr.io/org/image`).
pub type Registries = HashMap<String, RegistryConfiguration>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_panel_generated_config() {
        let raw = r#"
debug: false
uuid: 0e8e9f63-8d4c-4d2b-a7a0-4c3bd4a6c111
token_id: abcdefghijklmnop
token: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
api:
  host: 0.0.0.0
  port: 8080
  ssl:
    enabled: false
    cert: /etc/letsencrypt/live/node/fullchain.pem
    key: /etc/letsencrypt/live/node/privkey.pem
  upload_limit: 100
system:
  data: /var/lib/photon/volumes
  sftp:
    bind_port: 2022
allowed_mounts: []
remote: 'https://panel.example.com/'
"#;
        let mut cfg: Config = serde_yaml::from_str(raw).unwrap();
        cfg.normalize();
        assert_eq!(cfg.remote, "https://panel.example.com");
        assert_eq!(cfg.api.port, 8080);
        assert_eq!(cfg.system.sftp.bind_port, 2022);
        assert_eq!(cfg.system.sftp.bind_address, "0.0.0.0");
        assert_eq!(cfg.docker.network.name, "photon_nw");
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn yaml_set_and_get() {
        let mut v: serde_yaml::Value = serde_yaml::from_str("api:\n  port: 8080\n").unwrap();
        yaml_set(&mut v, "api.port", parse_scalar("9090")).unwrap();
        yaml_set(&mut v, "system.sftp.bind_port", parse_scalar("2222")).unwrap();
        assert_eq!(yaml_get(&v, "api.port").unwrap().as_u64(), Some(9090));
        assert_eq!(yaml_get(&v, "system.sftp.bind_port").unwrap().as_u64(), Some(2222));
        let c: Config = serde_yaml::from_value(v).unwrap();
        assert_eq!(c.api.port, 9090);
    }

    #[test]
    fn save_replaces_stale_temp_file_with_private_one() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.yml");
        let tmp = dir.path().join("config.yml.tmp");
        std::fs::write(&tmp, "stale").unwrap();
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o644)).unwrap();

        let cfg = Config { token: "secret".into(), ..Default::default() };
        cfg.save(&path).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        assert!(!tmp.exists());
        assert_eq!(Config::load(&path).unwrap().token, "secret");
    }

    #[test]
    fn validate_values_skips_only_missing_credentials() {
        let fresh = Config::default();
        assert!(fresh.validate().is_err());
        assert!(fresh.validate_values().is_ok());

        let bad_remote = Config { remote: "ftp://panel.example.com".into(), ..Default::default() };
        assert!(bad_remote.validate_values().is_err());
        let mut ssl = Config::default();
        ssl.api.ssl.enabled = true;
        assert!(ssl.validate_values().is_err());
    }
}
