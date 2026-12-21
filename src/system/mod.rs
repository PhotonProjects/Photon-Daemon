//! Host system helpers: system information, the daemon user, timezone,
//! directories, logrotate.

use std::path::Path;

use anyhow::{Context, Result, bail};
use serde::Serialize;

use crate::config::{self, Config};

/// Architecture name as used by the Go toolchain (what panels expect).
pub fn arch() -> &'static str {
    match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        "x86" => "386",
        "arm" => "arm",
        other => other,
    }
}

pub fn kernel_version() -> String {
    let u = rustix::system::uname();
    u.release().to_string_lossy().to_string()
}

pub fn hostname() -> String {
    let u = rustix::system::uname();
    u.nodename().to_string_lossy().to_string()
}

pub fn cpu_count() -> usize {
    std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1)
}

/// Pretty name of the operating system (`/etc/os-release`).
pub fn os_name() -> String {
    std::fs::read_to_string("/etc/os-release")
        .ok()
        .and_then(|s| s.lines().find_map(|l| l.strip_prefix("PRETTY_NAME=")).map(|v| v.trim_matches('"').to_string()))
        .unwrap_or_else(|| "Linux".into())
}

#[derive(Debug, Serialize)]
pub struct Information {
    pub architecture: &'static str,
    pub cpu_count: usize,
    pub kernel_version: String,
    pub os: &'static str,
    pub version: &'static str,
}

pub fn information() -> Information {
    Information {
        architecture: arch(),
        cpu_count: cpu_count(),
        kernel_version: kernel_version(),
        os: std::env::consts::OS,
        version: crate::VERSION,
    }
}

fn meminfo() -> std::collections::HashMap<String, u64> {
    let mut m = std::collections::HashMap::new();
    if let Ok(s) = std::fs::read_to_string("/proc/meminfo") {
        for line in s.lines() {
            let mut it = line.split_whitespace();
            if let (Some(k), Some(v)) = (it.next(), it.next())
                && let Ok(v) = v.parse::<u64>()
            {
                m.insert(k.trim_end_matches(':').to_string(), v * 1024);
            }
        }
    }
    m
}

pub fn total_memory() -> u64 {
    meminfo().get("MemTotal").copied().unwrap_or(0)
}

/// Reads aggregated CPU time counters (busy, total) from `/proc/stat`.
fn cpu_times() -> Option<(u64, u64)> {
    let s = std::fs::read_to_string("/proc/stat").ok()?;
    let line = s.lines().next()?;
    let vals: Vec<u64> = line.split_whitespace().skip(1).filter_map(|v| v.parse().ok()).collect();
    if vals.len() < 4 {
        return None;
    }
    let idle = vals[3] + vals.get(4).copied().unwrap_or(0);
    let total: u64 = vals.iter().take(8).sum();
    Some((total - idle, total))
}

#[derive(Debug, Serialize)]
pub struct Utilization {
    pub memory_total: u64,
    pub memory_used: u64,
    pub swap_total: u64,
    pub swap_used: u64,
    pub load_average1: f64,
    pub load_average5: f64,
    pub load_average15: f64,
    pub cpu_percent: f64,
    pub disk_total: u64,
    pub disk_used: u64,
    pub disk_details: Vec<DiskDetails>,
}

#[derive(Debug, Serialize)]
pub struct DiskDetails {
    pub path: String,
    pub device: String,
    pub total_space: u64,
    pub used_space: u64,
}

fn disk_usage(path: &str) -> Option<(u64, u64)> {
    let st = rustix::fs::statvfs(path).ok()?;
    let total = st.f_blocks * st.f_frsize;
    let free = st.f_bfree * st.f_frsize;
    Some((total, total.saturating_sub(free)))
}

/// Host resource utilisation (samples the CPU over 250ms).
pub async fn utilization() -> Utilization {
    let before = cpu_times();
    tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    let after = cpu_times();
    let cpu_percent = match (before, after) {
        (Some((b1, t1)), Some((b2, t2))) if t2 > t1 => {
            ((b2 - b1) as f64 / (t2 - t1) as f64 * 100.0 * 100.0).round() / 100.0
        }
        _ => 0.0,
    };
    let m = meminfo();
    let total = m.get("MemTotal").copied().unwrap_or(0);
    let avail = m.get("MemAvailable").copied().unwrap_or(0);
    let swap_total = m.get("SwapTotal").copied().unwrap_or(0);
    let swap_free = m.get("SwapFree").copied().unwrap_or(0);
    let load: Vec<f64> = std::fs::read_to_string("/proc/loadavg")
        .unwrap_or_default()
        .split_whitespace()
        .take(3)
        .filter_map(|v| v.parse().ok())
        .collect();
    let data = config::get().system.data.clone();
    let (disk_total, disk_used) = disk_usage(&data).or_else(|| disk_usage("/")).unwrap_or((0, 0));
    Utilization {
        memory_total: total,
        memory_used: total.saturating_sub(avail),
        swap_total,
        swap_used: swap_total.saturating_sub(swap_free),
        load_average1: load.first().copied().unwrap_or(0.0),
        load_average5: load.get(1).copied().unwrap_or(0.0),
        load_average15: load.get(2).copied().unwrap_or(0.0),
        cpu_percent,
        disk_total,
        disk_used,
        disk_details: vec![DiskDetails {
            path: data,
            device: String::new(),
            total_space: disk_total,
            used_space: disk_used,
        }],
    }
}

/// Every IP address configured on the host (except loopback/link-local).
pub fn ip_addresses() -> Vec<String> {
    let mut out = Vec::new();
    // /proc/net/fib_trie lists local IPv4 addresses as "/32 host LOCAL".
    if let Ok(s) = std::fs::read_to_string("/proc/net/fib_trie") {
        let lines: Vec<&str> = s.lines().collect();
        for w in lines.windows(2) {
            if w[1].contains("/32 host LOCAL")
                && let Some(ip) = w[0].trim().strip_prefix("|-- ")
                && !ip.starts_with("127.")
                && !out.iter().any(|o: &String| o == ip)
            {
                out.push(ip.to_string());
            }
        }
    }
    if let Ok(s) = std::fs::read_to_string("/proc/net/if_inet6") {
        for line in s.lines() {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() < 6 || cols[5] == "lo" {
                continue;
            }
            let hex = cols[0];
            if hex.len() != 32 || hex.starts_with("fe80") {
                continue;
            }
            let groups: Vec<String> = (0..8).map(|i| hex[i * 4..i * 4 + 4].to_string()).collect();
            if let Ok(ip) = groups.join(":").parse::<std::net::Ipv6Addr>() {
                let s = ip.to_string();
                if !out.contains(&s) {
                    out.push(s);
                }
            }
        }
    }
    out
}

/// Looks up a user in `/etc/passwd`.
fn lookup_user(name: &str) -> Option<(u32, u32)> {
    let s = std::fs::read_to_string("/etc/passwd").ok()?;
    s.lines().find_map(|l| {
        let f: Vec<&str> = l.split(':').collect();
        (f.len() > 3 && f[0] == name).then(|| Some((f[2].parse().ok()?, f[3].parse().ok()?)))?
    })
}

/// Makes sure the system user owning server files exists, creating it if
/// needed, and stores its uid/gid in the configuration.
pub fn ensure_user() -> Result<(u32, u32)> {
    let cfg = config::get();
    if cfg.system.user.rootless.enabled {
        let uid = rustix::process::getuid().as_raw();
        let gid = rustix::process::getgid().as_raw();
        config::update(|c| {
            c.system.user.uid = uid;
            c.system.user.gid = gid;
        });
        return Ok((uid, gid));
    }
    let name = cfg.system.username.clone();
    if let Some((uid, gid)) = lookup_user(&name) {
        config::update(|c| {
            c.system.user.uid = uid;
            c.system.user.gid = gid;
        });
        return Ok((uid, gid));
    }
    if !rustix::process::geteuid().is_root() {
        bail!("system user {name:?} does not exist and the daemon is not running as root to create it");
    }
    tracing::info!(username = %name, "creating system user");
    let status = if Path::new("/usr/sbin/useradd").exists() || Path::new("/sbin/useradd").exists() {
        std::process::Command::new("useradd")
            .args(["--system", "--no-create-home", "--shell", "/usr/sbin/nologin", "--user-group", &name])
            .status()
    } else {
        // Alpine / busybox.
        let _ = std::process::Command::new("addgroup").args(["-S", &name]).status();
        std::process::Command::new("adduser")
            .args(["-S", "-D", "-H", "-G", &name, "-s", "/sbin/nologin", &name])
            .status()
    }
    .context("unable to execute useradd")?;
    if !status.success() {
        bail!("unable to create system user {name:?} (exit status {status})");
    }
    let (uid, gid) = lookup_user(&name).with_context(|| format!("user {name:?} not found after creation"))?;
    config::update(|c| {
        c.system.user.uid = uid;
        c.system.user.gid = gid;
    });
    Ok((uid, gid))
}

/// Determines the timezone passed to containers when not configured.
pub fn configure_timezone() {
    let cfg = config::get();
    if !cfg.system.timezone.is_empty() {
        return;
    }
    let tz = std::env::var("TZ")
        .ok()
        .filter(|s| !s.is_empty())
        .or_else(|| {
            std::fs::read_to_string("/etc/timezone").ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
        })
        .or_else(|| {
            std::fs::read_link("/etc/localtime").ok().and_then(|p| {
                let s = p.to_string_lossy().to_string();
                s.split("zoneinfo/").nth(1).map(|z| z.to_string())
            })
        })
        .unwrap_or_else(|| "UTC".to_string());
    config::update(|c| c.system.timezone = tz);
}

/// Creates the directories used by the daemon.
pub fn ensure_directories(cfg: &Config) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let s = &cfg.system;
    for (dir, mode) in [
        (&s.root_directory, 0o700),
        (&s.data, 0o700),
        (&s.archive_directory, 0o700),
        (&s.backup_directory, 0o700),
        (&s.tmp_directory, 0o700),
        (&s.log_directory, 0o755),
    ] {
        std::fs::create_dir_all(dir).with_context(|| format!("unable to create directory {dir}"))?;
        if rustix::process::geteuid().is_root() {
            let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(mode));
        }
    }
    std::fs::create_dir_all(cfg.install_log_directory()).context("unable to create the installation log directory")?;
    // Server data must be reachable by the container user.
    if rustix::process::geteuid().is_root() {
        let _ = std::fs::set_permissions(&s.data, std::fs::Permissions::from_mode(0o755));
        let _ = std::fs::set_permissions(&s.root_directory, std::fs::Permissions::from_mode(0o755));
    }
    Ok(())
}

/// Writes `/etc/passwd` and `/etc/group` files mounted in containers.
pub fn write_passwd_files(cfg: &Config) -> Result<()> {
    if !cfg.system.passwd.enable {
        return Ok(());
    }
    let dir = Path::new(&cfg.system.passwd.directory);
    std::fs::create_dir_all(dir).with_context(|| format!("unable to create {}", dir.display()))?;
    let (uid, gid) = (cfg.system.user.uid, cfg.system.user.gid);
    std::fs::write(
        dir.join("passwd"),
        format!(
            "root:x:0:0::/root:/bin/sh\ncontainer:x:{uid}:{gid}::/home/container:/bin/sh\nnobody:x:65534:65534::/var/empty:/bin/sh\n"
        ),
    )?;
    std::fs::write(dir.join("group"), format!("root:x:0:\ncontainer:x:{gid}:\nnobody:x:65534:\n"))?;
    Ok(())
}

/// Installs a logrotate configuration for the daemon log file.
pub fn install_logrotate(cfg: &Config) {
    if !cfg.system.enable_log_rotate || !Path::new("/etc/logrotate.d").is_dir() {
        return;
    }
    let path = Path::new("/etc/logrotate.d/photon-daemon");
    if path.exists() {
        return;
    }
    let content = format!(
        "{}/daemon.log {{\n    size 10M\n    compress\n    delaycompress\n    dateext\n    maxage 7\n    missingok\n    notifempty\n    copytruncate\n}}\n",
        cfg.system.log_directory
    );
    match std::fs::write(path, content) {
        Ok(()) => tracing::info!(path = %path.display(), "installed logrotate configuration"),
        Err(e) => tracing::debug!(error = %e, "unable to install logrotate configuration"),
    }
}

/// Detailed information including Docker (`GET /api/system?v=2`).
pub async fn detailed() -> serde_json::Value {
    let docker = crate::environment::docker::client();
    let info = docker.info().await.ok();
    let version = docker.version().await.ok();
    let containers = info.as_ref().map(|i| {
        serde_json::json!({
            "total": i.containers.unwrap_or(0),
            "running": i.containers_running.unwrap_or(0),
            "paused": i.containers_paused.unwrap_or(0),
            "stopped": i.containers_stopped.unwrap_or(0),
        })
    });
    serde_json::json!({
        "version": crate::VERSION,
        "docker": {
            "version": version.as_ref().and_then(|v| v.version.clone()).unwrap_or_default(),
            "cgroups": {
                "driver": info.as_ref().and_then(|i| i.cgroup_driver.as_ref()).map(|d| format!("{d:?}").to_lowercase()).unwrap_or_default(),
                "version": info.as_ref().and_then(|i| i.cgroup_version.as_ref()).map(|d| format!("{d:?}").trim_start_matches('_').to_string()).unwrap_or_default(),
            },
            "containers": containers,
            "storage": {
                "driver": info.as_ref().and_then(|i| i.driver.clone()).unwrap_or_default(),
                "filesystem": info.as_ref().and_then(|i| i.driver_status.as_ref()).and_then(|d| d.iter().find(|p| p.first().map(|k| k == "Backing Filesystem").unwrap_or(false))).and_then(|p| p.get(1).cloned()).unwrap_or_default(),
            },
            "runc": { "version": info.as_ref().and_then(|i| i.runc_commit.as_ref()).and_then(|c| c.id.clone()).unwrap_or_default() },
        },
        "system": {
            "architecture": arch(),
            "cpu_threads": cpu_count(),
            "memory_bytes": total_memory(),
            "kernel_version": kernel_version(),
            "os": os_name(),
            "os_type": std::env::consts::OS,
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn basics() {
        assert!(cpu_count() >= 1);
        assert!(!kernel_version().is_empty());
        assert!(total_memory() > 0);
    }
}
