//! `photon-daemon diagnostics`: collects information useful to debug a node.

use std::fmt::Write as _;
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result};

use super::{Cli, DiagnosticsArgs};
use crate::config::Config;
use crate::system;
use crate::utils::human_bytes;

fn section(out: &mut String, title: &str) {
    let _ = writeln!(out, "\n|\n| {title}\n| ------------------------------");
}

/// Masks secrets and (optionally) URLs from log lines. Only the node token,
/// its id and the Panel URL are replaced; the configuration section prints
/// no secrets and hides the endpoints itself.
fn redact(line: &str, cfg: &Config, include_endpoints: bool) -> String {
    let mut l = line.to_string();
    if !cfg.token.is_empty() {
        l = l.replace(&cfg.token, "{redacted token}");
    }
    if !cfg.token_id.is_empty() {
        l = l.replace(&cfg.token_id, "{redacted token id}");
    }
    if !include_endpoints && !cfg.remote.is_empty() {
        l = l.replace(&cfg.remote, "{redacted panel url}");
    }
    l
}

/// What to include in a diagnostics report.
pub struct ReportOptions {
    /// Show the Panel URL and the API host instead of `{redacted}`.
    pub include_endpoints: bool,
    pub include_logs: bool,
    /// Number of daemon log lines to include.
    pub log_lines: usize,
}

/// Builds the diagnostics report. Used by the CLI and by `GET /api/diagnostics`.
/// Connects to Docker if needed (through the socket of the global
/// configuration, which must therefore be set); when the engine is
/// unreachable the report says so and leaves the Docker section out. Never
/// fails: problems are written into the report.
pub async fn report(cfg: &Config, config_path: &Path, o: &ReportOptions) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "Photon Daemon diagnostics — generated {}", chrono::Utc::now().to_rfc3339());

    section(&mut out, "Versions");
    let _ = writeln!(out, "Photon Daemon: v{}", crate::VERSION);
    // Each Docker call is bounded so a hung engine cannot block the report.
    let docker_info = async {
        if crate::environment::docker::connect().await.is_err() {
            return None;
        }
        let d = crate::environment::docker::client();
        let v = tokio::time::timeout(Duration::from_secs(5), d.version()).await.ok()?.ok();
        let i = tokio::time::timeout(Duration::from_secs(5), d.info()).await.ok()?.ok();
        Some((v, i))
    }
    .await;
    match &docker_info {
        Some((v, _)) => {
            let _ = writeln!(
                out,
                "Docker: {}",
                v.as_ref().and_then(|v| v.version.clone()).unwrap_or_else(|| "unknown".into())
            );
        }
        None => {
            let _ = writeln!(out, "Docker: unreachable");
        }
    }
    let _ = writeln!(out, "Kernel: {}", system::kernel_version());
    let _ = writeln!(out, "OS: {}", system::os_name());

    section(&mut out, "System");
    let _ = writeln!(out, "Hostname: {}", system::hostname());
    let _ = writeln!(out, "Architecture: {}", system::arch());
    let _ = writeln!(out, "CPU threads: {}", system::cpu_count());
    let _ = writeln!(out, "Memory: {}", human_bytes(system::total_memory()));
    if let Ok(st) = rustix::fs::statvfs(cfg.system.data.as_str()) {
        let total = st.f_blocks * st.f_frsize;
        let free = st.f_bavail * st.f_frsize;
        let _ = writeln!(out, "Data disk ({}): {} free of {}", cfg.system.data, human_bytes(free), human_bytes(total));
    }

    if let Some((_, Some(info))) = &docker_info {
        section(&mut out, "Docker");
        let _ = writeln!(out, "Storage driver: {}", info.driver.clone().unwrap_or_default());
        let _ = writeln!(out, "Cgroup driver: {:?}", info.cgroup_driver);
        let _ = writeln!(out, "Cgroup version: {:?}", info.cgroup_version);
        let _ = writeln!(
            out,
            "Containers: {} total, {} running, {} stopped",
            info.containers.unwrap_or(0),
            info.containers_running.unwrap_or(0),
            info.containers_stopped.unwrap_or(0)
        );
        let _ = writeln!(out, "Images: {}", info.images.unwrap_or(0));
        if let Some(w) = &info.warnings {
            for w in w {
                let _ = writeln!(out, "Warning: {w}");
            }
        }
    }

    section(&mut out, "Daemon configuration");
    let _ = writeln!(out, "Config file: {} (exists: {})", config_path.display(), config_path.exists());
    let _ =
        writeln!(out, "Panel location: {}", if o.include_endpoints { cfg.remote.clone() } else { "{redacted}".into() });
    let _ = writeln!(
        out,
        "API: {}:{} (ssl: {})",
        if o.include_endpoints { cfg.api.host.as_str() } else { "{redacted}" },
        cfg.api.port,
        cfg.api.ssl.enabled
    );
    let _ = writeln!(out, "SFTP: port {} (read only: {})", cfg.system.sftp.bind_port, cfg.system.sftp.read_only);
    let _ = writeln!(out, "Data directory: {}", cfg.system.data);
    let _ = writeln!(out, "Log directory: {}", cfg.system.log_directory);
    let _ = writeln!(
        out,
        "Username: {} (uid {}, gid {}, rootless: {})",
        cfg.system.username, cfg.system.user.uid, cfg.system.user.gid, cfg.system.user.rootless.enabled
    );
    let _ = writeln!(out, "Timezone: {}", cfg.system.timezone);
    let _ = writeln!(out, "Docker network: {} ({})", cfg.docker.network.name, cfg.docker.network.interfaces.v4.subnet);
    let _ = writeln!(out, "Native cgroup stats: {}", cfg.docker.native_stats);
    let _ = writeln!(out, "Debug: {}", cfg.debug);
    match cfg.validate() {
        Ok(w) if w.is_empty() => {
            let _ = writeln!(out, "Validation: ok");
        }
        Ok(w) => {
            for w in w {
                let _ = writeln!(out, "Validation warning: {w}");
            }
        }
        Err(e) => {
            let _ = writeln!(out, "Validation error: {e:#}");
        }
    }

    if o.include_logs {
        section(&mut out, "Latest logs");
        let path = cfg.daemon_log_file();
        let n = o.log_lines;
        match tokio::task::spawn_blocking(move || super::logs::tail(&path, n)).await {
            Ok(Ok((lines, _))) => {
                for l in lines {
                    let _ = writeln!(out, "{}", redact(&l, cfg, o.include_endpoints));
                }
            }
            Ok(Err(e)) => {
                let _ = writeln!(out, "{e:#}");
            }
            Err(e) => {
                let _ = writeln!(out, "unable to read the logs: {e}");
            }
        }
    }
    out
}

pub fn run(cli: &Cli, a: &DiagnosticsArgs) -> Result<()> {
    // A missing or unreadable configuration must not prevent the report:
    // defaults are used instead. The global configuration is set because the
    // Docker connection reads its socket path from it.
    let cfg = Config::load(&cli.config).unwrap_or_default();
    crate::config::set(cfg.clone());
    let opts =
        ReportOptions { include_endpoints: a.include_endpoints, include_logs: !a.no_logs, log_lines: a.log_lines };
    let out = super::block_on(report(&cfg, &cli.config, &opts));

    // `--output` takes precedence over `--upload`.
    if let Some(path) = &a.output {
        std::fs::write(path, &out).with_context(|| format!("unable to write {}", path.display()))?;
        println!("Report written to {}", path.display());
    } else if a.upload {
        // Hastebin API: `POST /documents` answers `{"key": "..."}` and the
        // paste is served at `<paste_url>/<key>`.
        let url = super::block_on(async {
            let res = reqwest::Client::builder()
                .timeout(Duration::from_secs(20))
                .build()?
                .post(format!("{}/documents", a.paste_url.trim_end_matches('/')))
                .body(out.clone())
                .send()
                .await?
                .error_for_status()?;
            let v: serde_json::Value = res.json().await?;
            let key = v["key"].as_str().context("unexpected response from the pastebin")?.to_string();
            anyhow::Ok(format!("{}/{key}", a.paste_url.trim_end_matches('/')))
        })?;
        println!("Report uploaded: {url}");
    } else {
        print!("{out}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redaction() {
        let cfg = Config { token: "supersecret".into(), remote: "https://panel.test".into(), ..Default::default() };
        let l = redact("calling https://panel.test with supersecret", &cfg, false);
        assert!(!l.contains("supersecret"));
        assert!(!l.contains("panel.test"));
    }
}
