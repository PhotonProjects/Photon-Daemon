//! `photon-daemon configure`: fetches the node configuration from the Panel.

use std::io::{BufRead, IsTerminal, Write};
use std::time::Duration;

use anyhow::{Context, Result, bail};

use super::{Cli, ConfigureArgs};
use crate::config::Config;

/// Asks for a value on the terminal. Fails when stdin is not a terminal, so
/// scripted runs must pass every value as a flag; `flag` is the long option
/// that provides the value, named in that error.
fn prompt(label: &str, flag: &str, secret: bool) -> Result<String> {
    if !std::io::stdin().is_terminal() {
        bail!("missing --{flag} (no terminal available to prompt for it)");
    }
    print!("\x1b[1m{label}:\x1b[0m ");
    std::io::stdout().flush()?;
    if secret {
        // Hide the input when possible. If the read is interrupted (Ctrl-C),
        // echo stays off until the user runs `stty echo` or `reset`.
        let _ = std::process::Command::new("stty").arg("-echo").status();
    }
    let mut line = String::new();
    std::io::stdin().lock().read_line(&mut line)?;
    if secret {
        let _ = std::process::Command::new("stty").arg("echo").status();
        println!();
    }
    Ok(line.trim().to_string())
}

pub fn run(cli: &Cli, a: &ConfigureArgs) -> Result<()> {
    if cli.config.exists() && !a.r#override {
        let answer =
            prompt(&format!("{} already exists, overwrite it? [y/N]", cli.config.display()), "override", false)?;
        // French answers (`o`, `oui`) are accepted too.
        if !matches!(answer.to_lowercase().as_str(), "y" | "yes" | "o" | "oui") {
            println!("Aborted, configuration left untouched.");
            return Ok(());
        }
    }
    let panel = match &a.panel_url {
        Some(p) => p.clone(),
        None => prompt("Panel URL", "panel-url", false)?,
    };
    let token = match &a.token {
        Some(t) => t.clone(),
        None => prompt("API token", "token", true)?,
    };
    let node = match &a.node {
        Some(n) => n.clone(),
        None => prompt("Node ID", "node", false)?,
    };
    let panel = panel.trim().trim_end_matches('/').to_string();
    if !(panel.starts_with("http://") || panel.starts_with("https://")) {
        bail!("the Panel URL must start with http:// or https://");
    }
    if node.trim().is_empty() || token.trim().is_empty() {
        bail!("a node id and an API token are required");
    }

    // Application API endpoint: it needs an application API key, not the
    // node token (which is part of the answer).
    let url = format!("{panel}/api/application/nodes/{}/configuration", node.trim());
    let cfg: Config = super::block_on(async {
        let mut b = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .user_agent(format!("Photon Daemon/v{}", crate::VERSION));
        if a.allow_insecure || cli.ignore_certificate_errors {
            b = b.danger_accept_invalid_certs(true);
        }
        let res = b
            .build()?
            .get(&url)
            .bearer_auth(token.trim())
            .header(reqwest::header::ACCEPT, "application/json")
            .send()
            .await
            .with_context(|| format!("unable to reach the panel at {panel}"))?;
        let status = res.status();
        let body = res.text().await.unwrap_or_default();
        match status.as_u16() {
            200 => {}
            401 | 403 => bail!(
                "the panel refused the API token (HTTP {status}), make sure it is valid and has read access to nodes"
            ),
            404 => bail!("node {node} was not found on the panel"),
            _ => bail!(
                "unexpected response from the panel (HTTP {status}): {}",
                body.chars().take(300).collect::<String>()
            ),
        }
        // Both JSON and YAML bodies are accepted.
        let cfg: Config = if body.trim_start().starts_with('{') {
            serde_json::from_str(&body).context("invalid configuration returned by the panel")?
        } else {
            serde_yaml::from_str(&body).context("invalid configuration returned by the panel")?
        };
        anyhow::Ok(cfg)
    })?;

    let mut cfg = cfg;
    cfg.normalize();
    // Fall back to the URL used for this request when the Panel did not
    // include its own.
    if cfg.remote.is_empty() {
        cfg.remote = panel.clone();
    }
    // Validation errors abort before anything is written; `save` replaces the
    // file atomically with mode `0600`.
    let warnings = cfg.validate()?;
    cfg.save(&cli.config)?;
    println!("\x1b[1;32m✔\x1b[0m Configuration written to {}", cli.config.display());
    for w in warnings {
        println!("\x1b[1;33m!\x1b[0m {w}");
    }
    println!("  Node uuid: {}", cfg.uuid);
    println!("  API:       {}:{} (ssl: {})", cfg.api.host, cfg.api.port, cfg.api.ssl.enabled);
    println!("  SFTP:      {}:{}", cfg.system.sftp.bind_address, cfg.system.sftp.bind_port);
    println!("Start the daemon with `systemctl enable --now photon-daemon` or `photon-daemon`.");
    Ok(())
}
