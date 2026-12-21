//! `photon-daemon status`: queries the local API of a running daemon.

use std::time::Duration;

use anyhow::{Context, Result};

use super::{Cli, StatusArgs};
use crate::config::Config;
use crate::utils::human_bytes;

pub fn run(cli: &Cli, a: &StatusArgs) -> Result<()> {
    let cfg = Config::load(&cli.config)?;
    let scheme = if cfg.api.ssl.enabled { "https" } else { "http" };
    // A wildcard bind address is reached through IPv4 loopback; IPv6
    // literals need brackets in a URL.
    let host = match cfg.api.host.as_str() {
        "0.0.0.0" | "::" | "" => "127.0.0.1".to_string(),
        h if h.contains(':') => format!("[{h}]"),
        h => h.to_string(),
    };
    let base = format!("{scheme}://{host}:{}", cfg.api.port);
    super::block_on(async {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            // The certificate is issued for the public hostname, not 127.0.0.1.
            .danger_accept_invalid_certs(true)
            .build()?;
        // Authenticated like the Panel, with the node token.
        let get = |path: &str| client.get(format!("{base}{path}")).bearer_auth(&cfg.token).send();
        let system: serde_json::Value = get("/api/system?v=2")
            .await
            .with_context(|| format!("the daemon does not answer on {base}, is it running?"))?
            .error_for_status()?
            .json()
            .await?;
        let servers: serde_json::Value = get("/api/servers").await?.error_for_status()?.json().await?;
        if a.json {
            println!("{}", serde_json::to_string_pretty(&serde_json::json!({ "system": system, "servers": servers }))?);
            return anyhow::Ok(());
        }
        println!(
            "\x1b[1;38;2;150;95;255mPhoton Daemon\x1b[0m v{} — {}",
            system["version"].as_str().unwrap_or("?"),
            base
        );
        println!(
            "  docker {} · {} · kernel {} · {} threads · {}",
            system["docker"]["version"].as_str().unwrap_or("?"),
            system["system"]["os"].as_str().unwrap_or("?"),
            system["system"]["kernel_version"].as_str().unwrap_or("?"),
            system["system"]["cpu_threads"],
            human_bytes(system["system"]["memory_bytes"].as_u64().unwrap_or(0)),
        );
        let list = servers.as_array().cloned().unwrap_or_default();
        println!("\n  {} server(s)\n", list.len());
        if !list.is_empty() {
            println!("  {:<10} {:<28} {:<10} {:>8} {:>12} {:>12}", "ID", "NAME", "STATE", "CPU", "MEMORY", "DISK");
            // The ID column is the first group of the server UUID (the short id
            // also used in SFTP usernames). CPU is a percentage of one core, so
            // it can exceed 100.
            for s in list {
                let uuid = s["configuration"]["uuid"].as_str().unwrap_or("");
                let name: String = s["configuration"]["meta"]["name"].as_str().unwrap_or("").chars().take(28).collect();
                let state = s["state"].as_str().unwrap_or("?");
                let color = match state {
                    "running" => "\x1b[32m",
                    "starting" | "stopping" => "\x1b[33m",
                    _ => "\x1b[90m",
                };
                let u = &s["utilization"];
                println!(
                    "  {:<10} {:<28} {color}{:<10}\x1b[0m {:>7.1}% {:>12} {:>12}{}",
                    uuid.split('-').next().unwrap_or(""),
                    name,
                    state,
                    u["cpu_absolute"].as_f64().unwrap_or(0.0),
                    human_bytes(u["memory_bytes"].as_u64().unwrap_or(0)),
                    human_bytes(u["disk_bytes"].as_u64().unwrap_or(0)),
                    if s["is_suspended"].as_bool().unwrap_or(false) { "  (suspended)" } else { "" },
                );
            }
        }
        anyhow::Ok(())
    })
}
