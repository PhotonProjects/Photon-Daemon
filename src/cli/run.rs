//! Daemon boot sequence.
//!
//! Order matters: configuration and runtime first, then logging, system
//! setup (user, directories, passwd files), Docker, the server list from the
//! Panel, and only then the listeners (SFTP, API). `READY=1` is sent to
//! systemd once everything is spawned. Shutdown stops the daemon only: game
//! containers keep running and are re-attached at the next start.

use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use tokio_util::sync::CancellationToken;

use super::Cli;
use crate::config::{self, Config};
use crate::environment::docker;
use crate::router::{self, AppState};
use crate::server::Manager;
use crate::{activity, banner, logging, remote, sftp, system, utils};

pub fn run(cli: &Cli) -> Result<()> {
    // Pins the boot time as early as possible: tokens issued before it are
    // refused, since revocations are kept in memory only.
    crate::events::mark_boot();
    if !cli.config.exists() {
        bail!(
            "configuration file {} not found. Run `photon-daemon configure` to fetch it from the Panel, or `photon-daemon config init` to create one",
            cli.config.display()
        );
    }
    let mut cfg = Config::load(&cli.config)?;
    if cli.debug {
        cfg.debug = true;
    }
    // Few async workers by default: CPU is left to the game servers, and
    // heavy work (files, archives) runs on the blocking pool instead.
    let workers = if cfg.api.worker_threads > 0 { cfg.api.worker_threads } else { system::cpu_count().clamp(2, 4) };
    config::set(cfg);

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(workers)
        .max_blocking_threads(64)
        .thread_name("photon")
        .build()
        .context("unable to build the async runtime")?;
    let res = runtime.block_on(boot(cli));
    // Dropping the runtime would wait for every blocking job (backup archive,
    // restore, permission scan...) to finish, past the service manager's
    // stop timeout.
    runtime.shutdown_timeout(std::time::Duration::from_secs(5));
    res
}

/// Boots the daemon and blocks until a stop signal or an API server failure.
async fn boot(cli: &Cli) -> Result<()> {
    banner::print(crate::VERSION);
    let cfg = config::get();
    let log_dir = Path::new(&cfg.system.log_directory);
    // A log directory that cannot be written is not fatal: the daemon falls
    // back to console logging (journald under systemd).
    let _log_guard = match logging::init(cfg.debug, Some(log_dir)) {
        Ok(g) => g,
        Err(e) => {
            let g = logging::init(cfg.debug, None)?;
            tracing::warn!(error = %e, directory = %log_dir.display(), "unable to write logs to disk, logging to the console only");
            g
        }
    };
    tracing::info!(version = crate::VERSION, config = %cli.config.display(), "starting Photon Daemon");
    for w in cfg.validate()? {
        tracing::warn!("{w}");
    }
    if !rustix::process::geteuid().is_root() {
        tracing::warn!("the daemon is not running as root, file ownership and some docker features may not work");
    }

    // `ensure_user` and `configure_timezone` may fill in configuration values
    // (uid/gid, timezone); the file is only rewritten when something changed.
    let before = serde_json::to_string(&*config::get()).unwrap_or_default();
    let (uid, gid) = system::ensure_user().context("unable to configure the system user")?;
    system::configure_timezone();
    tracing::info!(username = %cfg.system.username, uid, gid, timezone = %config::get().system.timezone, "configured system user");
    if serde_json::to_string(&*config::get()).unwrap_or_default() != before
        && let Err(e) = config::save_current()
    {
        tracing::warn!(error = %e, "unable to persist the updated configuration");
    }
    let cfg = config::get();
    system::ensure_directories(&cfg)?;
    system::install_logrotate(&cfg);
    if let Err(e) = system::write_passwd_files(&cfg) {
        tracing::warn!(error = %e, "unable to write passwd files for containers");
    }
    activity::init(&cfg.activity_file());

    docker::connect().await?;
    let version = docker::client().version().await.context("unable to reach the docker daemon, is it running?")?;
    tracing::info!(version = version.version.as_deref().unwrap_or("unknown"), "connected to docker");
    docker::ensure_network().await?;

    let client = remote::Client::new()?;
    let manager = Manager::new(client.clone());
    // The server list is required to boot. Up to 6 attempts with a linear
    // backoff (5 s, 10 s ... 25 s, about 75 s in total) cover a Panel that is
    // restarting at the same time as the node.
    let mut attempt = 0u32;
    loop {
        attempt += 1;
        match manager.load_from_panel().await {
            Ok(()) => break,
            Err(e) if attempt < 6 => {
                let wait = Duration::from_secs(5 * attempt as u64);
                tracing::error!(
                    error = format!("{e:#}"),
                    attempt,
                    "unable to load servers from the panel, retrying in {}s",
                    wait.as_secs()
                );
                tokio::time::sleep(wait).await;
            }
            Err(e) => return Err(e),
        }
    }
    // Servers left "installing" or "restoring" by a previous run will never
    // finish: ask the Panel to reset them.
    if let Err(e) = client.reset_servers_state().await {
        tracing::warn!(error = %e, "unable to reset stale server states on the panel");
    }

    let shutdown = CancellationToken::new();
    manager.spawn_state_persistence(shutdown.clone());
    activity::spawn(client.clone(), shutdown.clone());
    {
        // Give memory freed after bursts (archives, transfers, many websocket
        // clients...) back to the system so the node keeps it for game servers.
        let s = shutdown.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(120));
            // The first tick completes immediately; skip it.
            tick.tick().await;
            loop {
                tokio::select! {
                    _ = tick.tick() => { let _ = tokio::task::spawn_blocking(utils::release_memory).await; }
                    _ = s.cancelled() => break,
                }
            }
        });
    }
    {
        // Re-attaching and restarting servers runs in the background so the
        // listeners come up without waiting for every container.
        let m = manager.clone();
        tokio::spawn(async move { m.boot().await });
    }
    {
        // Bind synchronously so that a port conflict aborts the boot instead of
        // leaving a node without SFTP.
        let srv =
            sftp::SftpServer::bind(manager.clone(), client.clone()).await.context("unable to start the sftp server")?;
        let s = shutdown.clone();
        tokio::spawn(async move {
            if let Err(e) = srv.serve(s).await {
                tracing::error!(error = format!("{e:#}"), "sftp server stopped");
            }
        });
    }
    // The certificate must exist before the API server starts, since it reads
    // the TLS settings when binding. `config::update` below changes them in
    // memory only.
    if cli.auto_tls {
        let Some(hostname) = cli.tls_hostname.clone() else {
            bail!("--auto-tls requires --tls-hostname");
        };
        let opts = crate::acme::Options {
            hostname,
            directory_url: cli.acme_directory.clone(),
            email: cli.acme_email.clone(),
            ca_root: cli.acme_ca_root.clone(),
            http_port: cli.acme_http_port,
        };
        let paths = crate::acme::ensure_certificate(&opts).await.context("unable to obtain a TLS certificate")?;
        config::update(|c| {
            c.api.ssl.enabled = true;
            c.api.ssl.cert = paths.cert.display().to_string();
            c.api.ssl.key = paths.key.display().to_string();
        });
        crate::acme::spawn_renewal(opts, shutdown.clone());
    }
    let api = {
        let state = AppState { manager: manager.clone(), client: client.clone() };
        let s = shutdown.clone();
        tokio::spawn(async move { router::serve(state, s).await })
    };

    utils::sd_notify("READY=1");
    tracing::info!(servers = manager.len(), "Photon Daemon is ready");

    let reason = wait_for_signal(api).await;
    tracing::info!(reason, "shutting down");
    utils::sd_notify("STOPPING=1");
    shutdown.cancel();
    manager.persist_states();
    activity::persist_now();
    // Short pause so tasks reacting to the cancellation (connection close
    // frames, SFTP disconnect requests...) can flush before returning.
    tokio::time::sleep(Duration::from_millis(300)).await;
    if reason.starts_with("api server") {
        bail!("the api server stopped unexpectedly ({reason})");
    }
    tracing::info!("goodbye, game servers keep running in their containers");
    Ok(())
}

/// Waits for SIGINT/SIGTERM or for the API server to stop, and returns the
/// reason. A reason starting with `api server` makes the boot fail: the non
/// zero exit lets the provided systemd unit (`Restart=on-failure`) restart
/// the daemon.
async fn wait_for_signal(api: tokio::task::JoinHandle<Result<()>>) -> &'static str {
    use tokio::signal::unix::{SignalKind, signal};
    // A handler that cannot be installed leaves its branch pending forever
    // instead of aborting the boot.
    let mut term = signal(SignalKind::terminate()).ok();
    let mut hup = signal(SignalKind::hangup()).ok();
    tokio::pin!(api);
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => return "SIGINT",
            _ = async { match term.as_mut() { Some(s) => { s.recv().await; } None => std::future::pending::<()>().await } } => return "SIGTERM",
            _ = async { match hup.as_mut() { Some(s) => { s.recv().await; } None => std::future::pending::<()>().await } } => {
                tracing::info!("received SIGHUP, ignoring (logs use copytruncate rotation)");
            }
            res = &mut api => {
                match res {
                    Ok(Ok(())) => return "api server stopped",
                    Ok(Err(e)) => {
                        tracing::error!(error = format!("{e:#}"), "api server failed");
                        return "api server failure";
                    }
                    Err(_) => return "api server panicked",
                }
            }
        }
    }
}
