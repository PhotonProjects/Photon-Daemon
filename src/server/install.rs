//! Server installation: runs the egg installation script in a dedicated
//! container with the server data mounted at `/mnt/server`.
//!
//! The Panel provides the script, the image and the entrypoint. The script is written to a
//! temporary directory mounted at `/mnt/install`, its output is streamed to websockets and to
//! the installation log, and the `<uuid>_installer` container is removed afterwards.

use std::collections::HashMap;
use std::io::Write;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use bollard::container::AttachContainerResults;
use bollard::models::{ContainerCreateBody, HostConfig, HostConfigLogConfig, Mount, MountType};
use bollard::query_parameters::{
    AttachContainerOptions, CreateContainerOptions, InspectContainerOptions, RemoveContainerOptions,
};

use super::Server;

/// Separates the header of an installation log from the script output.
pub const OUTPUT_MARKER: &str = "| Output\n";
use crate::config;
use crate::environment::{container, docker};
use crate::events::Event;
use crate::utils::Defer;

impl Server {
    /// Installs (or reinstalls) the server. Progress is streamed to websockets
    /// with the `install output` event and to the installation log file.
    ///
    /// The `installing` flag blocks power actions for the whole operation and is cleared on
    /// drop, even if the future is cancelled. The Panel is told the outcome, success or
    /// failure.
    pub async fn install(self: &Arc<Self>, reinstall: bool) -> Result<()> {
        if self.installing.swap(true, Ordering::AcqRel) {
            bail!("the server is already being installed");
        }
        let me = self.clone();
        let _reset = Defer::new(move || me.installing.store(false, Ordering::Release));

        tracing::info!(server = %self.uuid, reinstall, "starting server installation");
        self.events.publish(Event::InstallStarted);
        let result = self.run_install(reinstall).await;
        match &result {
            Ok(()) => tracing::info!(server = %self.uuid, "server installation completed"),
            Err(e) => {
                tracing::error!(server = %self.uuid, error = format!("{e:#}"), "server installation failed");
                self.install_output(&format!("Installation failed: {e:#}"));
            }
        }
        if let Ok(client) = self.client()
            && let Err(e) = client.set_installation_status(&self.uuid, result.is_ok(), reinstall).await
        {
            tracing::error!(server = %self.uuid, error = %e, "unable to notify the panel of the installation status");
        }
        self.events.publish(Event::InstallCompleted);
        result
    }

    fn install_output(&self, line: &str) {
        self.events.publish(Event::InstallOutput(line.into()));
    }

    async fn run_install(self: &Arc<Self>, reinstall: bool) -> Result<()> {
        let client = self.client()?.clone();
        // The installer uses the server configuration (environment, limits): fetch the
        // latest one first.
        self.sync().await?;

        self.stop_for_exclusive(Duration::from_secs(120), || {
            self.install_output("Stopping the server before installation...")
        })
        .await?;
        self.fs.ensure_root().await?;

        let script =
            client.get_installation_script(&self.uuid).await.context("unable to fetch the installation script")?;
        let cfg = self.config();
        if cfg.skip_egg_scripts || script.script.trim().is_empty() {
            self.install_output("Skipping the egg installation script.");
            return Ok(());
        }

        let c = config::get();
        let tmp_dir = Path::new(&c.system.tmp_directory).join(&self.uuid);
        tokio::fs::create_dir_all(&tmp_dir).await.with_context(|| format!("unable to create {}", tmp_dir.display()))?;
        let tmp_cleanup = tmp_dir.clone();
        let _cleanup = Defer::new(move || {
            let _ = std::fs::remove_dir_all(&tmp_cleanup);
        });
        // Scripts edited in a browser often use CRLF line endings, which break shell scripts.
        let script_body = script.script.replace("\r\n", "\n");
        tokio::fs::write(tmp_dir.join("install.sh"), script_body.as_bytes())
            .await
            .context("unable to write installation script")?;

        let log_path = self.install_log_path();
        if let Some(parent) = log_path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let mut log =
            std::fs::File::create(&log_path).with_context(|| format!("unable to create {}", log_path.display()))?;
        let _ = write!(
            log,
            "Photon Daemon v{} — installation log\nServer: {}\nReinstall: {reinstall}\nImage: {}\nEntrypoint: {}\nDate: {}\n\n| Script\n{}\n\n{OUTPUT_MARKER}",
            crate::VERSION,
            self.uuid,
            script.container_image,
            script.entrypoint,
            chrono::Utc::now().to_rfc3339(),
            script_body
        );

        self.install_output(&format!("Pulling installation image {}...", script.container_image));
        docker::pull_image(&script.container_image, |line| self.install_output(line)).await?;

        // A leftover installer (for instance after a daemon crash) would hold the name.
        let name = self.installer_container_name();
        let rm = RemoveContainerOptions { force: true, v: true, link: false };
        let _ = docker::client().remove_container(&name, Some(rm.clone())).await;

        let body = self.installer_container(&script.container_image, &script.entrypoint, &tmp_dir);
        docker::client()
            .create_container(Some(CreateContainerOptions { name: Some(name.clone()), ..Default::default() }), body)
            .await
            .context("unable to create installation container")?;

        // Evaluates to the exit code of the script. The container is removed whatever the
        // outcome.
        let result = async {
            // Attached before the start so that no output is lost.
            let AttachContainerResults { output, .. } = docker::client()
                .attach_container(
                    &name,
                    Some(AttachContainerOptions { stream: true, stdout: true, stderr: true, ..Default::default() }),
                )
                .await
                .context("unable to attach to installation container")?;
            docker::client().start_container(&name, None).await.context("unable to start installation container")?;
            self.install_output("Running installation script...");
            let me = self.clone();
            let mut log = log;
            super::console::read_lines(output, move |line| {
                let _ = writeln!(log, "{line}");
                me.install_output(line);
            })
            .await;
            let info = docker::client().inspect_container(&name, None::<InspectContainerOptions>).await?;
            let st = info.state.unwrap_or_default();
            if st.running.unwrap_or(false) {
                // The stream ended early; wait for the container to finish, polling once per
                // second for up to an hour.
                let mut tries = 0;
                while tries < 3600 {
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    let i = docker::client().inspect_container(&name, None::<InspectContainerOptions>).await?;
                    if !i.state.as_ref().and_then(|s| s.running).unwrap_or(false) {
                        return Ok(i.state.and_then(|s| s.exit_code).unwrap_or(0));
                    }
                    tries += 1;
                }
                bail!("installation container did not exit in time");
            }
            anyhow::Ok(st.exit_code.unwrap_or(0))
        }
        .await;

        let _ = docker::client().remove_container(&name, Some(rm)).await;
        // Installers usually run as root: hand the files back to the daemon user, even after
        // a failed script.
        if let Err(e) = self.fs.chown_recursive("/").await {
            tracing::warn!(server = %self.uuid, error = %e, "unable to fix file ownership after installation");
        }
        let exit_code = result?;
        if exit_code != 0 {
            bail!("the installation script exited with code {exit_code}");
        }
        // Refresh the disk usage, installers usually download a lot of data.
        let _ = self.fs.disk_usage(false).await;
        Ok(())
    }

    /// Definition of the installer container.
    ///
    /// It runs with the image's default user and without the restrictions of server
    /// containers (read-only root filesystem, dropped capabilities, `no-new-privileges`),
    /// because egg scripts commonly install packages. It gets the server environment and is
    /// placed on the default network, never on a `force_outgoing_ip` one.
    fn installer_container(&self, image: &str, entrypoint: &str, tmp_dir: &Path) -> ContainerCreateBody {
        let c = config::get();
        let cfg = self.config();
        let mount = |src: &Path, target: &str| Mount {
            source: Some(src.to_string_lossy().to_string()),
            target: Some(target.into()),
            typ: Some(MountType::BIND),
            read_only: Some(false),
            ..Default::default()
        };
        let mut tmpfs = HashMap::new();
        tmpfs.insert("/tmp".to_string(), format!("rw,exec,nosuid,size={}M", c.docker.tmpfs_size.max(1)));

        // Installations often need more than the plan, so the installer limits act as a floor
        // (MiB and percent of one core). A server with unlimited memory (0) still gets the
        // installer memory limit, while unlimited CPU stays unlimited.
        let memory = cfg.build.memory_limit.max(c.docker.installer_limits.memory);
        let cpu = if cfg.build.cpu_limit == 0 { 0 } else { cfg.build.cpu_limit.max(c.docker.installer_limits.cpu) };
        let mut host = HostConfig {
            mounts: Some(vec![mount(self.fs.root(), "/mnt/server"), mount(tmp_dir, "/mnt/install")]),
            tmpfs: Some(tmpfs),
            dns: Some(c.docker.network.dns.clone()),
            log_config: Some(HostConfigLogConfig {
                typ: Some(c.docker.log_config.kind.clone()),
                config: Some(c.docker.log_config.config.clone()),
            }),
            network_mode: Some(c.docker.network.mode().to_string()),
            ..Default::default()
        };
        // No overhead multiplier here, and unlimited swap.
        if memory > 0 {
            host.memory = Some(memory * 1024 * 1024);
            host.memory_reservation = Some(memory * 1024 * 1024);
            host.memory_swap = Some(-1);
        }
        if cpu > 0 {
            host.cpu_quota = Some(cpu * 1000);
            host.cpu_period = Some(100_000);
        }
        // When a PID limit is configured, installers get at least 512 processes.
        if c.docker.container_pid_limit > 0 {
            host.pids_limit = Some(c.docker.container_pid_limit.max(512));
        }
        if !c.docker.userns_mode.is_empty() {
            host.userns_mode = Some(c.docker.userns_mode.clone());
        }
        let mut labels = HashMap::new();
        labels.insert("Service".to_string(), c.app_name.clone());
        labels.insert("ContainerType".to_string(), "server_installer".to_string());

        ContainerCreateBody {
            hostname: Some("installer".into()),
            image: Some(image.trim_start_matches('~').to_string()),
            // The script is run by the egg's interpreter (`bash`, `ash`...).
            entrypoint: Some(vec![entrypoint.to_string()]),
            cmd: Some(vec!["/mnt/install/install.sh".into()]),
            attach_stdout: Some(true),
            attach_stderr: Some(true),
            attach_stdin: Some(true),
            open_stdin: Some(true),
            tty: Some(true),
            env: Some(container::environment_variables(&cfg, &c)),
            labels: Some(labels),
            host_config: Some(host),
            ..Default::default()
        }
    }
}
