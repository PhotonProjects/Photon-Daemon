//! Power management of a server: start, stop, restart, kill, console attach,
//! resource usage collection and crash detection.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use anyhow::{Context, anyhow};
use bollard::container::AttachContainerResults;
use bollard::models::{ContainerInspectResponse, ContainerUpdateBody};
use bollard::query_parameters::{
    AttachContainerOptions, CreateContainerOptions, InspectContainerOptions, KillContainerOptions,
    RemoveContainerOptions, StatsOptions, StopContainerOptions,
};
use futures_util::StreamExt;
use serde::Deserialize;
use tokio::io::AsyncWriteExt;
use tokio_util::sync::CancellationToken;

use super::Server;
use crate::config;
use crate::environment::stats::{self, CgroupReader, Sample};
use crate::environment::{ProcessState, container, docker};
use crate::events::Event;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PowerAction {
    Start,
    Stop,
    Restart,
    Kill,
}

impl PowerAction {
    pub fn as_str(&self) -> &'static str {
        match self {
            PowerAction::Start => "start",
            PowerAction::Stop => "stop",
            PowerAction::Restart => "restart",
            PowerAction::Kill => "kill",
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum PowerError {
    #[error("another power action is currently being processed for this server, please try again later")]
    Locked,
    #[error("this server is currently suspended")]
    Suspended,
    #[error("cannot perform a power action: {0}")]
    Busy(&'static str),
    #[error("not enough disk space available to start the server")]
    DiskSpace,
    #[error("the server start was aborted")]
    Aborted,
    #[error(transparent)]
    Other(#[from] anyhow::Error),
}

/// Maximum time a restart waits for the process to stop before killing it.
const RESTART_STOP_TIMEOUT: Duration = Duration::from_secs(600);
/// Maximum time a start request waits for a stopping server to exit.
const START_WHILE_STOPPING_TIMEOUT: Duration = Duration::from_secs(60);
/// Maximum time an install, restore or transfer waits for the power action
/// in progress to finish.
const EXCLUSIVE_LOCK_TIMEOUT: Duration = Duration::from_secs(120);

impl Server {
    /// Executes a power action. `wait` is how long to wait for a concurrent
    /// power action to finish (`None` fails immediately).
    pub async fn handle_power_action(
        self: &Arc<Self>,
        action: PowerAction,
        wait: Option<Duration>,
    ) -> Result<(), PowerError> {
        if let Some(reason) = self.busy_reason() {
            return Err(PowerError::Busy(reason));
        }
        if action == PowerAction::Kill {
            return self.kill().await.map_err(PowerError::Other);
        }
        let _guard = match wait {
            None => self.power_lock.try_lock().map_err(|_| PowerError::Locked)?,
            Some(d) => tokio::time::timeout(d, self.power_lock.lock()).await.map_err(|_| PowerError::Locked)?,
        };
        // An install, restore or transfer may have begun while waiting.
        if let Some(reason) = self.busy_reason() {
            return Err(PowerError::Busy(reason));
        }
        tracing::info!(server = %self.uuid, action = action.as_str(), "processing power action");
        match action {
            PowerAction::Start => {
                // A start requested while the server is still stopping is
                // queued until the process exits instead of being dropped.
                if self.state() == ProcessState::Stopping {
                    self.wait_for_stop(wait.unwrap_or(START_WHILE_STOPPING_TIMEOUT), false).await?;
                }
                if self.state() != ProcessState::Offline || self.adopt_running_container().await? {
                    return Ok(());
                }
                let token = self.new_start_token();
                self.on_before_start().await?;
                self.start_container(&token).await
            }
            PowerAction::Stop => self.stop().await.map_err(PowerError::Other),
            PowerAction::Restart => {
                // Created first so that a kill during the stop phase also
                // cancels the start that follows.
                let token = self.new_start_token();
                self.adopt_running_container().await?;
                self.stop().await?;
                self.wait_for_stop(RESTART_STOP_TIMEOUT, true).await?;
                self.on_before_start().await?;
                self.start_container(&token).await
            }
            PowerAction::Kill => unreachable!("handled above"),
        }
    }

    fn new_start_token(&self) -> CancellationToken {
        let token = CancellationToken::new();
        *self.start_cancel.lock().expect("start token lock poisoned") = token.clone();
        token
    }

    /// Aborts the start in progress, if any.
    pub(super) fn cancel_start(&self) {
        self.start_cancel.lock().expect("start token lock poisoned").cancel();
    }

    /// The daemon may believe the server is offline while its container runs
    /// (the boot sequence has not re-attached it yet): attach to it instead of
    /// recreating it, which would kill the process. Returns true if attached.
    async fn adopt_running_container(self: &Arc<Self>) -> Result<bool, PowerError> {
        if self.state() != ProcessState::Offline || !self.container_running().await {
            return Ok(false);
        }
        tracing::info!(server = %self.uuid, "server container is already running, re-attaching");
        self.reattach().await?;
        Ok(true)
    }

    /// Prepares an exclusive operation (install, restore, transfer) whose busy
    /// flag is already set, so no new power action can begin: aborts the start
    /// in progress, waits for the current power action and stops the process.
    /// `stopping` is called before a stop is requested.
    pub(super) async fn stop_for_exclusive(
        self: &Arc<Self>,
        timeout: Duration,
        stopping: impl FnOnce(),
    ) -> anyhow::Result<()> {
        self.cancel_start();
        let _guard = tokio::time::timeout(EXCLUSIVE_LOCK_TIMEOUT, self.power_lock.lock())
            .await
            .map_err(|_| anyhow!("timed out waiting for the current power action to finish"))?;
        self.adopt_running_container().await?;
        if self.state() != ProcessState::Offline {
            stopping();
            self.stop().await?;
            self.wait_for_stop(timeout, true).await?;
        }
        Ok(())
    }

    /// Boxed variant of [`Server::handle_power_action`] with an explicit type,
    /// for call sites that are themselves reachable from a power action (sync,
    /// crash handling) and would otherwise create a recursive future type.
    pub fn power_action_boxed(
        self: Arc<Self>,
        action: PowerAction,
        wait: Option<Duration>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), PowerError>> + Send>> {
        Box::pin(async move { self.handle_power_action(action, wait).await })
    }

    /// Checks and preparations performed before every boot.
    async fn on_before_start(self: &Arc<Self>) -> Result<(), PowerError> {
        if self.client.is_some() {
            self.sync().await?;
        }
        if self.is_suspended() {
            return Err(PowerError::Suspended);
        }
        if self.fs.disk_limit() > 0 {
            self.events.daemon_message("Checking server disk space usage, this could take a few seconds...");
        }
        if self.fs.has_space_available(false).await.is_err() {
            self.events
                .daemon_message("Not enough disk space available to start the server, free some space and try again.");
            return Err(PowerError::DiskSpace);
        }
        self.events.daemon_message("Updating process configuration files...");
        self.update_config_files().await;
        self.fs.ensure_root().await.map_err(|e| anyhow!(e))?;
        Ok(())
    }

    /// (Re)creates the container with the latest configuration and starts it,
    /// unless `token` gets cancelled first.
    async fn start_container(self: &Arc<Self>, token: &CancellationToken) -> Result<(), PowerError> {
        if token.is_cancelled() {
            return Err(PowerError::Aborted);
        }
        self.stop_requested.store(false, Ordering::Release);
        self.set_state(ProcessState::Starting);
        let aborted = || anyhow!(PowerError::Aborted);
        let res = async {
            let cfg = self.config();
            self.remove_container().await?;
            self.events.daemon_message("Pulling Docker container image, this could take a few minutes to complete...");
            let image = cfg.container.image.clone();
            tokio::select! {
                r = docker::pull_image(&image, |line| tracing::debug!(server = %self.uuid, "{line}")) => r?,
                _ = token.cancelled() => return Err(aborted()),
            }
            self.events.daemon_message("Finished pulling Docker container image");
            let body = container::server_container(&cfg, self.fs.root()).await?;
            if token.is_cancelled() {
                return Err(aborted());
            }
            docker::client()
                .create_container(
                    Some(CreateContainerOptions { name: Some(self.uuid.clone()), ..Default::default() }),
                    body,
                )
                .await
                .context("unable to create server container")?;
            self.attach().await?;
            if token.is_cancelled() {
                return Err(aborted());
            }
            docker::client().start_container(&self.uuid, None).await.context("unable to start server container")?;
            if token.is_cancelled() {
                // Cancelled while Docker was starting the container.
                let _ = self.kill_process().await;
                return Err(aborted());
            }
            self.on_container_started().await;
            anyhow::Ok(())
        }
        .await;
        if let Err(e) = res {
            self.stop_requested.store(true, Ordering::Release);
            self.set_state(ProcessState::Offline);
            if token.is_cancelled() {
                tracing::info!(server = %self.uuid, "server start aborted");
                self.events.daemon_message("Server start aborted.");
                // Ends the attach stream of a created but never started container.
                let _ = self.remove_container().await;
                return Err(PowerError::Aborted);
            }
            tracing::error!(server = %self.uuid, error = format!("{e:#}"), "failed to start server");
            self.events.daemon_message(format!("Failed to start the server: {e:#}"));
            return Err(PowerError::Other(e));
        }
        Ok(())
    }

    /// Called once the container runs: records the start time and starts
    /// resource usage collection.
    async fn on_container_started(self: &Arc<Self>) {
        let info = docker::client().inspect_container(&self.uuid, None::<InspectContainerOptions>).await.ok();
        let started = info
            .as_ref()
            .and_then(|i| i.state.as_ref())
            .and_then(|s| s.started_at.as_deref())
            .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
            .map(|d| d.with_timezone(&chrono::Utc))
            .unwrap_or_else(chrono::Utc::now);
        *self.started_at.lock().expect("started_at lock poisoned") = Some(started);
        let pid = info.as_ref().and_then(|i| i.state.as_ref()).and_then(|s| s.pid).unwrap_or(0).max(0) as u32;
        let me = self.clone();
        let handle = tokio::spawn(async move { me.stats_loop(pid).await });
        let mut tasks = self.tasks.lock().expect("tasks lock poisoned");
        tasks.abort_stats();
        tasks.stats = Some(handle);
    }

    /// Attaches to the container: stdin is kept for commands and the output
    /// stream is processed until the process exits.
    pub(super) async fn attach(self: &Arc<Self>) -> anyhow::Result<()> {
        let opts =
            AttachContainerOptions { stream: true, stdin: true, stdout: true, stderr: true, ..Default::default() };
        let AttachContainerResults { output, input } = docker::client()
            .attach_container(&self.uuid, Some(opts))
            .await
            .context("unable to attach to server container")?;
        *self.stdin.lock().await = Some(input);
        let handle = tokio::spawn(self.clone().output_task(output));
        let mut tasks = self.tasks.lock().expect("tasks lock poisoned");
        if let Some(old) = tasks.attach.replace(handle) {
            old.abort();
        }
        Ok(())
    }

    /// Processes the console output until the process exits. Boxed with an
    /// explicit type to break the recursive future type (exit -> crash
    /// restart -> attach -> exit...).
    fn output_task(
        self: Arc<Self>,
        output: std::pin::Pin<
            Box<dyn futures_util::Stream<Item = Result<bollard::container::LogOutput, bollard::errors::Error>> + Send>,
        >,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>> {
        Box::pin(async move {
            let reader = self.clone();
            super::console::read_lines(output, move |line| reader.on_console_line(line)).await;
            self.on_process_exit().await;
        })
    }

    /// Boxed variant of [`Server::attach`], used from the exit handler to break
    /// the recursive future type.
    fn attach_boxed(
        self: Arc<Self>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = anyhow::Result<()>> + Send>> {
        Box::pin(async move { self.attach().await })
    }

    /// Re-attaches to an already running container (daemon restart).
    pub(super) async fn reattach(self: &Arc<Self>) -> anyhow::Result<()> {
        self.attach().await?;
        self.stop_requested.store(false, Ordering::Release);
        self.set_state(ProcessState::Running);
        self.on_container_started().await;
        Ok(())
    }

    async fn inspect(&self) -> Option<ContainerInspectResponse> {
        docker::client().inspect_container(&self.uuid, None::<InspectContainerOptions>).await.ok()
    }

    /// Returns true when the server container exists and is running.
    pub async fn container_running(&self) -> bool {
        self.inspect().await.and_then(|i| i.state).and_then(|s| s.running).unwrap_or(false)
    }

    /// Called when the attach stream ends.
    async fn on_process_exit(self: &Arc<Self>) {
        *self.stdin.lock().await = None;
        self.tasks.lock().expect("tasks lock poisoned").abort_stats();
        if self.ctx.is_cancelled() {
            self.set_state(ProcessState::Offline);
            return;
        }

        let info = self.inspect().await;
        let st = info.as_ref().and_then(|i| i.state.clone());
        if st.as_ref().and_then(|s| s.running).unwrap_or(false) {
            // The stream dropped (dockerd restart...) but the process lives on.
            tracing::warn!(server = %self.uuid, "console stream closed while the container is still running, re-attaching");
            tokio::time::sleep(Duration::from_secs(1)).await;
            // This task is the current attach task: detach its handle so that
            // attaching again does not abort it midway.
            drop(self.tasks.lock().expect("tasks lock poisoned").attach.take());
            if self.clone().attach_boxed().await.is_ok() {
                self.on_container_started().await;
                return;
            }
        }
        let exit_code = st.as_ref().and_then(|s| s.exit_code).unwrap_or(0);
        let oom = st.as_ref().and_then(|s| s.oom_killed).unwrap_or(false);
        let requested = self.stop_requested.swap(false, Ordering::AcqRel);
        let previous = self.state();
        *self.started_at.lock().expect("started_at lock poisoned") = None;
        self.set_state(ProcessState::Offline);
        tracing::info!(server = %self.uuid, exit_code, oom_killed = oom, requested, "server process exited");

        if requested || previous == ProcessState::Stopping || previous == ProcessState::Offline {
            return;
        }
        self.handle_crash(exit_code, oom).await;
    }

    async fn handle_crash(self: &Arc<Self>, exit_code: i64, oom: bool) {
        let c = config::get();
        if !c.system.crash_detection.enabled || !self.config().crash_detection_enabled {
            tracing::debug!(server = %self.uuid, "crash detection disabled, not restarting");
            return;
        }
        if exit_code == 0 && !oom && !c.system.crash_detection.detect_clean_exit_as_crash {
            return;
        }
        self.events.daemon_message("---------- Detected server process in a crashed state! ----------");
        self.events.daemon_message(format!("Exit code: {exit_code}"));
        self.events.daemon_message(format!("Out of memory: {oom}"));

        let timeout = Duration::from_secs(c.system.crash_detection.timeout);
        {
            let mut last = self.last_crash.lock().expect("crash lock poisoned");
            if let Some(t) = *last
                && t.elapsed() < timeout
            {
                self.events.daemon_message(format!(
                    "Aborting automatic restart, last crash occurred less than {} seconds ago.",
                    timeout.as_secs()
                ));
                tracing::warn!(server = %self.uuid, "server crashed twice in a short period, not restarting");
                return;
            }
            *last = Some(Instant::now());
        }
        tracing::warn!(server = %self.uuid, exit_code, oom, "server crashed, restarting");
        let me = self.clone();
        tokio::spawn(async move {
            if let Err(e) = me.clone().power_action_boxed(PowerAction::Start, Some(Duration::from_secs(30))).await {
                tracing::error!(server = %me.uuid, error = %e, "failed to restart crashed server");
            }
        });
    }

    /// Asks the process to stop using the method configured by the egg.
    pub async fn stop(self: &Arc<Self>) -> anyhow::Result<()> {
        if self.state() == ProcessState::Offline {
            return Ok(());
        }
        self.stop_requested.store(true, Ordering::Release);
        self.set_state(ProcessState::Stopping);
        let stop = self.process_config().stop.clone();
        match stop.kind.as_str() {
            "command" if !stop.value.is_empty() => {
                if self.send_command(&stop.value).await.is_ok() {
                    return Ok(());
                }
                tracing::debug!(server = %self.uuid, "stdin unavailable, falling back to docker stop");
            }
            "signal" => {
                let signal = normalize_signal(&stop.value);
                match docker::client()
                    .kill_container(&self.uuid, Some(KillContainerOptions { signal: signal.clone() }))
                    .await
                {
                    Ok(()) => return Ok(()),
                    Err(e) if docker::is_not_found(&e) => {
                        self.set_state(ProcessState::Offline);
                        return Ok(());
                    }
                    Err(e) => {
                        tracing::warn!(server = %self.uuid, signal, error = %e, "unable to signal container, falling back to docker stop")
                    }
                }
            }
            _ => {}
        }
        // `docker stop`: sends the stop signal and waits indefinitely, the
        // caller decides when to escalate to a kill.
        let uuid = self.uuid.clone();
        let me = self.clone();
        tokio::spawn(async move {
            let opts = StopContainerOptions { t: Some(-1), signal: None };
            if let Err(e) = docker::client().stop_container(&uuid, Some(opts)).await {
                if docker::is_not_found(&e) {
                    me.set_state(ProcessState::Offline);
                } else if !matches!(e, bollard::errors::Error::DockerResponseServerError { status_code: 304, .. }) {
                    tracing::warn!(server = %uuid, error = %e, "unable to stop container");
                }
            }
        });
        Ok(())
    }

    /// Waits for the process to stop. When `terminate` is set the process is
    /// killed once the timeout elapses.
    pub async fn wait_for_stop(self: &Arc<Self>, timeout: Duration, terminate: bool) -> anyhow::Result<()> {
        let mut rx = self.state.subscribe();
        if *rx.borrow() == ProcessState::Offline {
            return Ok(());
        }
        let wait = rx.wait_for(|s| *s == ProcessState::Offline);
        if tokio::time::timeout(timeout, wait).await.is_ok() {
            return Ok(());
        }
        if !terminate {
            anyhow::bail!("server did not stop within {} seconds", timeout.as_secs());
        }
        self.events.daemon_message("Server did not stop in time, terminating the process...");
        self.kill_process().await?;
        let mut rx = self.state.subscribe();
        let _ = tokio::time::timeout(Duration::from_secs(30), rx.wait_for(|s| *s == ProcessState::Offline)).await;
        Ok(())
    }

    /// Kills the process immediately and aborts a start in progress.
    pub async fn kill(self: &Arc<Self>) -> anyhow::Result<()> {
        self.cancel_start();
        self.kill_process().await
    }

    /// Kills the process (SIGKILL).
    async fn kill_process(self: &Arc<Self>) -> anyhow::Result<()> {
        self.stop_requested.store(true, Ordering::Release);
        match docker::client().kill_container(&self.uuid, Some(KillContainerOptions { signal: "SIGKILL".into() })).await
        {
            Ok(()) => Ok(()),
            Err(e) if docker::is_not_found(&e) => {
                self.set_state(ProcessState::Offline);
                Ok(())
            }
            // 409: container is not running.
            Err(bollard::errors::Error::DockerResponseServerError { status_code: 409, .. }) => {
                self.set_state(ProcessState::Offline);
                Ok(())
            }
            Err(e) => Err(e).context("unable to kill container"),
        }
    }

    /// Writes a command to the process stdin.
    pub async fn send_command(&self, command: &str) -> anyhow::Result<()> {
        let mut guard = self.stdin.lock().await;
        let stdin = guard.as_mut().ok_or_else(|| anyhow!("the server is not running"))?;
        let mut data = Vec::with_capacity(command.len() + 1);
        data.extend_from_slice(command.as_bytes());
        data.push(b'\n');
        stdin.write_all(&data).await.context("unable to write to server stdin")?;
        stdin.flush().await.context("unable to write to server stdin")?;
        Ok(())
    }

    /// Removes the server container if it exists.
    pub async fn remove_container(&self) -> anyhow::Result<()> {
        let opts = RemoveContainerOptions { force: true, v: true, link: false };
        match docker::client().remove_container(&self.uuid, Some(opts)).await {
            Ok(()) => Ok(()),
            Err(e) if docker::is_not_found(&e) => Ok(()),
            Err(e) => Err(e).context("unable to remove existing server container"),
        }
    }

    /// Applies the current limits to a running container without restarting it.
    pub(super) async fn update_container_limits(&self) -> anyhow::Result<()> {
        let cfg = self.config();
        let c = config::get();
        let mut host = bollard::models::HostConfig::default();
        container::resource_limits(&cfg, &c, &mut host);
        let body = ContainerUpdateBody {
            memory: host.memory,
            memory_reservation: host.memory_reservation,
            memory_swap: host.memory_swap,
            cpu_quota: host.cpu_quota,
            cpu_period: host.cpu_period,
            cpu_shares: host.cpu_shares,
            blkio_weight: host.blkio_weight,
            pids_limit: host.pids_limit,
            cpuset_cpus: host.cpuset_cpus,
            ..Default::default()
        };
        docker::client().update_container(&self.uuid, body).await.context("unable to update container limits")?;
        Ok(())
    }

    /// Collects resource usage while the process runs.
    async fn stats_loop(self: Arc<Self>, pid: u32) {
        let native = if config::get().docker.native_stats { CgroupReader::discover(pid) } else { None };
        let mut tick: u64 = 0;
        if let Some(mut reader) = native {
            tracing::debug!(server = %self.uuid, "collecting resource usage from cgroups");
            let mut interval = tokio::time::interval(Duration::from_secs(1));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                interval.tick().await;
                let Some(sample) = reader.sample() else { break };
                self.apply_sample(sample, tick);
                tick += 1;
            }
        } else {
            tracing::debug!(server = %self.uuid, "collecting resource usage from the docker stats API");
            let opts = StatsOptions { stream: true, one_shot: false };
            let mut stream = docker::client().stats(&self.uuid, Some(opts));
            while let Some(Ok(s)) = stream.next().await {
                self.apply_sample(stats::from_docker(&s), tick);
                tick += 1;
            }
        }
    }

    fn apply_sample(self: &Arc<Self>, s: Sample, tick: u64) {
        let state = self.state();
        if state == ProcessState::Offline {
            return;
        }
        {
            let mut r = self.resources.lock().expect("resources lock poisoned");
            r.memory_bytes = s.memory_bytes;
            if s.memory_limit_bytes > 0 {
                r.memory_limit_bytes = s.memory_limit_bytes;
            }
            r.cpu_absolute = s.cpu_absolute;
            r.network = s.network;
        }
        // Refresh disk usage in the background (the filesystem caches it).
        if tick.is_multiple_of(30) {
            let me = self.clone();
            tokio::spawn(async move {
                let _ = me.fs.disk_usage(false).await;
            });
        }
        if self.events.has_subscribers()
            && let Ok(json) = serde_json::to_string(&self.resources())
        {
            self.events.publish(Event::Stats(json.into()));
        }
    }
}

/// Converts the stop value of an egg into a signal name understood by Docker.
fn normalize_signal(v: &str) -> String {
    let v = v.trim();
    match v {
        "^C" | "" => "SIGINT".into(),
        "^\\" => "SIGQUIT".into(),
        other if other.starts_with("SIG") => other.to_uppercase(),
        other => format!("SIG{}", other.to_uppercase()),
    }
}

#[cfg(test)]
mod tests {
    use super::normalize_signal;

    #[test]
    fn signals() {
        assert_eq!(normalize_signal("^C"), "SIGINT");
        assert_eq!(normalize_signal("SIGTERM"), "SIGTERM");
        assert_eq!(normalize_signal("term"), "SIGTERM");
    }
}
