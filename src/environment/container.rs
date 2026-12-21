//! Builds Docker container definitions for servers: environment, port bindings, mounts,
//! resource limits and the hardening options applied to every server container.
//!
//! The container is recreated from these definitions on every start, so changes made in the
//! Panel take effect on the next boot (resource limits can also be updated live).

use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use bollard::models::{ContainerCreateBody, HostConfig, HostConfigLogConfig, Mount, MountType, PortBinding, PortMap};

use crate::config::{self, Config};
use crate::server::config::ServerConfiguration;

/// Capabilities removed from every server container. Game servers never need
/// them and dropping them reduces the impact of a compromised process.
const DROPPED_CAPABILITIES: &[&str] = &[
    "setpcap",
    "mknod",
    "audit_write",
    "net_raw",
    "dac_override",
    "fowner",
    "fsetid",
    "net_bind_service",
    "sys_chroot",
    "setfcap",
];

/// Mount point of the server data inside the container.
pub const CONTAINER_DATA_PATH: &str = "/home/container";

/// Variables managed by the daemon; values coming from the egg are ignored.
const RESERVED_ENV: &[&str] = &["STARTUP", "SERVER_MEMORY", "SERVER_IP", "SERVER_PORT"];

/// Environment variables passed to the server process.
///
/// The node's `TZ` always wins over the egg's. The reserved variables come last, from the
/// server definition: `STARTUP` (startup command), `SERVER_MEMORY` (MiB, without overhead),
/// and `SERVER_IP`/`SERVER_PORT` (default allocation).
pub fn environment_variables(cfg: &ServerConfiguration, c: &Config) -> Vec<String> {
    let mut env = Vec::with_capacity(cfg.environment.len() + 5);
    env.push(format!("TZ={}", c.system.timezone));
    for (k, v) in cfg.environment_strings() {
        if !RESERVED_ENV.contains(&k.as_str()) && k != "TZ" {
            env.push(format!("{k}={v}"));
        }
    }
    env.push(format!("STARTUP={}", cfg.invocation));
    env.push(format!("SERVER_MEMORY={}", cfg.build.memory_limit));
    env.push(format!("SERVER_IP={}", cfg.allocations.default.ip));
    env.push(format!("SERVER_PORT={}", cfg.allocations.default.port));
    env
}

/// User the container processes run as, as `uid:gid`. In rootless mode the IDs configured for
/// the inside of the container are used, since the rootless engine remaps them to the
/// unprivileged user running it.
pub fn container_user(c: &Config) -> String {
    if c.system.user.rootless.enabled {
        format!("{}:{}", c.system.user.rootless.container_uid, c.system.user.rootless.container_gid)
    } else {
        format!("{}:{}", c.system.user.uid, c.system.user.gid)
    }
}

/// Port bindings for every allocation, TCP and UDP.
///
/// Returns the binding map and the exposed `port/proto` keys. Each port is published 1:1 (same
/// port inside and outside) on its allocation IP, for both protocols since the Panel does not
/// say which one the game uses.
pub fn port_bindings(cfg: &ServerConfiguration, c: &Config) -> (PortMap, Vec<String>) {
    let mut bindings: PortMap = HashMap::new();
    let mut exposed = BTreeSet::new();
    for (ip, ports) in &cfg.allocations.mappings {
        // Loopback allocations are bound on the docker interface so that other
        // containers on the node (proxies...) can reach them.
        let host_ip = if ip == "127.0.0.1" { c.docker.network.interface.clone() } else { ip.clone() };
        for port in ports {
            for proto in ["tcp", "udp"] {
                let key = format!("{port}/{proto}");
                exposed.insert(key.clone());
                bindings
                    .entry(key)
                    .or_insert_with(|| Some(Vec::new()))
                    .get_or_insert_with(Vec::new)
                    .push(PortBinding { host_ip: Some(host_ip.clone()), host_port: Some(port.to_string()) });
            }
        }
    }
    (bindings, exposed.into_iter().collect())
}

fn bind(source: impl Into<String>, target: impl Into<String>, read_only: bool) -> Mount {
    Mount {
        source: Some(source.into()),
        target: Some(target.into()),
        typ: Some(MountType::BIND),
        read_only: Some(read_only),
        ..Default::default()
    }
}

/// Returns true when `source` is inside one of the allowed mount directories.
///
/// The check is lexical: any `..` is refused outright and symlinks are not resolved, so a
/// symlink inside an allowed directory still mounts its target (mount sources are defined by
/// Panel administrators, not by users).
fn mount_allowed(source: &str, allowed: &[String]) -> bool {
    let src = Path::new(source);
    if !src.is_absolute() || source.contains("..") {
        return false;
    }
    allowed.iter().any(|a| {
        // `Path::starts_with` compares whole components: `/srv/sharedx` is not inside
        // `/srv/shared`.
        let a = a.trim_end_matches('/');
        !a.is_empty() && (source == a || src.starts_with(a))
    })
}

/// Writes (once) the per-server machine-id file and returns its path.
///
/// The ID is the 32 hex digits of the server UUID, so it is unique per server and stable
/// across container recreations. An existing file is never rewritten.
fn machine_id_file(uuid: &str, c: &Config) -> Result<PathBuf> {
    let dir = Path::new(&c.system.machine_id.directory);
    std::fs::create_dir_all(dir).with_context(|| format!("unable to create {}", dir.display()))?;
    let path = dir.join(uuid);
    if !path.exists() {
        let id: String = uuid.chars().filter(|c| c.is_ascii_hexdigit()).collect::<String>().to_lowercase();
        let id = format!("{id:0<32}");
        std::fs::write(&path, format!("{}\n", &id[..32]))
            .with_context(|| format!("unable to write {}", path.display()))?;
    }
    Ok(path)
}

/// Mounts of a server container.
///
/// The data directory always comes first. Extra mounts outside `allowed_mounts` are skipped
/// with a warning instead of failing the start. The node-wide `passwd`/`group` files let the
/// image resolve the non-root UID the process runs as.
pub fn mounts(cfg: &ServerConfiguration, data_dir: &Path, c: &Config) -> Vec<Mount> {
    let mut out = vec![bind(data_dir.to_string_lossy(), CONTAINER_DATA_PATH, false)];
    for m in &cfg.mounts {
        if m.source.is_empty() || m.target.is_empty() {
            continue;
        }
        if !mount_allowed(&m.source, &c.allowed_mounts) {
            tracing::warn!(server = %cfg.uuid, source = %m.source, "refusing to mount a directory that is not in allowed_mounts");
            continue;
        }
        out.push(bind(&m.source, &m.target, m.read_only));
    }
    if c.system.passwd.enable {
        let dir = Path::new(&c.system.passwd.directory);
        out.push(bind(dir.join("passwd").to_string_lossy(), "/etc/passwd", true));
        out.push(bind(dir.join("group").to_string_lossy(), "/etc/group", true));
    }
    if c.system.machine_id.enable {
        match machine_id_file(&cfg.uuid, c) {
            Ok(p) => out.push(bind(p.to_string_lossy(), "/etc/machine-id", true)),
            Err(e) => tracing::warn!(server = %cfg.uuid, error = %e, "unable to create machine-id file"),
        }
    }
    out
}

/// Resource limits of a server container. Also used to update the limits of a running
/// container in place; installer containers compute their own limits.
///
/// A limit of 0 (memory, CPU) means unlimited and leaves the corresponding fields unset.
pub fn resource_limits(cfg: &ServerConfiguration, c: &Config, host: &mut HostConfig) {
    let b = &cfg.build;
    if b.memory_limit > 0 {
        // The hard limit includes the overhead multiplier (runtimes such as the JVM use more
        // than their heap); the soft reservation is the memory of the plan itself.
        host.memory = Some(b.bounded_memory_bytes());
        host.memory_reservation = Some(b.memory_bytes());
        host.memory_swap = Some(b.converted_swap());
    }
    if b.cpu_limit > 0 {
        // `cpu_limit` is a percentage of one core: over a 100 ms period, 100 % is a quota of
        // 100 000 µs, i.e. one full core.
        host.cpu_quota = Some(b.cpu_limit * 1000);
        host.cpu_period = Some(100_000);
    }
    // Same CPU weight for every server (Docker's default).
    host.cpu_shares = Some(1024);
    // Docker only accepts block I/O weights from 10 to 1000; other values keep the default.
    if (10..=1000).contains(&b.io_weight) {
        host.blkio_weight = Some(b.io_weight);
    }
    // Ignored by Docker on cgroup v2 hosts, where the OOM killer cannot be disabled.
    host.oom_kill_disable = Some(b.oom_disabled());
    if c.docker.container_pid_limit > 0 {
        host.pids_limit = Some(c.docker.container_pid_limit);
    }
    // Pins the process to the listed cores (cpuset syntax such as `0-3,6`).
    if !b.threads.trim().is_empty() {
        host.cpuset_cpus = Some(b.threads.trim().to_string());
    }
}

/// Full definition of the container running a server.
pub async fn server_container(cfg: &ServerConfiguration, data_dir: &Path) -> Result<ContainerCreateBody> {
    let c = config::get();
    let (port_bindings, exposed) = port_bindings(cfg, &c);

    let mut network_mode = c.docker.network.mode().to_string();
    // Wildcard and loopback allocations have no usable source address, so those servers stay
    // on the default network even with `force_outgoing_ip`.
    let default_ip = cfg.allocations.default.ip.as_str();
    if cfg.allocations.force_outgoing_ip
        && !default_ip.is_empty()
        && default_ip != "0.0.0.0"
        && default_ip != "127.0.0.1"
    {
        network_mode = crate::environment::docker::ensure_outgoing_ip_network(default_ip).await?;
    }

    // `tmpfs_size` is in MiB. With a read-only root filesystem, `/tmp` and the data mount
    // are the only writable locations.
    let mut tmpfs = HashMap::new();
    tmpfs.insert("/tmp".to_string(), format!("rw,exec,nosuid,size={}M", c.docker.tmpfs_size.max(1)));

    let mut host = HostConfig {
        port_bindings: Some(port_bindings),
        mounts: Some(mounts(cfg, data_dir, &c)),
        tmpfs: Some(tmpfs),
        dns: Some(c.docker.network.dns.clone()),
        log_config: Some(HostConfigLogConfig {
            typ: Some(c.docker.log_config.kind.clone()),
            config: Some(c.docker.log_config.config.clone()),
        }),
        security_opt: Some(vec!["no-new-privileges".into()]),
        readonly_rootfs: Some(true),
        cap_drop: Some(DROPPED_CAPABILITIES.iter().map(|s| s.to_string()).collect()),
        network_mode: Some(network_mode),
        ..Default::default()
    };
    if !c.docker.userns_mode.is_empty() {
        host.userns_mode = Some(c.docker.userns_mode.clone());
    }
    resource_limits(cfg, &c, &mut host);

    // Same labels as Wings, for external tools that filter containers by them. Inserted after
    // the Panel labels so that those cannot override them.
    let mut labels: HashMap<String, String> = cfg.labels.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
    labels.insert("Service".into(), c.app_name.clone());
    labels.insert("ContainerType".into(), "server_process".into());

    Ok(ContainerCreateBody {
        hostname: Some(cfg.uuid.clone()),
        domainname: (!c.docker.domainname.is_empty()).then(|| c.docker.domainname.clone()),
        user: Some(container_user(&c)),
        attach_stdin: Some(true),
        attach_stdout: Some(true),
        attach_stderr: Some(true),
        open_stdin: Some(true),
        tty: Some(true),
        exposed_ports: Some(exposed),
        // The `~` prefix (local-only image) is a daemon convention unknown to Docker.
        image: Some(cfg.container.image.trim_start_matches('~').to_string()),
        env: Some(environment_variables(cfg, &c)),
        labels: Some(labels),
        host_config: Some(host),
        ..Default::default()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn server() -> ServerConfiguration {
        serde_json::from_value(serde_json::json!({
            "uuid": "8f2e1c55-0000-4000-8000-000000000001",
            "invocation": "./start.sh",
            "environment": { "STARTUP": "ignored", "EULA": "true" },
            "allocations": { "default": { "ip": "0.0.0.0", "port": 25565 }, "mappings": { "0.0.0.0": [25565, 25575], "127.0.0.1": [8080] } },
            "build": { "memory_limit": 1024, "swap": 0, "cpu_limit": 150, "io_weight": 500, "disk_space": 1000 },
            "container": { "image": "ghcr.io/photon/yolks:java_21" }
        }))
        .unwrap()
    }

    #[test]
    fn env_and_ports() {
        let c = Config::default();
        let s = server();
        let env = environment_variables(&s, &c);
        assert!(env.contains(&"STARTUP=./start.sh".to_string()));
        assert!(env.contains(&"SERVER_PORT=25565".to_string()));
        assert!(env.contains(&"EULA=true".to_string()));
        assert!(!env.iter().any(|e| e == "STARTUP=ignored"));
        let (bindings, exposed) = port_bindings(&s, &c);
        assert_eq!(exposed.len(), 6);
        let b = bindings["8080/tcp"].as_ref().unwrap();
        assert_eq!(b[0].host_ip.as_deref(), Some("172.18.0.1"));
    }

    #[test]
    fn limits() {
        let c = Config::default();
        let s = server();
        let mut h = HostConfig::default();
        resource_limits(&s, &c, &mut h);
        assert_eq!(h.cpu_quota, Some(150_000));
        assert_eq!(h.memory_reservation, Some(1024 * 1024 * 1024));
        assert!(h.memory.unwrap() > 1024 * 1024 * 1024);
        assert_eq!(h.memory_swap, h.memory);
    }

    #[test]
    fn allowed_mounts() {
        let allowed = vec!["/srv/shared".to_string()];
        assert!(mount_allowed("/srv/shared/maps", &allowed));
        assert!(mount_allowed("/srv/shared", &allowed));
        assert!(!mount_allowed("/srv/sharedx", &allowed));
        assert!(!mount_allowed("/srv/shared/../../etc", &allowed));
        assert!(!mount_allowed("/etc", &allowed));
    }
}
