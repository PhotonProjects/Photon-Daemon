//! Docker related configuration (`docker`).
//!
//! Container settings apply to containers created after the change (each
//! server start recreates its container). The network creation settings
//! (driver, subnets, MTU, ICC...) are only used when the daemon creates its
//! Docker network, which happens once: an existing network is never
//! modified.

use std::collections::{BTreeMap, HashMap};

use serde::{Deserialize, Serialize};

use super::Registries;

/// Docker daemon connection and container settings (`docker`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct DockerConfiguration {
    /// Docker endpoint. Only local unix sockets are supported; the
    /// `unix://` prefix is optional.
    pub socket: String,
    pub network: DockerNetworkConfiguration,
    /// Domain name set on server containers (empty = none).
    pub domainname: String,
    /// Credentials for private registries, keyed by registry host.
    pub registries: Registries,
    /// Size of the `/tmp` tmpfs mounted in server and installer containers,
    /// in MiB (values below 1 count as 1).
    pub tmpfs_size: u64,
    /// Maximum number of processes per container (0 = unlimited). Installer
    /// containers get at least 512 when a limit is set.
    pub container_pid_limit: i64,
    pub installer_limits: InstallerLimits,
    pub overhead: Overhead,
    /// Kept for compatibility; Photon always uses the lightest inspect calls.
    pub use_performant_inspect: bool,
    /// Docker `userns_mode` of server and installer containers (e.g. `host`
    /// to opt out of daemon-wide user namespace remapping). Empty keeps the
    /// Docker default.
    pub userns_mode: String,
    pub log_config: ContainerLogConfig,
    /// Reads resource usage from cgroups v2 directly instead of the Docker
    /// stats API when possible. Much cheaper for both dockerd and the daemon.
    pub native_stats: bool,
}

impl Default for DockerConfiguration {
    fn default() -> Self {
        Self {
            socket: "unix:///var/run/docker.sock".into(),
            network: DockerNetworkConfiguration::default(),
            domainname: String::new(),
            registries: HashMap::new(),
            tmpfs_size: 100,
            container_pid_limit: 512,
            installer_limits: InstallerLimits::default(),
            overhead: Overhead::default(),
            use_performant_inspect: true,
            userns_mode: String::new(),
            log_config: ContainerLogConfig::default(),
            native_stats: true,
        }
    }
}

impl DockerConfiguration {
    /// Path of the unix socket of the Docker daemon.
    pub fn socket_path(&self) -> String {
        let s = self.socket.trim();
        s.strip_prefix("unix://").unwrap_or(s).to_string()
    }
}

/// Docker network of the servers (`docker.network`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct DockerNetworkConfiguration {
    /// IP of the docker network interface on the host, used for allocations
    /// bound to `127.0.0.1` and for `{{config.docker.interface}}`.
    /// Overwritten at startup with the IPv4 gateway of the network.
    pub interface: String,
    /// DNS servers given to server and installer containers.
    pub dns: Vec<String>,
    /// Name of the Docker network created by the daemon (bridge `photon0`).
    pub name: String,
    /// Accepted for compatibility with panel-generated configurations; not
    /// used.
    pub ispn: bool,
    /// Docker network driver. Bridge options (ICC, MTU, masquerading, bridge
    /// name) are not sent for the `host`, `overlay` and `weavemesh` drivers.
    pub driver: String,
    /// Network mode of server and installer containers; empty means the
    /// network `name`.
    pub network_mode: String,
    /// Creates an internal network: containers get no outbound access.
    pub is_internal: bool,
    /// Allows containers on the network to reach each other.
    pub enable_icc: bool,
    /// MTU of the network, in bytes.
    pub network_mtu: u32,
    pub interfaces: NetworkInterfaces,
}

impl Default for DockerNetworkConfiguration {
    fn default() -> Self {
        Self {
            interface: "172.18.0.1".into(),
            dns: vec!["1.1.1.1".into(), "1.0.0.1".into()],
            name: "photon_nw".into(),
            ispn: false,
            driver: "bridge".into(),
            network_mode: "photon_nw".into(),
            is_internal: false,
            enable_icc: true,
            network_mtu: 1500,
            interfaces: NetworkInterfaces::default(),
        }
    }
}

impl DockerNetworkConfiguration {
    /// Network mode used for server containers.
    pub fn mode(&self) -> &str {
        if self.network_mode.is_empty() { &self.name } else { &self.network_mode }
    }
}

/// Address ranges of the Docker network.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct NetworkInterfaces {
    pub v4: NetworkInterface,
    /// An empty `subnet` disables IPv6. If the network cannot be created with
    /// IPv6 (disabled on the host), it is created with IPv4 only.
    pub v6: NetworkInterface,
}

impl Default for NetworkInterfaces {
    fn default() -> Self {
        Self {
            v4: NetworkInterface { subnet: "172.18.0.0/16".into(), gateway: "172.18.0.1".into() },
            v6: NetworkInterface { subnet: "fdba:17c8:6c94::/64".into(), gateway: "fdba:17c8:6c94::1011".into() },
        }
    }
}

/// One IPAM range of the Docker network.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct NetworkInterface {
    /// Subnet in CIDR notation.
    pub subnet: String,
    /// Gateway address, which is the host side of the bridge.
    pub gateway: String,
}

/// Resources of installation containers (`docker.installer_limits`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct InstallerLimits {
    /// Memory limit of installation containers, in MiB. Acts as a floor: the
    /// installer gets the larger of this value and the server's own memory
    /// limit, so a server without a memory limit installs with this one.
    /// With `0`, the server's limit is used as is.
    pub memory: i64,
    /// CPU limit of installation containers, in percent of one core. Also a
    /// floor over the server's own limit; servers without a CPU limit install
    /// without one.
    pub cpu: i64,
}

impl Default for InstallerLimits {
    fn default() -> Self {
        Self { memory: 1024, cpu: 100 }
    }
}

/// Memory overhead applied on top of the limit assigned to a server so that
/// runtimes such as the JVM do not get OOM killed for using their full heap.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Overhead {
    /// Uses `multipliers` and `default_multiplier` instead of the built-in
    /// tiers (x1.15 up to 2048 MiB, x1.10 up to 4096 MiB, x1.05 above).
    #[serde(rename = "override")]
    pub override_: bool,
    /// Multiplier used when `override` is set and no `multipliers` entry
    /// covers the server's memory limit.
    pub default_multiplier: f64,
    /// Map of "memory limit (MiB) up to which the multiplier applies" to the
    /// multiplier itself. Entries are tried in ascending order of limit; the
    /// first one at or above the server's limit wins.
    pub multipliers: BTreeMap<i64, f64>,
}

impl Default for Overhead {
    fn default() -> Self {
        Self { override_: false, default_multiplier: 1.05, multipliers: BTreeMap::new() }
    }
}

impl Overhead {
    /// Factor applied to a server memory limit of `memory_mib` MiB to obtain
    /// the container limit.
    pub fn multiplier(&self, memory_mib: i64) -> f64 {
        if !self.override_ {
            return if memory_mib <= 2048 {
                1.15
            } else if memory_mib <= 4096 {
                1.10
            } else {
                1.05
            };
        }
        self.multipliers
            .iter()
            .find(|(limit, _)| memory_mib <= **limit)
            .map(|(_, m)| *m)
            .unwrap_or(self.default_multiplier)
    }
}

/// Docker logging driver of server and installer containers
/// (`docker.log_config`).
///
/// The default keeps a single 5 MB file with the `local` driver, in
/// non-blocking mode so that a slow log driver never stalls the game server.
/// Console history is read back with `docker logs`, so the driver must
/// support reading (`local`, `json-file`, `journald`...).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ContainerLogConfig {
    /// Driver name (`type` in the file).
    #[serde(rename = "type")]
    pub kind: String,
    /// Driver options, passed to Docker as is.
    pub config: HashMap<String, String>,
}

impl Default for ContainerLogConfig {
    fn default() -> Self {
        let mut config = HashMap::new();
        config.insert("max-size".into(), "5m".into());
        config.insert("max-file".into(), "1".into());
        config.insert("compress".into(), "false".into());
        config.insert("mode".into(), "non-blocking".into());
        Self { kind: "local".into(), config }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn overhead_defaults() {
        let o = Overhead::default();
        assert_eq!(o.multiplier(1024), 1.15);
        assert_eq!(o.multiplier(4096), 1.10);
        assert_eq!(o.multiplier(8192), 1.05);
        let mut o = Overhead { override_: true, default_multiplier: 1.0, ..Default::default() };
        o.multipliers.insert(1024, 1.5);
        assert_eq!(o.multiplier(512), 1.5);
        assert_eq!(o.multiplier(2048), 1.0);
    }
}
