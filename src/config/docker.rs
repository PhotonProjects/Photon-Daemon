//! Docker related configuration.

use std::collections::{BTreeMap, HashMap};

use serde::{Deserialize, Serialize};

use super::Registries;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct DockerConfiguration {
    /// Docker endpoint. Only local unix sockets are supported.
    pub socket: String,
    pub network: DockerNetworkConfiguration,
    /// Domain name set on server containers.
    pub domainname: String,
    /// Credentials for private registries, keyed by registry host.
    pub registries: Registries,
    /// Size of the `/tmp` tmpfs mounted in containers, in MiB.
    pub tmpfs_size: u64,
    /// Maximum number of processes per container (0 = unlimited).
    pub container_pid_limit: i64,
    pub installer_limits: InstallerLimits,
    pub overhead: Overhead,
    /// Kept for compatibility; Photon always uses the lightest inspect calls.
    pub use_performant_inspect: bool,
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

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct DockerNetworkConfiguration {
    /// IP of the docker network interface on the host, used for allocations
    /// bound to `127.0.0.1` and for `{{config.docker.interface}}`.
    pub interface: String,
    pub dns: Vec<String>,
    pub name: String,
    pub ispn: bool,
    pub driver: String,
    pub network_mode: String,
    pub is_internal: bool,
    pub enable_icc: bool,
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

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct NetworkInterfaces {
    pub v4: NetworkInterface,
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

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct NetworkInterface {
    pub subnet: String,
    pub gateway: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct InstallerLimits {
    /// Memory limit of installation containers, in MiB.
    pub memory: i64,
    /// CPU limit of installation containers, in percent of one core.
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
    #[serde(rename = "override")]
    pub override_: bool,
    pub default_multiplier: f64,
    /// Map of "memory limit (MiB) up to which the multiplier applies" to the
    /// multiplier itself.
    pub multipliers: BTreeMap<i64, f64>,
}

impl Default for Overhead {
    fn default() -> Self {
        Self { override_: false, default_multiplier: 1.05, multipliers: BTreeMap::new() }
    }
}

impl Overhead {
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

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ContainerLogConfig {
    #[serde(rename = "type")]
    pub kind: String,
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
