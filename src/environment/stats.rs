//! Resource usage collection.
//!
//! The Docker stats API is surprisingly expensive (dockerd serialises a large
//! JSON document every second for every running container). When possible we
//! read the cgroup v2 files of the container directly, which costs a handful
//! of small `read(2)` calls. The Docker stats stream is used as a fallback
//! (cgroup v1 hosts, rootless setups...).

use std::path::{Path, PathBuf};
use std::time::Instant;

use bollard::models::ContainerStatsResponse;
use serde::Serialize;

use super::ProcessState;

/// Cumulative network counters of a container, in bytes since its network namespace was
/// created (they restart from zero with each new container).
#[derive(Debug, Clone, Copy, Default, Serialize, PartialEq)]
pub struct NetworkStats {
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

/// Resource usage of a server, as exposed through the API and websocket.
///
/// Field names are part of the Wings protocol and must not be renamed.
#[derive(Debug, Clone, Default, Serialize)]
pub struct ResourceUsage {
    /// Memory in use, page cache (`inactive_file`) excluded, like `docker stats`.
    pub memory_bytes: u64,
    /// Memory limit in bytes. When none is reported, the configured limit is used instead
    /// (0 for servers with unlimited memory).
    pub memory_limit_bytes: u64,
    /// CPU usage in percent of a single core (200 = two full cores).
    pub cpu_absolute: f64,
    pub network: NetworkStats,
    /// Uptime of the process in milliseconds.
    pub uptime: i64,
    pub state: ProcessState,
    /// Disk usage of the server data directory in bytes, from the periodically refreshed cache.
    pub disk_bytes: i64,
}

/// A single usage sample, with the same units as [`ResourceUsage`]. From cgroups, a
/// `memory_limit_bytes` of 0 means no limit (`max`) or an unreadable file; the Docker API
/// reports the host memory size instead.
#[derive(Debug, Clone, Copy, Default)]
pub struct Sample {
    pub memory_bytes: u64,
    pub memory_limit_bytes: u64,
    pub cpu_absolute: f64,
    pub network: NetworkStats,
}

/// Reads usage straight from the cgroup v2 hierarchy.
///
/// CPU usage is a rate, so it is computed from the difference with the previous sample: the
/// first sample always reports 0.
pub struct CgroupReader {
    /// Cgroup directory of the container under `/sys/fs/cgroup`.
    dir: PathBuf,
    /// Host PID of the container's main process, used to read its network namespace counters.
    pid: u32,
    /// `usage_usec` of `cpu.stat` at the previous sample.
    last_cpu_usec: Option<u64>,
    last_at: Instant,
}

impl CgroupReader {
    /// Locates the cgroup of the process `pid`. Returns `None` when the host
    /// does not use the unified (v2) hierarchy or the files are unreadable.
    pub fn discover(pid: u32) -> Option<Self> {
        if pid == 0 {
            return None;
        }
        let raw = std::fs::read_to_string(format!("/proc/{pid}/cgroup")).ok()?;
        // The `0::` line only exists on the unified hierarchy. Its path is relative to the
        // cgroup namespace of the daemon: when the daemon runs in its own namespace the path
        // may not resolve, the checks below fail and the caller uses the Docker stats API.
        let rel = raw.lines().find_map(|l| l.strip_prefix("0::"))?;
        let dir = Path::new("/sys/fs/cgroup").join(rel.trim_start_matches('/'));
        if !dir.join("memory.current").exists() || !dir.join("cpu.stat").exists() {
            return None;
        }
        Some(Self { dir, pid, last_cpu_usec: None, last_at: Instant::now() })
    }

    /// Reads a single-value cgroup file. `max` (no limit) is returned as 0.
    fn read_u64(&self, file: &str) -> Option<u64> {
        let s = std::fs::read_to_string(self.dir.join(file)).ok()?;
        let s = s.trim();
        if s == "max" {
            return Some(0);
        }
        s.parse().ok()
    }

    /// Reads the value of `key` in a flat keyed cgroup file (`key value` per line).
    fn read_keyed(&self, file: &str, key: &str) -> Option<u64> {
        let s = std::fs::read_to_string(self.dir.join(file)).ok()?;
        s.lines().find_map(|l| {
            let mut it = l.split_whitespace();
            (it.next()? == key).then(|| it.next()?.parse().ok())?
        })
    }

    /// Takes a sample. Returns `None` once the cgroup disappeared (container
    /// stopped).
    pub fn sample(&mut self) -> Option<Sample> {
        let current = self.read_u64("memory.current")?;
        let inactive = self.read_keyed("memory.stat", "inactive_file").unwrap_or(0);
        let limit = self.read_u64("memory.max").unwrap_or(0);
        let usage_usec = self.read_keyed("cpu.stat", "usage_usec")?;

        // CPU time used (µs) over wall time elapsed (µs), as a percentage of one core.
        let now = Instant::now();
        let cpu = match self.last_cpu_usec {
            Some(prev) => {
                let wall = now.duration_since(self.last_at).as_micros() as f64;
                if wall > 0.0 { (usage_usec.saturating_sub(prev) as f64 / wall) * 100.0 } else { 0.0 }
            }
            None => 0.0,
        };
        self.last_cpu_usec = Some(usage_usec);
        self.last_at = now;

        Some(Sample {
            memory_bytes: current.saturating_sub(inactive),
            memory_limit_bytes: limit,
            cpu_absolute: (cpu * 1000.0).round() / 1000.0,
            network: read_proc_net_dev(self.pid).unwrap_or_default(),
        })
    }
}

/// Sums the traffic of every non loopback interface in the network namespace
/// of `pid`. With host networking this is the traffic of the whole host.
fn read_proc_net_dev(pid: u32) -> Option<NetworkStats> {
    let raw = std::fs::read_to_string(format!("/proc/{pid}/net/dev")).ok()?;
    Some(parse_net_dev(&raw))
}

/// Parses the content of `/proc/<pid>/net/dev`: two header lines, then one line per
/// interface where column 0 is received bytes and column 8 transmitted bytes.
fn parse_net_dev(raw: &str) -> NetworkStats {
    let mut out = NetworkStats::default();
    for line in raw.lines().skip(2) {
        let Some((iface, rest)) = line.split_once(':') else { continue };
        if iface.trim() == "lo" {
            continue;
        }
        let cols: Vec<u64> = rest.split_whitespace().filter_map(|c| c.parse().ok()).collect();
        if cols.len() >= 9 {
            out.rx_bytes += cols[0];
            out.tx_bytes += cols[8];
        }
    }
    out
}

/// Converts a Docker stats document into a sample (fallback path).
pub fn from_docker(s: &ContainerStatsResponse) -> Sample {
    let mut out = Sample::default();
    if let Some(m) = &s.memory_stats {
        // Page cache is excluded: `total_inactive_file` on cgroup v1, `inactive_file` on v2.
        let usage = m.usage.unwrap_or(0);
        let inactive = m
            .stats
            .as_ref()
            .and_then(|st| st.get("total_inactive_file").or_else(|| st.get("inactive_file")).copied())
            .unwrap_or(0);
        out.memory_bytes = usage.saturating_sub(inactive);
        out.memory_limit_bytes = m.limit.unwrap_or(0);
    }
    // Same formula as `docker stats`: the container's share of the host CPU time over the
    // interval, scaled by the number of online CPUs to get a percentage of one core.
    if let (Some(cpu), Some(pre)) = (&s.cpu_stats, &s.precpu_stats) {
        let total = cpu.cpu_usage.as_ref().and_then(|u| u.total_usage).unwrap_or(0);
        let pre_total = pre.cpu_usage.as_ref().and_then(|u| u.total_usage).unwrap_or(0);
        let sys = cpu.system_cpu_usage.unwrap_or(0);
        let pre_sys = pre.system_cpu_usage.unwrap_or(0);
        let cpus = cpu
            .online_cpus
            .map(|c| c as f64)
            .or_else(|| cpu.cpu_usage.as_ref().and_then(|u| u.percpu_usage.as_ref()).map(|p| p.len() as f64))
            .unwrap_or(1.0);
        let cpu_delta = total.saturating_sub(pre_total) as f64;
        let sys_delta = sys.saturating_sub(pre_sys) as f64;
        if cpu_delta > 0.0 && sys_delta > 0.0 {
            out.cpu_absolute = ((cpu_delta / sys_delta) * cpus * 100.0 * 1000.0).round() / 1000.0;
        }
    }
    if let Some(nets) = &s.networks {
        for n in nets.values() {
            out.network.rx_bytes += n.rx_bytes.unwrap_or(0);
            out.network.tx_bytes += n.tx_bytes.unwrap_or(0);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn net_dev_parsing() {
        let raw = "Inter-|   Receive                                                |  Transmit\n face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n    lo:  100       1    0    0    0     0          0         0      100       1    0    0    0     0       0          0\n  eth0: 5000      10    0    0    0     0          0         0     7000      12    0    0    0     0       0          0\n";
        assert_eq!(parse_net_dev(raw), NetworkStats { rx_bytes: 5000, tx_bytes: 7000 });
    }
}
