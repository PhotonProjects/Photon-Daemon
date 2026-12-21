//! Server definition as provided by the Panel.
//!
//! These types mirror the JSON of the Wings protocol. Every struct uses `#[serde(default)]`
//! and the custom deserializers below accept `null` and PHP's `[]` for empty objects, because
//! the Panel omits or encodes fields inconsistently across versions.

use std::collections::{BTreeMap, HashMap};

use serde::{Deserialize, Deserializer, Serialize};

/// The `settings` object of a server.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ServerConfiguration {
    pub uuid: String,
    pub meta: Meta,
    pub suspended: bool,
    /// Startup command, with variables already substituted by the Panel.
    pub invocation: String,
    /// Skips the egg installation script; an installation then only stops the server and
    /// creates its data directory.
    pub skip_egg_scripts: bool,
    /// Environment variables of the server (values may be any JSON scalar).
    #[serde(deserialize_with = "nullable_map")]
    pub environment: BTreeMap<String, serde_json::Value>,
    /// Extra Docker labels of the server container.
    #[serde(deserialize_with = "nullable_map")]
    pub labels: BTreeMap<String, String>,
    pub allocations: Allocations,
    pub build: Limits,
    /// Per-server switch of automatic crash restarts (the node-wide switch also applies).
    /// Defaults to true when the Panel does not send it.
    #[serde(default = "default_true")]
    pub crash_detection_enabled: bool,
    /// Extra bind mounts; only sources inside the node's `allowed_mounts` are mounted.
    #[serde(deserialize_with = "nullable_vec")]
    pub mounts: Vec<Mount>,
    pub egg: EggConfiguration,
    pub container: ContainerSettings,
}

fn default_true() -> bool {
    true
}

impl ServerConfiguration {
    /// Environment variables rendered as strings: `null` becomes an empty string, numbers
    /// and booleans their JSON text.
    pub fn environment_strings(&self) -> BTreeMap<String, String> {
        self.environment
            .iter()
            .map(|(k, v)| {
                let s = match v {
                    serde_json::Value::Null => String::new(),
                    serde_json::Value::String(s) => s.clone(),
                    other => other.to_string(),
                };
                (k.clone(), s)
            })
            .collect()
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Meta {
    pub name: String,
    pub description: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Allocations {
    /// Routes outgoing traffic through the default allocation IP.
    pub force_outgoing_ip: bool,
    pub default: DefaultMapping,
    /// Map of IP address to the list of ports assigned on it.
    #[serde(deserialize_with = "nullable_map")]
    pub mappings: BTreeMap<String, Vec<u16>>,
}

/// Primary allocation of the server, exposed as `SERVER_IP` and `SERVER_PORT`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct DefaultMapping {
    pub ip: String,
    pub port: u16,
}

/// Resource limits. Memory/disk are in MiB, CPU in percent of one core.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Limits {
    /// Memory in MiB, before the overhead multiplier. 0 means unlimited.
    pub memory_limit: i64,
    /// Swap in MiB on top of the memory. 0 disables swap, a negative value means unlimited.
    pub swap: i64,
    /// Block I/O weight (10 to 1000); values outside that range keep Docker's default.
    pub io_weight: u16,
    /// CPU in percent of one core (200 = two cores). 0 means unlimited.
    pub cpu_limit: i64,
    /// Cores the process may run on, in cpuset syntax (`0-3,6`). Empty means any core.
    #[serde(deserialize_with = "nullable_string")]
    pub threads: String,
    /// Disk quota in MiB. 0 means unlimited.
    pub disk_space: i64,
    /// Legacy flag; [`Limits::oom_killer`] takes precedence when present.
    pub oom_disabled: bool,
    /// Optional explicit OOM killer setting sent by newer panels.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub oom_killer: Option<bool>,
}

impl Limits {
    /// Disk quota in bytes (0 = unlimited).
    pub fn disk_bytes(&self) -> i64 {
        self.disk_space.max(0) * 1024 * 1024
    }

    /// Memory of the plan in bytes, without overhead (0 = unlimited).
    pub fn memory_bytes(&self) -> i64 {
        self.memory_limit.max(0) * 1024 * 1024
    }

    /// Memory limit with the configured overhead, in bytes. The overhead leaves room for
    /// memory the process uses beyond what the plan advertises (JVM metaspace, native
    /// buffers...), so that it is not OOM-killed right at its nominal limit.
    pub fn bounded_memory_bytes(&self) -> i64 {
        let m = crate::config::get().docker.overhead.multiplier(self.memory_limit);
        ((self.memory_limit as f64) * m * 1024.0 * 1024.0).round() as i64
    }

    /// Value for docker's `MemorySwap` setting, which is the total of memory and swap in
    /// bytes, or -1 for unlimited swap.
    pub fn converted_swap(&self) -> i64 {
        if self.memory_limit <= 0 {
            return -1;
        }
        if self.swap < 0 {
            return -1;
        }
        self.swap * 1024 * 1024 + self.bounded_memory_bytes()
    }

    /// Whether the OOM killer is disabled for the container.
    pub fn oom_disabled(&self) -> bool {
        match self.oom_killer {
            Some(killer) => !killer,
            None => self.oom_disabled,
        }
    }
}

/// Bind mount from a host directory (`source`) into the container (`target`).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct Mount {
    pub source: String,
    pub target: String,
    pub read_only: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct EggConfiguration {
    /// Egg identifier; a UUID or a number depending on the Panel, kept as a string.
    #[serde(deserialize_with = "nullable_string_or_number")]
    pub id: String,
    /// Gitignore-like patterns of files users may not modify.
    #[serde(deserialize_with = "nullable_vec")]
    pub file_denylist: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ContainerSettings {
    /// Docker image of the server. A `~` prefix marks a local image that is never pulled.
    pub image: String,
    /// Received for protocol compatibility; the OOM setting comes from [`Limits`].
    #[serde(skip_serializing_if = "Option::is_none")]
    pub oom_disabled: Option<bool>,
    /// Received for protocol compatibility; unused because the container is recreated on
    /// every start anyway.
    pub requires_rebuild: bool,
}

/// The `process_configuration` object of a server.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ProcessConfiguration {
    pub startup: StartupConfiguration,
    pub stop: StopConfiguration,
    #[serde(deserialize_with = "nullable_vec")]
    pub configs: Vec<ConfigurationFile>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct StartupConfiguration {
    /// Lines that indicate that the server finished booting. Entries prefixed
    /// with `regex:` are regular expressions.
    #[serde(deserialize_with = "string_or_vec")]
    pub done: Vec<String>,
    /// Received for protocol compatibility; the daemon does not act on it.
    #[serde(deserialize_with = "string_or_vec")]
    pub user_interaction: Vec<String>,
    /// Strips ANSI escape sequences from console lines before matching `done`.
    pub strip_ansi: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct StopConfiguration {
    /// `command`, `signal` or `stop`.
    #[serde(rename = "type")]
    pub kind: String,
    /// Command written to stdin (`command`) or signal name (`signal`, such as `SIGTERM` or
    /// `^C`). Unused for `stop`, which uses `docker stop`.
    pub value: String,
}

/// A configuration file the daemon rewrites before each boot.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ConfigurationFile {
    /// Path relative to the server root.
    pub file: String,
    /// `properties`, `ini`, `yaml`, `json`, `xml` or `file`.
    pub parser: String,
    #[serde(deserialize_with = "replacements")]
    pub replace: Vec<ConfigurationFileReplacement>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ConfigurationFileReplacement {
    /// Target of the replacement: a key or key path, or a line prefix for the `file` parser
    /// (see [`crate::parser`] for the exact semantics).
    #[serde(rename = "match")]
    pub match_: String,
    /// Only replaces values currently equal to this (or matching `regex:<expr>`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub if_value: Option<String>,
    /// New value; strings may contain placeholders such as `{{server.build.default.port}}`.
    pub replace_with: serde_json::Value,
}

/// Map that may be sent as `null` or as an empty JSON array.
fn nullable_map<'de, D, K, V>(d: D) -> Result<BTreeMap<K, V>, D::Error>
where
    D: Deserializer<'de>,
    K: Deserialize<'de> + Ord,
    V: Deserialize<'de>,
{
    // PHP encodes empty associative arrays as `[]`, accept that too.
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum MapOrSeq<K: Ord, V> {
        Map(BTreeMap<K, V>),
        Seq(#[allow(dead_code)] Vec<serde::de::IgnoredAny>),
        Null,
    }
    Ok(match Option::<MapOrSeq<K, V>>::deserialize(d)? {
        Some(MapOrSeq::Map(m)) => m,
        _ => BTreeMap::new(),
    })
}

/// List that may be sent as `null`.
fn nullable_vec<'de, D, T>(d: D) -> Result<Vec<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Ok(Option::<Vec<T>>::deserialize(d)?.unwrap_or_default())
}

fn nullable_string<'de, D: Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    Ok(Option::<String>::deserialize(d)?.unwrap_or_default())
}

/// Any JSON scalar rendered as a string; `null` becomes an empty string.
fn nullable_string_or_number<'de, D: Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    Ok(match Option::<serde_json::Value>::deserialize(d)? {
        Some(serde_json::Value::String(s)) => s,
        Some(serde_json::Value::Null) | None => String::new(),
        Some(v) => v.to_string(),
    })
}

/// A single string or a list of strings. Empty strings and non-string items are dropped, so
/// an empty `done` value never matches every line.
fn string_or_vec<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<String>, D::Error> {
    Ok(match Option::<serde_json::Value>::deserialize(d)? {
        Some(serde_json::Value::String(s)) if !s.is_empty() => vec![s],
        Some(serde_json::Value::Array(a)) => {
            a.into_iter().filter_map(|v| v.as_str().map(str::to_string)).filter(|s| !s.is_empty()).collect()
        }
        _ => Vec::new(),
    })
}

/// Replacements may be sent either as a list of objects or as a
/// `{ "match": "replace_with" }` map.
fn replacements<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<ConfigurationFileReplacement>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Repr {
        List(Vec<ConfigurationFileReplacement>),
        Map(HashMap<String, serde_json::Value>),
    }
    Ok(match Option::<Repr>::deserialize(d)? {
        Some(Repr::List(l)) => l,
        Some(Repr::Map(m)) => {
            let mut v: Vec<_> = m
                .into_iter()
                .map(|(k, val)| ConfigurationFileReplacement { match_: k, if_value: None, replace_with: val })
                .collect();
            v.sort_by(|a, b| a.match_.cmp(&b.match_));
            v
        }
        None => Vec::new(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_panel_payload() {
        let raw = serde_json::json!({
            "uuid": "d3aac109-e5a0-4331-b03e-3454f7e136dc",
            "meta": { "name": "Survival", "description": "" },
            "suspended": false,
            "invocation": "java -Xms128M -Xmx1024M -jar server.jar",
            "skip_egg_scripts": false,
            "environment": { "SERVER_JARFILE": "server.jar", "VERSION": "latest", "P_SERVER_ALLOCATION_LIMIT": 0 },
            "labels": [],
            "allocations": { "force_outgoing_ip": false, "default": { "ip": "0.0.0.0", "port": 25565 }, "mappings": { "0.0.0.0": [25565, 25566] } },
            "build": { "memory_limit": 1024, "swap": 0, "io_weight": 500, "cpu_limit": 200, "threads": null, "disk_space": 10240, "oom_disabled": true },
            "mounts": [],
            "egg": { "id": "8f6c...", "file_denylist": null },
            "container": { "image": "ghcr.io/photon/yolks:java_21", "requires_rebuild": false }
        });
        let c: ServerConfiguration = serde_json::from_value(raw).unwrap();
        assert_eq!(c.allocations.default.port, 25565);
        assert_eq!(c.allocations.mappings["0.0.0.0"], vec![25565, 25566]);
        assert!(c.labels.is_empty());
        assert!(c.crash_detection_enabled);
        assert_eq!(c.environment_strings()["P_SERVER_ALLOCATION_LIMIT"], "0");
        assert_eq!(c.build.disk_bytes(), 10240 * 1024 * 1024);

        let p: ProcessConfiguration = serde_json::from_value(serde_json::json!({
            "startup": { "done": ")! For help, type ", "user_interaction": [], "strip_ansi": false },
            "stop": { "type": "command", "value": "stop" },
            "configs": [{ "parser": "properties", "file": "server.properties", "replace": [{ "match": "server-port", "replace_with": "{{server.build.default.port}}" }] }]
        }))
        .unwrap();
        assert_eq!(p.startup.done, vec![")! For help, type "]);
        assert_eq!(p.configs[0].replace[0].match_, "server-port");
    }
}
