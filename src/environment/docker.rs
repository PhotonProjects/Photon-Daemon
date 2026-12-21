//! Thin wrappers around the Docker API.
//!
//! The daemon talks to a single Docker engine through one shared client (see [`connect`]).
//! This module also owns the daemon network, image pulls and console history.

use std::collections::HashMap;
use std::sync::OnceLock;

use anyhow::{Context, Result, bail};
use bollard::Docker;
use bollard::auth::DockerCredentials;
use bollard::models::{Ipam, IpamConfig, NetworkCreateRequest};
use bollard::query_parameters::{CreateImageOptions, InspectNetworkOptions, LogsOptions};
use futures_util::StreamExt;

use crate::config;

/// Client shared by the whole daemon, set by [`connect`].
static DOCKER: OnceLock<Docker> = OnceLock::new();

/// Connects to the Docker daemon (once) and returns the shared client.
///
/// The API version is negotiated with the engine so that older Docker
/// releases (which reject clients newer than what they support) keep working.
///
/// Every request must receive its response headers within 120 seconds. Streamed bodies
/// (attach, logs, stats, pull progress) are not bounded by that timeout, but calls whose
/// response only comes once the operation is over (such as `stop_container`) fail with a
/// timeout error when the engine takes longer.
pub async fn connect() -> Result<&'static Docker> {
    if let Some(d) = DOCKER.get() {
        return Ok(d);
    }
    // Concurrent first calls may each build a client; only the first one stored is kept.
    let socket = config::get().docker.socket_path();
    let docker = Docker::connect_with_unix(&socket, 120, bollard::API_DEFAULT_VERSION)
        .with_context(|| format!("unable to connect to docker socket {socket}"))?
        .negotiate_version()
        .await
        .context("unable to reach the docker daemon, is it running?")?;
    Ok(DOCKER.get_or_init(|| docker))
}

/// Returns the shared Docker client. Panics if [`connect`] was never called
/// successfully, which only happens in programming errors.
pub fn client() -> &'static Docker {
    DOCKER.get().expect("docker client not initialised")
}

/// Returns true when the error is a 404 from the Docker API.
pub fn is_not_found(e: &bollard::errors::Error) -> bool {
    matches!(e, bollard::errors::Error::DockerResponseServerError { status_code: 404, .. })
}

/// Creates the daemon network if it does not exist yet.
///
/// An existing network is never reconfigured to match `config.yml`. Only
/// `docker.network.interface` is aligned with its real IPv4 gateway, because that address is
/// where loopback allocations are bound and what `{{config.docker.interface}}` expands to.
pub async fn ensure_network() -> Result<()> {
    let docker = client();
    let cfg = config::get();
    let net = &cfg.docker.network;
    match docker.inspect_network(&net.name, None::<InspectNetworkOptions>).await {
        Ok(info) => {
            // Keep the configured interface in sync with the real gateway.
            if let Some(gw) = info
                .ipam
                .and_then(|i| i.config)
                .and_then(|c| c.into_iter().find_map(|c| c.gateway.filter(|g| !g.contains(':'))))
                && gw != net.interface
            {
                tracing::info!(gateway = %gw, "updating docker network interface from existing network");
                config::update(|c| c.docker.network.interface = gw.clone());
                let _ = config::save_current();
            }
            return Ok(());
        }
        Err(e) if is_not_found(&e) => {}
        Err(e) => return Err(e).context("unable to inspect docker network"),
    }

    tracing::info!(name = %net.name, driver = %net.driver, "creating docker network");
    // Bridge driver options. The host interface is always named `photon0`.
    let mut options = HashMap::new();
    options.insert("encryption".to_string(), "false".to_string());
    options.insert("com.docker.network.bridge.default_bridge".to_string(), "false".to_string());
    options.insert("com.docker.network.bridge.enable_icc".to_string(), net.enable_icc.to_string());
    options.insert("com.docker.network.bridge.enable_ip_masquerade".to_string(), "true".to_string());
    options.insert("com.docker.network.bridge.host_binding_ipv4".to_string(), "0.0.0.0".to_string());
    options.insert("com.docker.network.bridge.name".to_string(), "photon0".to_string());
    options.insert("com.docker.network.driver.mtu".to_string(), net.network_mtu.to_string());

    let mut ipam_cfg = vec![IpamConfig {
        subnet: Some(net.interfaces.v4.subnet.clone()),
        gateway: Some(net.interfaces.v4.gateway.clone()),
        ..Default::default()
    }];
    let enable_v6 = !net.interfaces.v6.subnet.is_empty();
    if enable_v6 {
        ipam_cfg.push(IpamConfig {
            subnet: Some(net.interfaces.v6.subnet.clone()),
            gateway: Some(net.interfaces.v6.gateway.clone()),
            ..Default::default()
        });
    }
    let mut req = NetworkCreateRequest {
        name: net.name.clone(),
        driver: Some(net.driver.clone()),
        internal: Some(net.is_internal),
        ipam: Some(Ipam { driver: Some("default".into()), config: Some(ipam_cfg), options: None }),
        ..Default::default()
    };
    // The bridge options above mean nothing to these drivers, so they are not sent.
    if net.driver != "host" && net.driver != "overlay" && net.driver != "weavemesh" {
        req.options = Some(options);
    }
    let mut res = docker.create_network(req.clone()).await;
    if res.is_err() && enable_v6 {
        // IPv6 may be disabled on the host: retry with IPv4 only.
        tracing::warn!("unable to create docker network with IPv6, retrying with IPv4 only");
        if let Some(ipam) = req.ipam.as_mut()
            && let Some(c) = ipam.config.as_mut()
        {
            c.truncate(1);
        }
        res = docker.create_network(req).await;
    }
    res.context("unable to create docker network")?;
    // Only updated in memory: the next boot finds the network and persists its gateway.
    let gw = net.interfaces.v4.gateway.clone();
    config::update(|c| c.docker.network.interface = gw);
    Ok(())
}

/// Ensures the per-IP network used by `force_outgoing_ip` exists and returns its name.
///
/// Traffic leaving containers on this bridge is source-NATed to `ip`
/// (`com.docker.network.host_ipv4`), so the server reaches the internet from its allocation
/// address. The network is named after the address and shared by every server using it.
pub async fn ensure_outgoing_ip_network(ip: &str) -> Result<String> {
    let docker = client();
    let name = format!("ip-{}", ip.replace(['.', ':'], "-"));
    match docker.inspect_network(&name, None::<InspectNetworkOptions>).await {
        Ok(_) => return Ok(name),
        Err(e) if is_not_found(&e) => {}
        Err(e) => return Err(e).context("unable to inspect outgoing ip network"),
    }
    let mut options = HashMap::new();
    options.insert("encryption".to_string(), "false".to_string());
    options.insert("com.docker.network.bridge.default_bridge".to_string(), "false".to_string());
    options.insert("com.docker.network.host_ipv4".to_string(), ip.to_string());
    docker
        .create_network(NetworkCreateRequest {
            name: name.clone(),
            driver: Some("bridge".into()),
            options: Some(options),
            ..Default::default()
        })
        .await
        .context("unable to create outgoing ip network")?;
    Ok(name)
}

/// Splits `image` into (repository, reference) for the pull API. The reference is the digest
/// when the image is pinned (`repo@sha256:...`, the engine accepts a digest in place of a tag),
/// otherwise the tag, `latest` when missing.
fn split_image(image: &str) -> (&str, &str) {
    let (name, digest) = match image.split_once('@') {
        Some((name, digest)) => (name, Some(digest)),
        None => (image, None),
    };
    // A ':' after the last '/' is a tag separator, otherwise it is a registry port.
    let (repo, tag) = match name.rfind(':') {
        Some(i) if !name[i..].contains('/') => (&name[..i], &name[i + 1..]),
        _ => (name, "latest"),
    };
    (repo, digest.unwrap_or(tag))
}

/// Returns true when the credentials configured for `registry` apply to `image`. The match
/// stops at a path boundary, so `ghcr.io` credentials are not sent to `ghcr.io.evil.example`.
/// Keys may also name a namespace or repository (`ghcr.io/org`).
fn registry_matches(registry: &str, image: &str) -> bool {
    let registry = registry.trim_end_matches('/');
    match image.strip_prefix(registry) {
        _ if registry.is_empty() => false,
        Some(rest) => {
            rest.is_empty() || rest.starts_with('/') || (registry.contains('/') && rest.starts_with([':', '@']))
        }
        None => false,
    }
}

/// Finds registry credentials matching the image. When several configured keys match, the
/// most specific (longest) one wins.
fn credentials_for(image: &str) -> Option<DockerCredentials> {
    let cfg = config::get();
    cfg.docker
        .registries
        .iter()
        .filter(|(registry, _)| registry_matches(registry, image))
        .max_by_key(|(registry, _)| registry.len())
        .map(|(registry, r)| DockerCredentials {
            username: Some(r.username.clone()),
            password: Some(r.password.clone()),
            serveraddress: Some(registry.clone()),
            ..Default::default()
        })
}

/// Returns true when the image exists locally.
pub async fn image_exists(image: &str) -> bool {
    client().inspect_image(image, None::<bollard::query_parameters::InspectImageOptions>).await.is_ok()
}

/// Pulls an image, calling `progress` with human readable status lines.
///
/// If the pull fails but the image is already present locally the local copy
/// is used (registry outages must not prevent servers from booting).
pub async fn pull_image(image: &str, mut progress: impl FnMut(&str)) -> Result<()> {
    if image.trim().is_empty() {
        bail!("no docker image configured for this server");
    }
    // Images with the special "~" prefix are local only: never pulled, they must already
    // exist.
    if let Some(local) = image.strip_prefix('~') {
        if image_exists(local).await {
            return Ok(());
        }
        bail!("local image {local} does not exist");
    }
    let (repo, tag) = split_image(image);
    let opts =
        CreateImageOptions { from_image: Some(repo.to_string()), tag: Some(tag.to_string()), ..Default::default() };
    let mut stream = client().create_image(Some(opts), None, credentials_for(image));
    let mut last_status = String::new();
    let mut error = None;
    while let Some(item) = stream.next().await {
        match item {
            Ok(info) => {
                // Once the progress stream has started, the engine reports failures as an
                // `errorDetail` entry instead of an HTTP error status.
                if let Some(e) = info.error_detail.and_then(|d| d.message) {
                    error = Some(e);
                    break;
                }
                let status = info.status.unwrap_or_default();
                let line = match (&info.id, &info.progress_detail) {
                    (Some(id), _) if !status.is_empty() => format!("{id}: {status}"),
                    _ => status,
                };
                // Only forward status changes, not every progress tick.
                if !line.is_empty()
                    && line != last_status
                    && !line.contains("Downloading")
                    && !line.contains("Extracting")
                {
                    progress(&line);
                    last_status = line;
                }
            }
            Err(e) => {
                error = Some(e.to_string());
                break;
            }
        }
    }
    if let Some(e) = error {
        if image_exists(image).await {
            tracing::warn!(image, error = %e, "unable to pull image, using the local copy");
            progress(&format!("Unable to pull image ({e}), using the local copy"));
            return Ok(());
        }
        bail!("unable to pull image {image}: {e}");
    }
    Ok(())
}

/// Returns the last `tail` lines written by a container (console history). A container that
/// does not exist yields an empty history rather than an error.
pub async fn container_logs(name: &str, tail: u32) -> Result<Vec<String>> {
    let opts = LogsOptions { stdout: true, stderr: true, tail: tail.to_string(), ..Default::default() };
    let mut stream = client().logs(name, Some(opts));
    let mut buf = Vec::new();
    while let Some(item) = stream.next().await {
        match item {
            Ok(out) => buf.extend_from_slice(out.as_ref()),
            Err(e) if is_not_found(&e) => return Ok(Vec::new()),
            Err(e) => return Err(e).context("unable to read container logs"),
        }
    }
    let text = String::from_utf8_lossy(&buf);
    Ok(text.split('\n').map(|l| l.trim_end_matches('\r').to_string()).filter(|l| !l.is_empty()).collect())
}

#[cfg(test)]
mod tests {
    use super::{registry_matches, split_image};

    #[test]
    fn image_splitting() {
        assert_eq!(split_image("ghcr.io/photon/yolks:java_21"), ("ghcr.io/photon/yolks", "java_21"));
        assert_eq!(split_image("alpine"), ("alpine", "latest"));
        assert_eq!(split_image("registry:5000/img"), ("registry:5000/img", "latest"));
        assert_eq!(split_image("registry:5000/img:1.0"), ("registry:5000/img", "1.0"));
        assert_eq!(split_image("alpine@sha256:abcd"), ("alpine", "sha256:abcd"));
        assert_eq!(split_image("registry:5000/img:1.0@sha256:abcd"), ("registry:5000/img", "sha256:abcd"));
    }

    #[test]
    fn registries() {
        assert!(registry_matches("ghcr.io", "ghcr.io/photon/yolks:java_21"));
        assert!(registry_matches("ghcr.io/", "ghcr.io/photon/yolks"));
        assert!(!registry_matches("ghcr.io", "ghcr.io.evil.example/photon/yolks"));
        assert!(!registry_matches("registry", "registry:5000/img"));
        assert!(registry_matches("ghcr.io/photon/yolks", "ghcr.io/photon/yolks:java_21"));
        assert!(!registry_matches("ghcr.io/photon", "ghcr.io/photonic/img"));
        assert!(!registry_matches("", "alpine"));
    }
}
