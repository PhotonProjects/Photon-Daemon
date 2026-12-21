<p align="center">
  <img src="https://cdn.ryvord.com/photon/logo.png" alt="Photon Panel logo" width="160">
</p>

# Photon Daemon

Photon Daemon is the node daemon of **Photon Panel**. It runs the Docker
containers of game servers, serves the HTTP/WebSocket API used by the Panel,
and includes an SFTP server.

It is written in **Rust** (tokio, axum, bollard, russh). The goal is to leave
as much RAM, CPU and disk I/O as possible to the game servers. It speaks the
Wings protocol, so a Panel that works with Wings works with Photon Daemon
unchanged. The code is an original implementation that reuses no Wings code.

## Contents

- [Features](#features)
- [Installation](#installation)
- [Command line](#command-line)
- [Configuration](#configuration)
- [API](#api)
- [Security](#security)
- [Performance](#performance)
- [Comparison with other daemons](#comparison-with-other-daemons)
- [Development and tests](#development-and-tests)

## Features

| Area | Details |
|---|---|
| Servers | Creation, installation and reinstallation through an installer container. Sync with the Panel, deletion, suspension. State is saved to `states.json` and servers that were running are started again when the node boots. |
| Power | start / stop / restart / kill, with one lock per server. Stop uses a console command, a signal, or `docker stop`. Crashed servers restart automatically, with a guard against restart loops. Startup completion is detected from a "done" line (plain text or `regex:`). |
| Console | TTY attach, configurable flood throttling (lines and bytes), history via `docker logs`. Commands can be sent through the API or the websocket. |
| Statistics | Read directly from cgroups v2 (`memory.current`, `cpu.stat`, `/proc/<pid>/net/dev`), which costs far less than the `docker stats` stream. Falls back to the Docker API when needed. Disk usage is computed periodically. |
| Files | List, read, write, rename, copy, create directories, delete, chmod and search. Compress and decompress tar, tar.gz, tar.bz2, tar.xz, tar.zst, zip, gz, bz2, xz, zst and lzip. Remote downloads (pull) report their progress. Multipart uploads; downloads through signed tokens. |
| Backups | Local (`wings`) and S3 adapters; S3 uses a streamed multipart upload. SHA-1 checksum. Files are ignored according to the request, `.photonignore` or `.pteroignore`. A restore can truncate the directory first or merge, and can use another server's backup (`source_server`). Local archives are stored per server (`<backup_directory>/<server>/<backup>.tar.gz`); archives in the old flat layout are moved there when first accessed. Optional write speed limit. |
| Transfers | Servers are streamed between nodes as tar.gz + SHA-256, with no intermediate file. Either side can cancel. |
| Egg configs | Config files are rewritten before each boot: `properties`, `ini`, `yaml`, `json`, `xml`, `file`. Placeholders (`{{server.build.default.port}}`, `{{env.X}}`, `{{config.docker.interface}}`…), wildcards and `if_value` conditions are supported. |
| WebSocket | JWT authentication with fine-grained permissions. Carries logs, stats, commands, power actions, and installation, backup and transfer events. Clients are told when their token is about to expire. Revocation is instant (`/api/deauthorize-user`, `ws/deny`) and previously issued tokens can no longer reconnect. Authenticated connections are limited per server, pending ones per address, and messages are rate limited. |
| SFTP | Built-in SSH/SFTP server (russh). Password and public key authentication, both checked by the Panel. Enforces `file.*` permissions, read-only mode, quotas, the denylist, and connection limits per IP and per user. The Ed25519 host key is generated automatically. |
| Activity | Activity log (console, power, SFTP…) saved to disk and sent to the Panel in batches. SFTP events are aggregated. |
| TLS | HTTPS with your own certificates (reloaded without restart), or automatic certificates through ACME / Let's Encrypt (`--auto-tls`) renewed in the background. |
| System | Creates the system user and a dedicated Docker network (IPv4/IPv6). Writes `passwd`/`group` and `machine-id` files for containers. Also sets up logrotate and the timezone, supports rootless mode, notifies systemd (`Type=notify`) and negotiates the Docker API version. |

## Installation

### Requirements

- Linux x86_64 or aarch64, cgroups v2 recommended
- Docker Engine 20.10 or newer
- Rust 1.89 or newer to build

### Build

```bash
cargo build --release
sudo install -m 0755 target/release/photon-daemon /usr/local/bin/photon-daemon
```

The release profile enables fat LTO and `codegen-units = 1`, and strips
symbols. The binary needs no system library: TLS (rustls + ring) and
compression are pure Rust.

### Node configuration

Create the node in the Panel, then fetch its configuration:

```bash
sudo photon-daemon configure --panel-url https://panel.example.com --token <API key> --node <id>
```

You can also copy the `config.yml` provided by the Panel to
`/etc/photon/config.yml`.

### Automatic TLS

```bash
sudo photon-daemon --auto-tls --tls-hostname node.example.com [--acme-email admin@example.com]
```

Port 80 must be reachable from the internet while a certificate is issued or
renewed. A temporary HTTP listener answers the HTTP-01 challenge, then stops.
The certificate is cached in `<root_directory>/.tls/<hostname>/` and renewed
once less than a third of its lifetime remains. Use `--acme-directory` for
another ACME authority, such as the Let's Encrypt staging environment.

### systemd service

```bash
sudo cp contrib/photon-daemon.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now photon-daemon
```

## Command line

```
photon-daemon [OPTIONS] [COMMAND]

Commands:
  run          Start the daemon (default)
  configure    Fetch the node configuration from the Panel
  diagnostics  Generate a diagnostics report (optionally uploaded)
  logs         Show the daemon logs or a server installation log
  config       Inspect and edit the configuration
  status       Status of the running daemon and its servers
  version      Version information

Global options:
  -c, --config <FILE>              Configuration file [default: /etc/photon/config.yml] [env: PHOTON_CONFIG]
  -d, --debug                      Debug logging [env: PHOTON_DEBUG]
      --ignore-certificate-errors  Accept invalid TLS certificates from the Panel
      --auto-tls                   Automatic TLS certificate (ACME) [env: PHOTON_AUTO_TLS]
      --tls-hostname <HOSTNAME>    Public hostname of the node, for --auto-tls
      --acme-email <EMAIL>         Contact of the ACME account
      --acme-directory <URL>       ACME directory [default: Let's Encrypt]
```

Examples:

```bash
photon-daemon logs -n 200 -f                 # follow the daemon log
photon-daemon logs --level warn --grep sftp  # filter by level and text
photon-daemon logs --install <uuid>          # installation log of a server

photon-daemon config show                    # configuration, secrets masked
photon-daemon config show --reveal --format json
photon-daemon config get api.port
photon-daemon config set system.sftp.bind_port 2022
photon-daemon config validate
photon-daemon config edit                    # open $EDITOR, then validate
photon-daemon config init                    # write a default configuration
photon-daemon config path

photon-daemon status                         # daemon status and server table
photon-daemon status --json

photon-daemon diagnostics                    # report on stdout
photon-daemon diagnostics -o report.txt
photon-daemon diagnostics --upload           # upload to a hastebin-compatible pastebin
```

Daemon logs are written to `<log_directory>/daemon.log`, which defaults to
`/var/log/photon/daemon.log`. Set the level with `PHOTON_LOG` (or `RUST_LOG`),
for example `PHOTON_LOG=photon_daemon=trace`.

## Configuration

`config.yml` uses the Wings format, and the keys generated by the Panel are
accepted as they are. Defaults specific to Photon:

| Key | Default |
|---|---|
| `system.root_directory` | `/var/lib/photon` |
| `system.data` | `/var/lib/photon/volumes` |
| `system.backup_directory` | `/var/lib/photon/backups` |
| `system.archive_directory` | `/var/lib/photon/archives` |
| `system.tmp_directory` | `/tmp/photon` |
| `system.log_directory` | `/var/log/photon` |
| `system.username` | `photon` |
| `system.sftp.bind_port` | `2022` |
| `docker.network.name` | `photon_nw` (bridge `photon0`, `172.18.0.0/16`) |

Additional options:

| Key | Purpose |
|---|---|
| `api.worker_threads` | Number of tokio worker threads (0 = automatic, between 2 and 4). |
| `api.disable_remote_download` | Disables pulling files from remote URLs. |
| `api.remote_download_allowlist` | Destinations allowed for remote pulls (empty = any public address). When set, the list is exhaustive: IP/CIDR entries match the resolved address and are the only way to reach private networks; host entries (`example.com`, subdomains included) allow that host's public addresses. |
| `api.trusted_proxies` | Proxies (IPs or CIDRs) allowed to set `X-Forwarded-For`. The client address is the rightmost entry that is not a trusted proxy. |
| `throttles.lines`, `throttles.bytes`, `throttles.line_reset_interval` | Console flood throttling: lines and bytes allowed per window (defaults `2000`, `0` = lines x 256, and `100` ms). |
| `docker.native_stats` | Reads cgroups directly (default `true`). |
| `system.backups.restore_host_allowlist` | Hosts allowed for S3 restores. |
| `system.backups.remove_backups_on_server_delete` | Deletes local backups along with the server unless the Panel passes `?keep_backups=true` (default `false`). |
| `system.sftp.max_connections_per_user` | Concurrent SFTP sessions per user. |
| `system.sftp.max_authenticating_connections_per_ip` | Unauthenticated connections per IP (default 10). |

## API

These are the routes the Panel expects:

- System and node: `GET /api/system` (`?v=2` for the detailed version),
  `/api/system/utilization`, `/api/system/ips`, `/api/system/docker/disk`,
  `DELETE /api/system/docker/image/prune`, `GET /api/diagnostics`,
  `POST /api/update`, `GET|POST /api/servers`, `POST /api/deauthorize-user`.
- Server (`/api/servers/{uuid}`): `GET`, `DELETE` (`?keep_backups=`), `logs`,
  `install-logs`, `power`, `commands`, `install`, `reinstall`, `sync`,
  `ws/deny`, `ws` (websocket).
- Transfers: `POST|DELETE /api/servers/{uuid}/transfer`, `POST /api/transfers`
  (incoming), `DELETE /api/transfers/{uuid}`.
- Backups: `POST /api/servers/{uuid}/backup`,
  `POST /api/servers/{uuid}/backup/{backup}/restore`,
  `DELETE /api/servers/{uuid}/backup/{backup}`,
  `DELETE /api/servers/{uuid}/deleteAllBackups`,
  `DELETE /api/backups/{server}/{backup}` (a backup kept after its server was
  deleted).
- Files (`/api/servers/{uuid}/files/…`): `contents`, `list-directory`,
  `rename`, `copy`, `write`, `create-directory`, `delete`, `compress`,
  `decompress`, `chmod`, `search`, `pull` (GET/POST/DELETE).
- Signed token access: `GET|HEAD /download/backup`, `GET|HEAD /download/file`,
  `POST /upload/file`.

The routes added by Pelican (diagnostics, installation logs, kept backups)
are included.

Every `/api/*` route except the websocket and incoming transfers requires
`Authorization: Bearer <token>`, the node token, compared in constant time.
In the other direction, the daemon authenticates to the Panel with
`Bearer <token_id>.<token>`.

## Security

- **Filesystem sandbox**: every access is resolved with
  `openat2(RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS)`. This blocks symlinks
  leaving the volume, `..` components and TOCTOU races. Archives are extracted
  with the same guarantees, so zip-slip is not possible.
- **SSRF**: remote pulls filter addresses when DNS is resolved and again on
  every redirect. Loopback, private, link-local and cloud metadata addresses
  are refused.
- **JWT**:
  - Only HS256 is accepted, and `exp`/`nbf` are checked.
  - Download tokens carry a single-use `unique_id`.
  - `scope` is checked when present.
  - Tokens can be revoked by `jti`.
  - After `/api/deauthorize-user`, every token issued to that user up to that
    moment is refused.
  - Tokens issued before the daemon started are refused, because revocations
    do not survive a restart.
- **Egg configs**: `{{config.*}}` placeholders never expose the node token,
  registry credentials or the TLS key.
- **Containers**: `no-new-privileges`, reduced capabilities, PID limit, `/tmp`
  as tmpfs, non-root user. Mounts are restricted to `allowed_mounts`.
- **SFTP**: no shell, exec or forwarding. Each failed authentication adds a
  delay, and connections are limited per IP.
- **Configuration**: the file is written atomically with mode `0600`. Secrets
  are masked in `config show`, diagnostics and logs.

## Performance

- The tokio runtime uses 2–4 worker threads by default. Blocking work (files,
  archives) runs on the dedicated blocking pool.
- The system allocator is tuned: glibc gets 2 arenas instead of 8 per core,
  and freed memory is returned to the OS every 2 minutes. mimalloc is still
  available with `--features mimalloc`, but costs about 10 MiB of RSS at idle.
- Stats are read from cgroups instead of one Docker HTTP stream per server.
- Compression, archives, backups and transfers are streamed, with no
  intermediate copy on disk or in memory.
- TLS uses rustls/ring; there is no OpenSSL.

## Comparison with other daemons

Photon Daemon is compared with the three Go daemons of the ecosystem:
[Pterodactyl Wings](https://github.com/pterodactyl/wings),
[Pelican Wings](https://github.com/pelican-dev/wings) and FeatherPanel's
[FeatherWings](https://github.com/MythicalLTD/FeatherWings). The feature
columns of the other daemons are based on their public repositories as of
December 2026.

### Features

✓ supported, — not supported.

| | Photon Daemon | Pterodactyl Wings | Pelican Wings | FeatherWings |
|---|---|---|---|---|
| Language | Rust | Go | Go | Go |
| License | AGPL-3.0 | MIT | MIT | MIT |
| Panels | Photon Panel, Wings protocol (Pterodactyl, Pelican) | Pterodactyl | Pelican | FeatherPanel |
| Docker servers, install, power, crash detection | ✓ | ✓ | ✓ | ✓ |
| Console websocket with permissions and revocation | ✓ | ✓ | ✓ | ✓ |
| File manager, uploads, download tokens, remote pull | ✓ | ✓ | ✓ | ✓ |
| Built-in SFTP | ✓ | ✓ | ✓ | ✓ |
| Local and S3 backups, node-to-node transfers | ✓ | ✓ | ✓ | ✓ |
| Automatic TLS (Let's Encrypt) | ✓ | ✓ | ✓ | ✓ |
| Pelican routes (diagnostics, install logs, kept backups, delete all backups) | ✓ | — | ✓ | ✓ |
| Prometheus metrics, health probes | — | — | — | ✓ |
| Bandwidth accounting, speed caps and quotas | — | — | — | ✓ |
| Per-allocation firewall rules | — | — | — | ✓ |
| FastDL (game assets served by nginx) | — | — | — | ✓ |
| Private networking between servers (FeatherProxy, WireGuard) | — | — | — | ✓ |
| Schedules run by the daemon | — | — | — | ✓ |
| File revisions, trash, search, sharing links | — | — | — | ✓ |
| Chunked, resumable uploads | — | — | — | ✓ |
| Google Drive, OneDrive and Dropbox backups | — | — | — | ✓ |
| Whole-node backups | — | — | — | ✓ |
| Configuration API, modules, self-update | — | — | — | ✓ |

FeatherWings extends the protocol well beyond the other daemons; these
extensions are not implemented in Photon Daemon yet. Photon Daemon's own focus
is its footprint (see [Performance](#performance) and the measurements below).

### Resource usage

Photon Daemon and Pterodactyl Wings were measured with `tests/e2e/bench.py`
under the same conditions:

- **Machine:** Debian 13, Docker 26, 10 threads.
- **Panel:** the same mock Panel for both.
- **Workload:** 5 servers, each printing 10 console lines per second, with 2
  websocket clients per server (about 108 messages broadcast per second).

Wings was built from source, only for this measurement. Pelican Wings and
FeatherWings have not been measured yet.

| | Photon Daemon | Pterodactyl Wings | Difference |
|---|---|---|---|
| Binary size | 16.9 MiB | 35.6 MiB | −53% |
| Idle RSS | 15.8 MiB | 31.1 MiB | −49% |
| Idle CPU | 0.00% | 0.02% | |
| RSS under load | 18.4 MiB | 44.0 MiB | −58% |
| CPU under load | 1.97% | 3.27% | −40% |

At idle, about 13 MiB of Photon's RSS are pages of the binary itself, which
are shared and can be reclaimed by the kernel. Anonymous memory is only about
2 MiB.

## Development and tests

```bash
cargo test                  # unit and integration tests
cargo clippy --all-targets
```

An end-to-end suite lives in `tests/e2e/`. It starts a mock Panel
(`mock_panel.py`) and two nodes, then tests:

- installation and power actions, including crash detection;
- the websocket: permissions, origin checks and revocation;
- file operations and the sandbox: symlinks, zip-slip, quotas, denylist;
- download tokens and SSRF protection;
- local and S3 backups;
- configuration updates from the Panel, suspension and reinstallation;
- SFTP and activity upload;
- re-attaching to running containers after a daemon restart;
- transfers between nodes;
- the CLI, TLS (including ACME against Pebble) and graceful shutdown.

```bash
cargo build --release
sudo python3 tests/e2e/run.py --bin target/release/photon-daemon
```

It requires Docker, `python3-requests`, `python3-websockets`, `sshpass` and
`openssh-client`.

## License

AGPL-3.0, see [LICENSE](LICENSE).
