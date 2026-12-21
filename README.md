# Photon Daemon

Photon Daemon est le démon de nœud de **Photon Panel**. Il pilote les conteneurs
Docker des serveurs de jeu, expose l'API HTTP/WebSocket utilisée par le Panel et
embarque un serveur SFTP.

Il est écrit en **Rust** (tokio, axum, bollard, russh). L'objectif est de laisser
un maximum de RAM, de CPU et d'E/S disque aux serveurs de jeu. Le protocole est
compatible avec celui de Wings : un Panel qui parle à Wings peut parler à Photon
Daemon sans modification. Le code est une implémentation originale ; aucune
ligne de Wings n'a été reprise.

```
  ███████████      ███████████
  █████████▀        ▀█████████
  ███████▀            ▀███████    ██████╗ ██╗  ██╗ ██████╗ ████████╗ ██████╗ ███╗   ██╗
  █████▀██▄          ▄██▀█████    ██╔══██╗██║  ██║██╔═══██╗╚══██╔══╝██╔═══██╗████╗  ██║
  ███▀   ▀██▄      ▄██▀   ▀███    ██████╔╝███████║██║   ██║   ██║   ██║   ██║██╔██╗ ██║
  ▀▀       ▀██    ██▀       ▀▀    ██╔═══╝ ██╔══██║██║   ██║   ██║   ██║   ██║██║╚██╗██║
                                  ██║     ██║  ██║╚██████╔╝   ██║   ╚██████╔╝██║ ╚████║
                                  ╚═╝     ╚═╝  ╚═╝ ╚═════╝    ╚═╝    ╚═════╝ ╚═╝  ╚═══╝
  ▄▄       ▄██    ██▄       ▄▄
  ███▄   ▄██▀      ▀██▄   ▄███    ─── D A E M O N ───  v0.1.0
  █████▄██▀          ▀██▄█████    High performance game server daemon, written in Rust
  ███████▄            ▄███████    Copyright © 2026 Photon Panel · AGPL-3.0-or-later
  █████████▄        ▄█████████
  ███████████      ███████████
```

## Sommaire

- [Fonctionnalités](#fonctionnalités)
- [Installation](#installation)
- [Ligne de commande](#ligne-de-commande)
- [Configuration](#configuration)
- [API](#api)
- [Sécurité](#sécurité)
- [Performances](#performances)
- [Développement et tests](#développement-et-tests)

## Fonctionnalités

| Domaine | Détails |
|---|---|
| Serveurs | Création, installation et réinstallation via un conteneur d'installation, synchronisation avec le Panel, suppression, suspension. L'état est persisté (`states.json`) et les serveurs sont relancés au démarrage du nœud. |
| Alimentation | start / stop / restart / kill avec verrou par serveur. Le stop peut se faire par commande, par signal ou par `docker stop`. Détection de crash avec redémarrage automatique et fenêtre anti-boucle. Détection de la ligne « done » (texte ou `regex:`). |
| Console | Attache TTY. Throttling anti-flood configurable. Historique via `docker logs`. Envoi de commandes par l'API ou le websocket. |
| Statistiques | Lecture native des cgroups v2 (`memory.current`, `cpu.stat`, `/proc/<pid>/net/dev`), bien moins coûteuse que le flux `docker stats`. Bascule automatique sur l'API Docker si besoin. Calcul périodique de l'espace disque. |
| Fichiers | Listage, lecture, écriture, renommage, copie, création de dossiers, suppression, chmod, recherche, compression et décompression (tar, tar.gz, tar.bz2, tar.xz, tar.zst, zip, gz, bz2, xz, zst, lzip), téléchargement distant (pull) avec suivi de progression. Upload multipart et téléchargement par jeton signé. |
| Sauvegardes | Adaptateur local (`wings`) et S3 (upload multipart en streaming). Somme de contrôle SHA-1. Fichiers ignorés via la requête, `.photonignore` ou `.pteroignore`. Restauration avec ou sans purge. Limite de débit configurable. |
| Transferts | Transfert de serveur entre nœuds en streaming (tar.gz + SHA-256), sans fichier intermédiaire. Annulation possible des deux côtés. |
| Configs d'egg | Réécriture des fichiers de configuration au démarrage : `properties`, `ini`, `yaml`, `json`, `xml`, `file`. Les placeholders sont supportés (`{{server.build.default.port}}`, `{{env.X}}`, `{{config.docker.interface}}`, …), ainsi que les wildcards et les conditions `if_value`. |
| WebSocket | Authentification JWT, permissions granulaires, logs, stats, commandes, alimentation, événements d'installation, de sauvegarde et de transfert. Expiration du jeton signalée au client, révocation instantanée (`/api/deauthorize-user`, liste de `jti` refusés), limite de connexions par serveur, rate limiting. |
| SFTP | Serveur SSH/SFTP intégré (russh). Authentification par mot de passe ou clé publique, déléguée au Panel. Permissions `file.*` appliquées, mode lecture seule, quotas, denylist, limites de connexions par IP et par utilisateur. Clé d'hôte Ed25519 générée automatiquement. |
| Activité | Journal d'activité (console, alimentation, SFTP…) persisté sur disque et envoyé par lots au Panel. Les événements SFTP sont agrégés. |
| Système | Création de l'utilisateur système, réseau Docker dédié (IPv4/IPv6), fichiers `passwd`/`group` et `machine-id` pour les conteneurs, logrotate, fuseau horaire, mode rootless, notification systemd (`Type=notify`), rechargement à chaud des certificats TLS. |

## Installation

### Prérequis

- Linux x86_64 ou aarch64 avec cgroups v2 (recommandé)
- Docker Engine 20.10 ou plus récent
- Rust 1.89 ou plus récent pour compiler

### Compilation

```bash
cargo build --release
sudo install -m 0755 target/release/photon-daemon /usr/local/bin/photon-daemon
```

Le profil release active la LTO complète, `codegen-units = 1` et le strip des
symboles. Le binaire n'a aucune dépendance système : TLS en Rust pur (rustls +
ring) et compression en Rust pur.

### Configuration du nœud

Depuis le Panel, créez le nœud puis récupérez sa configuration :

```bash
sudo photon-daemon configure --panel-url https://panel.example.com --token <clé API> --node <id>
```

Vous pouvez aussi copier le `config.yml` fourni par le Panel dans
`/etc/photon/config.yml`.

### Service systemd

```bash
sudo cp contrib/photon-daemon.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now photon-daemon
```

## Ligne de commande

```
photon-daemon [OPTIONS] [COMMANDE]

Commandes :
  run          Démarre le démon (par défaut)
  configure    Récupère la configuration du nœud depuis le Panel
  diagnostics  Génère un rapport de diagnostic (optionnellement uploadé)
  logs         Affiche les logs du démon ou l'installation d'un serveur
  config       Inspecte et modifie la configuration
  status       État du démon en cours et de ses serveurs
  version      Informations de version

Options globales :
  -c, --config <FICHIER>         Fichier de configuration [défaut : /etc/photon/config.yml] [env : PHOTON_CONFIG]
  -d, --debug                    Logs de debug [env : PHOTON_DEBUG]
      --ignore-certificate-errors  Accepte les certificats TLS invalides du Panel
```

Exemples :

```bash
photon-daemon logs -n 200 -f                 # suit le journal du démon
photon-daemon logs --level warn --grep sftp  # filtre par niveau et par texte
photon-daemon logs --install <uuid>          # journal d'installation d'un serveur

photon-daemon config show                    # configuration, secrets masqués
photon-daemon config show --reveal --format json
photon-daemon config get api.port
photon-daemon config set system.sftp.bind_port 2022
photon-daemon config validate
photon-daemon config edit                    # ouvre $EDITOR puis valide
photon-daemon config init                    # écrit une configuration par défaut
photon-daemon config path

photon-daemon status                         # état du démon et tableau des serveurs
photon-daemon status --json

photon-daemon diagnostics                    # rapport sur la sortie standard
photon-daemon diagnostics -o rapport.txt
photon-daemon diagnostics --upload           # upload sur un pastebin compatible hastebin
```

Les logs du démon sont écrits dans `<log_directory>/daemon.log`, par défaut
`/var/log/photon/daemon.log`. Le niveau se règle avec `PHOTON_LOG` (ou
`RUST_LOG`), par exemple `PHOTON_LOG=photon_daemon=trace`.

## Configuration

Le fichier `config.yml` reprend le format de Wings ; les clés produites par le
Panel sont acceptées telles quelles. Valeurs par défaut propres à Photon :

| Clé | Défaut |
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

Options supplémentaires :

| Clé | Rôle |
|---|---|
| `api.worker_threads` | Nombre de threads tokio (0 = automatique, entre 2 et 4). |
| `api.disable_remote_download` | Désactive le pull d'URL distantes. |
| `api.remote_download_allowlist` | Domaines autorisés pour le pull (vide = tous les hôtes publics). |
| `api.trusted_proxies` | Proxys dont l'en-tête `X-Forwarded-For` est pris en compte. |
| `docker.native_stats` | Lit les cgroups directement (par défaut `true`). |
| `system.backups.restore_host_allowlist` | Hôtes autorisés pour la restauration S3. |
| `system.sftp.max_connections_per_user` | Sessions SFTP simultanées par utilisateur. |
| `system.sftp.max_authenticating_connections_per_ip` | Connexions non authentifiées par IP (défaut 10). |

## API

Les routes sont celles attendues par le Panel :

- Système et nœud : `GET /api/system` (`?v=2` pour la version détaillée),
  `/api/system/utilization`, `/api/system/ips`, `/api/system/docker/disk`,
  `DELETE /api/system/docker/image/prune`, `POST /api/update`,
  `GET|POST /api/servers`, `POST /api/deauthorize-user`.
- Serveur (`/api/servers/{uuid}`) : `GET`, `DELETE`, `logs`, `power`,
  `commands`, `install`, `reinstall`, `sync`, `ws/deny`, `ws` (websocket).
- Transferts : `POST|DELETE /api/servers/{uuid}/transfer`,
  `POST /api/transfers` (réception), `DELETE /api/transfers/{uuid}`.
- Sauvegardes : `POST /api/servers/{uuid}/backup`,
  `POST /api/servers/{uuid}/backup/{backup}/restore`,
  `DELETE /api/servers/{uuid}/backup/{backup}`.
- Fichiers (`/api/servers/{uuid}/files/…`) : `contents`, `list-directory`,
  `rename`, `copy`, `write`, `create-directory`, `delete`, `compress`,
  `decompress`, `chmod`, `search`, `pull` (GET/POST/DELETE).
- Accès par jeton signé : `GET /download/backup`, `GET /download/file`,
  `POST /upload/file`.

Toutes les routes `/api/*`, sauf le websocket et la réception de transfert,
exigent `Authorization: Bearer <token_id>.<token>`. La comparaison du jeton se
fait en temps constant.

## Sécurité

- **Sandbox du système de fichiers** : chaque accès est résolu avec
  `openat2(RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS)`, ce qui bloque les
  symlinks qui sortent du volume, les `..` et les attaques de type TOCTOU. Les
  archives sont extraites avec les mêmes garanties (pas de zip-slip).
- **SSRF** : le pull distant filtre les adresses à la résolution DNS
  (loopback, privées, link-local, metadata cloud…) et à chaque redirection.
- **JWT** : HS256 uniquement, `exp`/`nbf` vérifiés, `unique_id` à usage
  unique pour les téléchargements, `scope` vérifié s'il est présent, `jti`
  révocables.
- **Conteneurs** : `no-new-privileges`, capacités réduites, limite de PIDs,
  `/tmp` en tmpfs, utilisateur non root, montages restreints à
  `allowed_mounts`.
- **SFTP** : aucun shell, exec ni forwarding ; délai après chaque échec
  d'authentification ; limites par IP.
- **Configuration** : fichier écrit atomiquement en mode `0600` ; secrets
  masqués dans `config show`, les diagnostics et les logs.

## Performances

- Runtime tokio limité à 2–4 workers par défaut. Le travail bloquant (fichiers,
  archives) part sur le pool dédié.
- Allocateur système réglé : 2 arènes glibc au lieu de 8 par cœur, et la
  mémoire libérée est rendue au système toutes les 2 minutes. mimalloc reste
  disponible avec `--features mimalloc`, mais coûte environ 10 Mo de RSS au
  repos.
- Stats lues dans les cgroups au lieu d'un flux HTTP Docker par serveur.
- Compression, archives, sauvegardes et transferts en streaming : pas de copie
  intermédiaire sur disque ni en mémoire.
- TLS rustls/ring, sans OpenSSL.

Mesures sur Debian 13, Docker 26, binaire release de 16,4 Mo :

| Situation | RSS | dont mémoire anonyme |
|---|---|---|
| Au repos, aucun serveur | ~15 Mo | ~2 Mo |
| Après toute la suite de bout en bout | ~17 Mo | — |

Le reste de la RSS correspond aux pages du binaire, partagées et récupérables
par le noyau.

## Développement et tests

```bash
cargo test                  # tests unitaires et d'intégration
cargo clippy --all-targets
```

Une suite de bout en bout est fournie dans `tests/e2e/`. Elle démarre un faux
Panel (`mock_panel.py`) et deux nœuds, puis teste l'installation,
l'alimentation (crash compris), le websocket (permissions, origine,
révocation), les fichiers, la sandbox (symlinks, zip-slip, quotas, denylist),
les jetons de téléchargement, le SSRF, les sauvegardes locales et S3, la mise à
jour de la configuration par le Panel, la suspension, la réinstallation, le
SFTP, l'envoi de l'activité, la reprise des conteneurs après redémarrage du
démon, le transfert entre nœuds, la CLI, le TLS et l'arrêt propre.

```bash
cargo build --release
sudo python3 tests/e2e/run.py --bin target/release/photon-daemon
```

Elle nécessite Docker, `python3-requests`, `python3-websockets`, `sshpass` et
`openssh-client`.

## Licence

AGPL-3.0, voir [LICENSE](LICENSE).
