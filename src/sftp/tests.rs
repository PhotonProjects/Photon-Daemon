//! End-to-end tests: mock Panel + real SFTP server + russh/russh-sftp client.
//!
//! The configuration is process wide, so every scenario runs sequentially
//! inside a single test.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::State;
use axum::http::StatusCode as HttpStatus;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use russh::keys::ssh_key::private::Ed25519Keypair;
use russh::keys::{HashAlg, PrivateKey, PrivateKeyWithHashAlg, PublicKeyOrCertificate};
use russh::{ChannelMsg, client};
use russh_sftp::client::SftpSession;
use russh_sftp::client::error::Error as SftpError;
use russh_sftp::protocol::{FileAttributes, OpenFlags, StatusCode};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_util::sync::CancellationToken;

use super::SftpServer;
use crate::config::{self, Config, SftpConfiguration, SystemConfiguration};
use crate::events::{self, Revocation};
use crate::remote;
use crate::server::{Manager, Server};

const SERVER_UUID: &str = "8d3c3a52-7f4e-4a57-9d0c-3b7b2b0c8a11";
const ALICE: &str = "a11ce000-0000-4000-8000-000000000001";
const READER: &str = "5eade500-0000-4000-8000-000000000002";
const GHOST: &str = "60057000-0000-4000-8000-000000000003";
const PASSWORD: &str = "hunter2";

#[derive(Clone)]
struct Panel {
    requests: Arc<Mutex<Vec<Value>>>,
    alice_key: String,
}

impl Panel {
    fn requests(&self) -> Vec<Value> {
        self.requests.lock().unwrap().clone()
    }

    fn count(&self, kind: &str, password: &str) -> usize {
        self.requests().iter().filter(|r| r["type"] == kind && r["password"] == password).count()
    }
}

async fn panel_sftp_auth(State(panel): State<Panel>, Json(body): Json<Value>) -> Response {
    panel.requests.lock().unwrap().push(body.clone());
    let ok = |server: &str, user: &str, permissions: &[&str]| {
        Json(json!({ "server": server, "user": user, "permissions": permissions })).into_response()
    };
    let field = |k: &str| body[k].as_str().unwrap_or_default().to_string();
    match (field("type").as_str(), field("username").as_str(), field("password")) {
        ("password", "alice.8d3c3a52", p) if p == PASSWORD => ok(SERVER_UUID, ALICE, &["*"]),
        ("public_key", "alice.8d3c3a52", k) if k == panel.alice_key => ok(SERVER_UUID, ALICE, &["*"]),
        ("password", "reader.8d3c3a52", p) if p == PASSWORD => ok(SERVER_UUID, READER, &["file.read", "control.console"]),
        ("password", "ghost.8d3c3a52", p) if p == PASSWORD => ok("00000000-dead-4000-8000-000000000000", GHOST, &["*"]),
        _ => (HttpStatus::FORBIDDEN, Json(json!({ "errors": [{ "code": "InvalidCredentials", "status": "403", "detail": "invalid credentials" }] })))
            .into_response(),
    }
}

async fn start_panel(alice_key: String) -> (SocketAddr, Panel) {
    let panel = Panel { requests: Arc::default(), alice_key };
    let app = Router::new().route("/api/remote/sftp/auth", post(panel_sftp_auth)).with_state(panel.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (addr, panel)
}

struct TestClient {
    fingerprint: Arc<Mutex<Option<String>>>,
}

impl client::Handler for TestClient {
    type Error = russh::Error;

    async fn check_server_key(&mut self, key: &PublicKeyOrCertificate) -> Result<bool, Self::Error> {
        if let PublicKeyOrCertificate::PublicKey { key, .. } = key {
            *self.fingerprint.lock().unwrap() = Some(key.fingerprint(HashAlg::Sha256).to_string());
        }
        Ok(true)
    }
}

struct Conn {
    handle: client::Handle<TestClient>,
    fingerprint: Arc<Mutex<Option<String>>>,
}

async fn connect(addr: SocketAddr) -> Conn {
    let fingerprint = Arc::new(Mutex::new(None));
    let config = client::Config { inactivity_timeout: Some(Duration::from_secs(30)), ..Default::default() };
    let handle =
        client::connect(Arc::new(config), addr, TestClient { fingerprint: fingerprint.clone() }).await.unwrap();
    Conn { handle, fingerprint }
}

async fn login(addr: SocketAddr, user: &str, password: &str) -> Option<Conn> {
    let mut conn = connect(addr).await;
    conn.handle.authenticate_password(user, password).await.unwrap().success().then_some(conn)
}

async fn sftp(conn: &Conn) -> SftpSession {
    let channel = conn.handle.channel_open_session().await.unwrap();
    channel.request_subsystem(true, "sftp").await.unwrap();
    let session = SftpSession::new(channel.into_stream()).await.unwrap();
    session.set_timeout(5);
    session
}

fn code<T>(r: Result<T, SftpError>) -> StatusCode {
    match r {
        Err(SftpError::Status(s)) => s.status_code,
        Err(e) => panic!("expected a status error, got {e}"),
        Ok(_) => panic!("expected a status error, got a success"),
    }
}

async fn wait_until<F: FnMut() -> bool>(mut f: F, what: &str) {
    for _ in 0..100 {
        if f() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("timed out waiting for {what}");
}

fn activity_events(file: &Path) -> Vec<Value> {
    crate::activity::persist_now();
    std::fs::read_to_string(file).unwrap_or_default().lines().filter_map(|l| serde_json::from_str(l).ok()).collect()
}

fn alice_key() -> PrivateKey {
    PrivateKey::from(Ed25519Keypair::from_seed(&[42u8; 32]))
}

fn other_key() -> PrivateKey {
    PrivateKey::from(Ed25519Keypair::from_seed(&[7u8; 32]))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sftp_end_to_end() {
    // The mock Panel is plain HTTP, but reqwest needs a TLS provider.
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
    let tmp = tempfile::tempdir().unwrap();
    let daemon_root = tmp.path().join("daemon");
    let data: PathBuf = tmp.path().join("volumes").join(SERVER_UUID);
    std::fs::create_dir_all(&data).unwrap();

    let alice_pub = super::auth::authorized_key(alice_key().public_key()).unwrap();
    let (panel_addr, panel) = start_panel(alice_pub.clone()).await;
    config::set(Config {
        remote: format!("http://{panel_addr}"),
        system: SystemConfiguration {
            root_directory: daemon_root.to_string_lossy().into_owned(),
            sftp: SftpConfiguration {
                bind_address: "127.0.0.1".into(),
                bind_port: 0,
                read_only: false,
                max_connections_per_user: 0,
                max_authenticating_connections_per_ip: 0,
            },
            ..Default::default()
        },
        ..Default::default()
    });
    let activity_file = tmp.path().join("activity.jsonl");
    crate::activity::init(&activity_file);

    let manager = Arc::new(Manager::default());
    let server = Server::test_instance(SERVER_UUID, data.clone());
    server.filesystem().set_denylist(&["denied.txt".to_string()]);
    manager.test_insert(server.clone());
    let client = remote::Client::new().unwrap();

    let srv = SftpServer::bind(manager.clone(), client.clone()).await.unwrap();
    let addr = srv.local_addr().unwrap();
    let fingerprint = srv.fingerprint().to_string();
    assert!(daemon_root.join(".sftp/id_ed25519").is_file());
    let shutdown = CancellationToken::new();
    let serving = tokio::spawn(srv.serve(shutdown.clone()));

    // --- Identification string ------------------------------------------
    {
        let mut raw = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut buf = vec![0u8; 64];
        let n = raw.read(&mut buf).await.unwrap();
        let banner = String::from_utf8_lossy(&buf[..n]).to_string();
        assert_eq!(banner, format!("SSH-2.0-Photon_{}\r\n", crate::VERSION));
    }

    // --- Post-quantum key exchange ----------------------------------------
    // Hardened OpenSSH clients (Kicksecure's security-misc, for one) offer
    // nothing but these hybrid methods.
    for method in [
        russh::kex::MLKEM768X25519_SHA256,
        russh::kex::SNTRUP761X25519_SHA512,
        russh::kex::SNTRUP761X25519_SHA512_OPENSSH,
    ] {
        let kex =
            vec![method, russh::kex::EXTENSION_SUPPORT_AS_CLIENT, russh::kex::EXTENSION_OPENSSH_STRICT_KEX_AS_CLIENT];
        let preferred = russh::Preferred { kex: kex.into(), ..russh::Preferred::DEFAULT };
        let config = client::Config { preferred, ..Default::default() };
        let client = TestClient { fingerprint: Arc::new(Mutex::new(None)) };
        let handle = client::connect(Arc::new(config), addr, client).await;
        assert!(handle.is_ok(), "{method:?} refused: {:?}", handle.err());
    }

    // --- Password authentication -----------------------------------------
    assert!(login(addr, "alice.8d3c3a52", "wrong").await.is_none(), "wrong password must be rejected");
    let alice = login(addr, "alice.8d3c3a52", PASSWORD).await.expect("alice login");
    assert_eq!(alice.fingerprint.lock().unwrap().as_deref(), Some(fingerprint.as_str()));
    let req = panel.requests().into_iter().rev().find(|r| r["type"] == "password").unwrap();
    assert_eq!(req["username"], "alice.8d3c3a52");
    assert_eq!(req["ip"], "127.0.0.1");
    let session_id = req["session_id"].as_str().unwrap();
    assert!(session_id.len() >= 32 && session_id.chars().all(|c| c.is_ascii_hexdigit()), "{session_id}");
    assert!(req["client_version"].as_str().unwrap().starts_with("SSH-2.0-"), "{req}");

    // --- File operations ---------------------------------------------------
    let fs = sftp(&alice).await;
    assert_eq!(fs.canonicalize(".").await.unwrap(), "/");
    assert_eq!(fs.canonicalize("/../..").await.unwrap(), "/");
    assert_eq!(fs.canonicalize("a/../b").await.unwrap(), "/b");

    fs.create_dir("/dir").await.unwrap();
    assert!(data.join("dir").is_dir());
    assert_eq!(code(fs.create_dir("/dir").await), StatusCode::Failure);
    assert_eq!(code(fs.create_dir("/missing/child").await), StatusCode::NoSuchFile);

    let usage_before = server.filesystem().cached_usage();
    fs.write("/dir/hello.txt", b"hello world").await.unwrap();
    assert_eq!(std::fs::read(data.join("dir/hello.txt")).unwrap(), b"hello world");
    assert_eq!(server.filesystem().cached_usage() - usage_before, 11);
    assert_eq!(fs.read("dir/hello.txt").await.unwrap(), b"hello world");
    assert_eq!(fs.metadata("/dir/hello.txt").await.unwrap().size, Some(11));
    assert!(fs.metadata("/dir").await.unwrap().is_dir());

    // Overwrite (truncate): usage follows the file size.
    fs.write("/dir/hello.txt", b"bye").await.unwrap();
    assert_eq!(std::fs::read(data.join("dir/hello.txt")).unwrap(), b"bye");
    assert_eq!(server.filesystem().cached_usage() - usage_before, 3);

    // Append.
    {
        let mut f = fs.open_with_flags("/dir/hello.txt", OpenFlags::WRITE | OpenFlags::APPEND).await.unwrap();
        f.write_all(b" now").await.unwrap();
        f.shutdown().await.unwrap();
    }
    assert_eq!(std::fs::read(data.join("dir/hello.txt")).unwrap(), b"bye now");

    // Exclusive create on an existing file fails, open of a missing file too.
    assert_eq!(
        code(fs.open_with_flags("/dir/hello.txt", OpenFlags::WRITE | OpenFlags::CREATE | OpenFlags::EXCLUDE).await),
        StatusCode::Failure
    );
    assert_eq!(code(fs.open("/nope.txt").await), StatusCode::NoSuchFile);
    assert_eq!(code(fs.open_with_flags("/nope.txt", OpenFlags::WRITE).await), StatusCode::NoSuchFile);
    assert_eq!(code(fs.read("/../../../../etc/hostname").await), StatusCode::NoSuchFile);

    // Large multi-chunk upload/download with offsets.
    let big: Vec<u8> = (0..3 * 1024 * 1024 + 123).map(|i: u32| (i.wrapping_mul(2_654_435_761) >> 13) as u8).collect();
    fs.write("/big.bin", &big).await.unwrap();
    assert_eq!(std::fs::read(data.join("big.bin")).unwrap(), big);
    assert_eq!(fs.read("/big.bin").await.unwrap(), big);
    {
        let mut f = fs.open("/big.bin").await.unwrap();
        tokio::io::AsyncSeekExt::seek(&mut f, std::io::SeekFrom::Start(1_000_000)).await.unwrap();
        let mut part = vec![0u8; 4096];
        f.read_exact(&mut part).await.unwrap();
        assert_eq!(part, big[1_000_000..1_004_096]);
    }

    // setstat: truncate and chmod.
    fs.set_metadata("/big.bin", FileAttributes { size: Some(10), ..Default::default() }).await.unwrap();
    assert_eq!(std::fs::metadata(data.join("big.bin")).unwrap().len(), 10);
    fs.set_metadata(
        "/big.bin",
        FileAttributes {
            permissions: Some(0o600),
            mtime: Some(1_000_000),
            atime: Some(1_000_000),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let m = std::fs::metadata(data.join("big.bin")).unwrap();
        assert_eq!(m.permissions().mode() & 0o777, 0o600);
        assert_eq!(m.mtime(), 1_000_000);
    }

    // Listing.
    let mut names: Vec<String> = fs.read_dir("/").await.unwrap().map(|e| e.file_name()).collect();
    names.sort();
    assert_eq!(names, vec!["big.bin".to_string(), "dir".to_string()]);
    for i in 0..300 {
        std::fs::write(data.join("dir").join(format!("f{i:03}")), b"x").unwrap();
    }
    assert_eq!(fs.read_dir("/dir").await.unwrap().count(), 301, "readdir must page through every entry");
    assert_eq!(code(fs.read_dir("/big.bin").await), StatusCode::Failure);

    // Rename / remove / rmdir.
    fs.rename("/dir/hello.txt", "/renamed.txt").await.unwrap();
    assert!(data.join("renamed.txt").is_file() && !data.join("dir/hello.txt").exists());
    assert_eq!(code(fs.rename("/renamed.txt", "/big.bin").await), StatusCode::Failure);
    assert_eq!(code(fs.remove_dir("/dir").await), StatusCode::Failure, "rmdir of a non empty directory");
    assert_eq!(code(fs.remove_file("/dir").await), StatusCode::Failure);
    for i in 0..300 {
        fs.remove_file(format!("/dir/f{i:03}")).await.unwrap();
    }
    fs.remove_dir("/dir").await.unwrap();
    assert!(!data.join("dir").exists());
    fs.remove_file("/renamed.txt").await.unwrap();
    assert_eq!(code(fs.remove_file("/renamed.txt").await), StatusCode::NoSuchFile);

    // Symlinks (OpenSSH argument order: target first).
    fs.symlink("big.bin", "/link").await.unwrap();
    assert!(std::fs::symlink_metadata(data.join("link")).unwrap().file_type().is_symlink());
    assert!(fs.symlink_metadata("/link").await.unwrap().is_symlink());
    assert_eq!(fs.metadata("/link").await.unwrap().size, Some(10));
    assert_eq!(fs.read_link("/link").await.unwrap(), "big.bin");
    fs.remove_file("/link").await.unwrap();

    // Egg denylist.
    assert_eq!(code(fs.write("/denied.txt", b"x").await), StatusCode::PermissionDenied);
    assert!(!data.join("denied.txt").exists());
    // A denied file can be read, also through a symlink, but a read only handle
    // opened through the link must not change its attributes.
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::write(data.join("denied.txt"), "secret").unwrap();
        std::fs::set_permissions(data.join("denied.txt"), std::fs::Permissions::from_mode(0o644)).unwrap();
        std::os::unix::fs::symlink("denied.txt", data.join("to-denied")).unwrap();
        let f = fs.open("/to-denied").await.unwrap();
        let chmod = FileAttributes { permissions: Some(0o777), ..Default::default() };
        assert_eq!(code(f.set_metadata(chmod).await), StatusCode::PermissionDenied);
        let mode = std::fs::metadata(data.join("denied.txt")).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o644, "denied file mode changed through a symlink");
        drop(f);
        std::fs::remove_file(data.join("to-denied")).unwrap();
        std::fs::remove_file(data.join("denied.txt")).unwrap();
    }

    // Special files are never opened (a FIFO would block a thread).
    {
        let fifo = std::ffi::CString::new(data.join("pipe").to_string_lossy().as_bytes()).unwrap();
        // SAFETY: valid NUL terminated path.
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o644) }, 0);
        assert_eq!(code(fs.open("/pipe").await), StatusCode::Failure);
        assert_eq!(code(fs.open_with_flags("/pipe", OpenFlags::WRITE).await), StatusCode::Failure);
        fs.remove_file("/pipe").await.unwrap();
        assert!(std::fs::symlink_metadata(data.join("pipe")).is_err());
    }

    // statvfs reports the quota.
    server.filesystem().set_disk_limit(1024 * 1024 * 1024);
    let st = fs.fs_info("/").await.unwrap().expect("statvfs supported");
    assert_eq!(st.blocks * st.fragment_size, 1024 * 1024 * 1024);
    assert!(st.blocks_avail <= st.blocks);

    // Disk quota: opening for write is refused once the quota is exceeded.
    server.filesystem().set_disk_limit(1);
    server.filesystem().add_usage(10);
    assert_eq!(code(fs.write("/full.txt", b"x").await), StatusCode::Failure);
    assert!(!data.join("full.txt").exists());
    assert_eq!(fs.read("/big.bin").await.unwrap().len(), 10, "reads still work");
    server.filesystem().add_usage(-10);
    server.filesystem().set_disk_limit(0);

    // Only the sftp subsystem is available.
    for request in ["shell", "exec", "pty", "subsystem"] {
        let mut ch = alice.handle.channel_open_session().await.unwrap();
        match request {
            "shell" => ch.request_shell(true).await.unwrap(),
            "exec" => ch.exec(true, "id").await.unwrap(),
            "pty" => ch.request_pty(true, "xterm", 80, 24, 0, 0, &[]).await.unwrap(),
            _ => ch.request_subsystem(true, "shell").await.unwrap(),
        }
        let reply = tokio::time::timeout(Duration::from_secs(5), ch.wait()).await.unwrap();
        assert!(matches!(reply, Some(ChannelMsg::Failure)), "{request}: {reply:?}");
        let _ = ch.close().await;
    }
    assert!(fs.metadata("/big.bin").await.is_ok(), "sftp keeps working");

    let events = activity_events(&activity_file);
    let has = |event: &str, file: Value| {
        events.iter().any(|e| {
            e["event"] == event
                && e["user"] == ALICE
                && e["server"] == SERVER_UUID
                && e["metadata"]["files"].as_array().unwrap().contains(&file)
        })
    };
    assert!(has("server:sftp.create-directory", json!("/dir")), "{events:?}");
    assert!(has("server:sftp.create", json!("/dir/hello.txt")), "{events:?}");
    assert!(has("server:sftp.write", json!("/dir/hello.txt")), "{events:?}");
    assert!(has("server:sftp.rename", json!({ "from": "/dir/hello.txt", "to": "/renamed.txt" })), "{events:?}");
    assert!(has("server:sftp.delete", json!("/renamed.txt")), "{events:?}");
    assert!(has("server:sftp.delete", json!("/dir")), "{events:?}");
    assert!(events.iter().all(|e| e["ip"] == "127.0.0.1"));
    drop(fs);
    drop(alice);

    // --- Public key authentication ----------------------------------------
    {
        let mut conn = connect(addr).await;
        let other = PrivateKeyWithHashAlg::new(Arc::new(other_key()), None);
        assert!(!conn.handle.authenticate_publickey("alice.8d3c3a52", other.clone()).await.unwrap().success());
        // The rejection is cached for this connection: no second Panel call.
        assert!(!conn.handle.authenticate_publickey("alice.8d3c3a52", other).await.unwrap().success());
        let other_pub = super::auth::authorized_key(other_key().public_key()).unwrap();
        assert_eq!(panel.count("public_key", &other_pub), 1);

        let key = PrivateKeyWithHashAlg::new(Arc::new(alice_key()), None);
        assert!(conn.handle.authenticate_publickey("alice.8d3c3a52", key).await.unwrap().success());
        assert_eq!(panel.count("public_key", &alice_pub), 1, "the panel is called once, after signature verification");
        assert!(alice_pub.starts_with("ssh-ed25519 AAAA"));
        let fs = sftp(&conn).await;
        assert_eq!(fs.read("/big.bin").await.unwrap().len(), 10);
    }

    // --- Server unknown to this node ----------------------------------------
    assert!(login(addr, "ghost.8d3c3a52", PASSWORD).await.is_none());

    // --- Permissions: file.read only --------------------------------------
    {
        let reader = login(addr, "reader.8d3c3a52", PASSWORD).await.expect("reader login");
        let fs = sftp(&reader).await;
        assert_eq!(fs.read_dir("/").await.unwrap().count(), 1);
        assert_eq!(fs.metadata("/big.bin").await.unwrap().size, Some(10));
        assert_eq!(code(fs.open("/big.bin").await), StatusCode::PermissionDenied, "file.read-content required");
        assert_eq!(code(fs.write("/new.txt", b"x").await), StatusCode::PermissionDenied);
        assert_eq!(code(fs.open_with_flags("/big.bin", OpenFlags::WRITE).await), StatusCode::PermissionDenied);
        assert_eq!(code(fs.open_with_flags("/missing.txt", OpenFlags::WRITE).await), StatusCode::PermissionDenied);
        assert_eq!(code(fs.create_dir("/d").await), StatusCode::PermissionDenied);
        assert_eq!(code(fs.remove_file("/big.bin").await), StatusCode::PermissionDenied);
        assert_eq!(code(fs.rename("/big.bin", "/b2").await), StatusCode::PermissionDenied);
        assert_eq!(code(fs.symlink("/big.bin", "/l").await), StatusCode::PermissionDenied);
        assert_eq!(
            code(fs.set_metadata("/big.bin", FileAttributes { size: Some(0), ..Default::default() }).await),
            StatusCode::PermissionDenied
        );
        assert!(data.join("big.bin").is_file() && !data.join("new.txt").exists() && !data.join("d").exists());
        assert_eq!(std::fs::metadata(data.join("big.bin")).unwrap().len(), 10);
    }

    // --- Global read only mode ----------------------------------------------
    config::update(|c| c.system.sftp.read_only = true);
    {
        let alice = login(addr, "alice.8d3c3a52", PASSWORD).await.expect("alice login");
        let fs = sftp(&alice).await;
        assert_eq!(fs.read("/big.bin").await.unwrap().len(), 10);
        assert_eq!(code(fs.write("/new.txt", b"x").await), StatusCode::PermissionDenied);
        assert_eq!(code(fs.create_dir("/d").await), StatusCode::PermissionDenied);
        assert_eq!(code(fs.remove_file("/big.bin").await), StatusCode::PermissionDenied);
        assert_eq!(code(fs.rename("/big.bin", "/b2").await), StatusCode::PermissionDenied);
        assert!(!data.join("new.txt").exists() && data.join("big.bin").is_file());
    }
    config::update(|c| c.system.sftp.read_only = false);

    // --- Concurrent sessions per user -----------------------------------------
    config::update(|c| c.system.sftp.max_connections_per_user = 1);
    {
        let first = login(addr, "alice.8d3c3a52", PASSWORD).await.expect("first session");
        assert!(login(addr, "alice.8d3c3a52", PASSWORD).await.is_none(), "second session must be refused");
        let _ = first.handle.disconnect(russh::Disconnect::ByApplication, "", "en").await;
        drop(first);
        let mut retry = None;
        for _ in 0..20 {
            tokio::time::sleep(Duration::from_millis(100)).await;
            if let Some(c) = login(addr, "alice.8d3c3a52", PASSWORD).await {
                retry = Some(c);
                break;
            }
        }
        assert!(retry.is_some(), "slot must be released when the session ends");
    }
    config::update(|c| c.system.sftp.max_connections_per_user = 0);

    // --- Unauthenticated connections per IP -------------------------------------
    config::update(|c| c.system.sftp.max_authenticating_connections_per_ip = 2);
    {
        let mut held = Vec::new();
        for _ in 0..2 {
            let mut raw = tokio::net::TcpStream::connect(addr).await.unwrap();
            let mut buf = [0u8; 64];
            assert!(raw.read(&mut buf).await.unwrap() > 0, "banner expected");
            held.push(raw);
        }
        let mut third = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut buf = [0u8; 64];
        let n = tokio::time::timeout(Duration::from_secs(5), third.read(&mut buf)).await.unwrap().unwrap_or(0);
        assert_eq!(n, 0, "third unauthenticated connection must be dropped");
        drop(held);
        let mut ok = false;
        for _ in 0..20 {
            tokio::time::sleep(Duration::from_millis(100)).await;
            let mut raw = tokio::net::TcpStream::connect(addr).await.unwrap();
            if tokio::time::timeout(Duration::from_secs(2), raw.read(&mut buf))
                .await
                .ok()
                .and_then(|r| r.ok())
                .unwrap_or(0)
                > 0
            {
                ok = true;
                break;
            }
        }
        assert!(ok, "slots must be released when connections close");
    }
    config::update(|c| c.system.sftp.max_authenticating_connections_per_ip = 0);

    // --- Revocation ----------------------------------------------------------
    {
        let alice = login(addr, "alice.8d3c3a52", PASSWORD).await.expect("alice login");
        let fs = sftp(&alice).await;
        // Give the connection task a moment to subscribe to revocations.
        tokio::time::sleep(Duration::from_millis(200)).await;
        events::revoke(Revocation { user: Some(READER.into()), servers: vec![], jtis: vec![] });
        events::revoke(Revocation { user: Some(ALICE.into()), servers: vec!["another-server".into()], jtis: vec![] });
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(fs.metadata("/big.bin").await.is_ok(), "unrelated revocations are ignored");
        events::revoke(Revocation { user: Some(ALICE.into()), servers: vec![SERVER_UUID.into()], jtis: vec![] });
        wait_until(|| alice.handle.is_closed(), "revoked session to be closed").await;
        assert!(fs.metadata("/big.bin").await.is_err());
    }

    // --- Graceful shutdown --------------------------------------------------
    let alice = login(addr, "alice.8d3c3a52", PASSWORD).await.expect("alice login");
    let _fs = sftp(&alice).await;
    shutdown.cancel();
    tokio::time::timeout(Duration::from_secs(10), serving).await.expect("server stops").unwrap().unwrap();
    wait_until(|| alice.handle.is_closed(), "session to be closed on shutdown").await;
    assert!(tokio::net::TcpStream::connect(addr).await.is_err(), "listener is closed");

    // `run` binds the configured address and stops on cancellation.
    let token = CancellationToken::new();
    token.cancel();
    tokio::time::timeout(Duration::from_secs(10), super::run(manager, client, token)).await.unwrap().unwrap();
}
