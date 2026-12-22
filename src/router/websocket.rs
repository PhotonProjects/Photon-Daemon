//! Console websocket (`/api/servers/{server}/ws`).
//!
//! Protocol: JSON messages `{"event": "...", "args": ["..."]}`. The client
//! authenticates by sending `auth` with a JWT signed by the Panel, then
//! receives server events according to its permissions.
//!
//! Panel tokens are short lived: the daemon sends `token expiring` when less
//! than a minute remains and `token expired` once `exp` passes; the client then
//! sends `auth` again with a fresh token on the same connection. The session
//! is closed when its token is revoked (`/api/deauthorize-user`, `ws/deny`),
//! when the server is deleted, when the first `auth` fails or does not come in
//! time, or when an `auth` presents a token that is not allowed on this server.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{ConnectInfo, Path, State};
use axum::http::{HeaderMap, header};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use tokio::sync::broadcast::error::RecvError;

use super::{ApiError, AppState, client_ip, origin_allowed};
use crate::activity::{self, Activity};
use crate::config;
use crate::environment::docker;
use crate::events::{self, Event, EventScope};
use crate::jwt;
use crate::server::{PowerAction, PowerError, Server};

/// Maximum simultaneous authenticated websocket connections per server.
const MAX_CONNECTIONS_PER_SERVER: usize = 30;
/// Maximum simultaneous connections from one address that have not
/// authenticated yet, so anonymous clients cannot take every server slot.
const MAX_PENDING_PER_IP: usize = 20;
/// Largest accepted frame/message from a client.
const MAX_INBOUND_SIZE: usize = 64 * 1024;
/// Time allowed to send the `auth` message after connecting.
const AUTH_TIMEOUT: Duration = Duration::from_secs(30);
/// Shown instead of internal error details to users without
/// `admin.websocket.errors`.
const GENERIC_ERROR: &str = "An unexpected error was encountered while handling this request.";

// Panel permission names, found in the `permissions` claim of the token. `*`
// grants all of them except the `admin.*` ones (see `Auth::can`).
const PERM_CONNECT: &str = "websocket.connect";
const PERM_CONSOLE: &str = "control.console";
const PERM_START: &str = "control.start";
const PERM_STOP: &str = "control.stop";
const PERM_RESTART: &str = "control.restart";
const PERM_ERRORS: &str = "admin.websocket.errors";
const PERM_INSTALL: &str = "admin.websocket.install";
const PERM_TRANSFER: &str = "admin.websocket.transfer";
const PERM_BACKUPS: &str = "backup.read";

/// Counts connections per key (server or address) up to a limit.
///
/// The map is shared by every session; a key is removed when its count drops
/// to zero, so it does not grow with every address ever seen.
struct Slots {
    limit: usize,
    used: LazyLock<Mutex<HashMap<String, usize>>>,
}

impl Slots {
    const fn new(limit: usize) -> Self {
        Self { limit, used: LazyLock::new(|| Mutex::new(HashMap::new())) }
    }

    fn acquire(&'static self, key: &str) -> Option<Slot> {
        let mut used = self.used.lock().unwrap_or_else(|e| e.into_inner());
        let n = used.entry(key.to_string()).or_insert(0);
        if *n >= self.limit {
            return None;
        }
        *n += 1;
        Some(Slot { slots: self, key: key.to_string() })
    }
}

/// Authenticated sessions, keyed by server UUID.
static SERVER_SLOTS: Slots = Slots::new(MAX_CONNECTIONS_PER_SERVER);
/// Sessions not authenticated yet, keyed by client IP.
static PENDING_SLOTS: Slots = Slots::new(MAX_PENDING_PER_IP);

/// Releases its slot when dropped.
struct Slot {
    slots: &'static Slots,
    key: String,
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut used = self.slots.used.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(n) = used.get_mut(&self.key) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                used.remove(&self.key);
            }
        }
    }
}

/// Logs a websocket refused because of its `Origin`. The browser only shows
/// a generic connection error, so the reason is logged as a warning, with
/// the origin the daemon expected. At most one warning a minute: anyone can
/// trigger this.
fn log_refused_origin(server: &str, origin: &str) {
    static LAST_WARNING: Mutex<Option<Instant>> = Mutex::new(None);
    let mut last = LAST_WARNING.lock().unwrap_or_else(|e| e.into_inner());
    if last.is_some_and(|t| t.elapsed() < Duration::from_secs(60)) {
        tracing::debug!(server, origin, "refusing websocket connection from unknown origin");
        return;
    }
    *last = Some(Instant::now());
    let panel = super::origin_of(&config::get().remote);
    tracing::warn!(
        server,
        origin,
        panel,
        "refusing a websocket connection: its origin is neither the panel URL (`remote`) nor listed in `allowed_origins`"
    );
}

/// Upgrade endpoint. It is not behind the node token: browsers connect
/// directly and authenticate with their first `auth` message.
pub async fn handler(
    State(state): State<AppState>,
    Path(params): Path<HashMap<String, String>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Response {
    let uuid = params.get("server").cloned().unwrap_or_default();
    let Some(server) = state.manager.get(&uuid) else {
        return ApiError::not_found("The requested resource does not exist on this instance.").into_response();
    };
    // Browsers always send `Origin`: refusing foreign origins blocks
    // cross-site websocket hijacking. Clients without the header are not
    // browsers and still need a valid token.
    if let Some(origin) = headers.get(header::ORIGIN).and_then(|o| o.to_str().ok())
        && !origin_allowed(origin)
    {
        log_refused_origin(&uuid, origin);
        return ApiError::forbidden("Origin not allowed.").into_response();
    }
    let ip = client_ip(&headers, Some(peer));
    // Taken before the upgrade, so excess connections get a plain 429.
    let Some(pending) = PENDING_SLOTS.acquire(&ip) else {
        return ApiError::new(axum::http::StatusCode::TOO_MANY_REQUESTS, "Too many pending websocket connections.")
            .into_response();
    };
    ws.max_message_size(MAX_INBOUND_SIZE)
        .max_frame_size(MAX_INBOUND_SIZE)
        .on_upgrade(move |socket| Session::new(server, ip, pending).run(socket))
}

/// Message sent by the client.
#[derive(Deserialize)]
struct Incoming {
    event: String,
    /// Usually strings; other JSON values are used in their JSON form.
    #[serde(default)]
    args: Vec<serde_json::Value>,
}

/// Claims of a websocket token issued by the Panel.
#[derive(Deserialize)]
struct WebsocketClaims {
    #[serde(default)]
    user_uuid: String,
    #[serde(default)]
    server_uuid: String,
    #[serde(default)]
    permissions: Vec<String>,
    #[serde(default)]
    scope: Option<String>,
}

/// Authentication of a session, replaced by every successful `auth`.
struct Auth {
    /// UUID of the user the token was issued to.
    user: String,
    permissions: Vec<String>,
    /// Expiry of the token (unix seconds); `None` never expires.
    exp: Option<i64>,
    /// Token identifier, matched against `ws/deny` revocations.
    jti: Option<String>,
    /// Issue time of the token (unix seconds), checked against revocations.
    iat: Option<i64>,
    /// Whether `token expiring` was already sent for this token.
    expiring_sent: bool,
}

impl Auth {
    /// `*` grants every permission except the administrative ones (`admin.*`),
    /// which must be listed explicitly.
    fn can(&self, p: &str) -> bool {
        self.permissions.iter().any(|k| k == p || (k == "*" && !p.starts_with("admin")))
    }
}

/// Token bucket limiting inbound messages: 10 per second on average, bursts of
/// up to 30.
struct Limiter {
    tokens: f64,
    last: Instant,
    /// Tokens added per second.
    rate: f64,
    /// Capacity of the bucket, which starts full.
    burst: f64,
}

impl Limiter {
    fn new(rate: f64, burst: f64) -> Self {
        Self { tokens: burst, last: Instant::now(), rate, burst }
    }

    /// Inbound messages: 10 per second, bursts of 30.
    fn messages() -> Self {
        Self::new(10.0, 30.0)
    }

    /// `auth` messages, limited separately so that renewing a token is never refused because
    /// of other traffic. A renewal happens once per token lifetime (minutes), so the bucket is
    /// always full by then.
    fn auth() -> Self {
        Self::new(0.5, 5.0)
    }

    fn allow(&mut self) -> bool {
        let now = Instant::now();
        self.tokens = (self.tokens + now.duration_since(self.last).as_secs_f64() * self.rate).min(self.burst);
        self.last = now;
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

struct Session {
    server: Arc<Server>,
    ip: String,
    /// Held until the first successful authentication.
    pending: Option<Slot>,
    /// Server connection slot, taken on the first successful authentication.
    slot: Option<Slot>,
    /// Current authentication; `None` before the first `auth` and after the
    /// token expired.
    auth: Option<Auth>,
    /// Set by the first successful `auth`. From then on the authentication
    /// deadline no longer applies, and an `auth` whose token does not decode
    /// (bad signature, expired...) keeps the connection and the previous
    /// authentication instead of closing it.
    ever_authenticated: bool,
    /// When the token expired, if no new `auth` came since: the client gets `AUTH_TIMEOUT` to
    /// send one, after which the session closes and releases its server slot.
    expired_at: Option<Instant>,
    limiter: Limiter,
    auth_limiter: Limiter,
    /// The throttling warning is sent once per run of rejected messages.
    throttle_warned: bool,
}

/// Result of handling a message: keep the connection or close it.
enum Flow {
    Continue,
    Close,
}

impl Session {
    fn new(server: Arc<Server>, ip: String, pending: Slot) -> Self {
        Self {
            server,
            ip,
            pending: Some(pending),
            slot: None,
            auth: None,
            ever_authenticated: false,
            expired_at: None,
            limiter: Limiter::messages(),
            auth_limiter: Limiter::auth(),
            throttle_warned: false,
        }
    }

    /// Session loop. Everything runs on this single task: while a message is
    /// being handled (e.g. `send logs`), events are not forwarded.
    async fn run(mut self, mut socket: WebSocket) {
        // Subscribed right away; events received before authentication are
        // dropped by `authorized`.
        let mut events_rx = self.server.events().subscribe();
        let mut revocations = events::subscribe_revocations();
        // Token expiry is checked every 10 seconds.
        let mut tick = tokio::time::interval(Duration::from_secs(10));
        let auth_deadline = tokio::time::sleep(AUTH_TIMEOUT);
        tokio::pin!(auth_deadline);
        let ctx = self.server.context().clone();

        loop {
            tokio::select! {
                msg = socket.recv() => {
                    let flow = match msg {
                        Some(Ok(Message::Text(text))) => self.on_message(&mut socket, text.as_str()).await,
                        Some(Ok(Message::Close(_))) | None | Some(Err(_)) => Flow::Close,
                        Some(Ok(_)) => Flow::Continue,
                    };
                    if matches!(flow, Flow::Close) { break; }
                }
                ev = events_rx.recv() => match ev {
                    Ok(e) => {
                        if self.authorized(&e) && send(&mut socket, e.to_ws_message()).await.is_err() {
                            break;
                        }
                        if matches!(e, Event::Deleted) { break; }
                    }
                    Err(RecvError::Lagged(n)) => tracing::debug!(server = %self.server.uuid(), skipped = n, "websocket client lagging behind, skipped events"),
                    Err(RecvError::Closed) => break,
                },
                // The sender is static, so `Closed` never happens.
                rv = revocations.recv() => {
                    let revoked = match rv {
                        Ok(r) => self
                            .auth
                            .as_ref()
                            .is_some_and(|a| r.matches(&a.user, self.server.uuid(), a.jti.as_deref())),
                        // More than 64 revocations queued up and some were skipped: one of them
                        // may have targeted this session, so check what they leave behind.
                        Err(_) => self.revoked_meanwhile(),
                    };
                    if revoked {
                        let _ = send(&mut socket, msg("jwt error", &["permissions revoked"])).await;
                        break;
                    }
                }
                _ = tick.tick() => {
                    if self.check_expiry(&mut socket).await.is_err() { break; }
                    if self.auth.is_none() && self.expired_at.is_some_and(|t| t.elapsed() >= AUTH_TIMEOUT) {
                        let _ = send(&mut socket, msg("jwt error", &["authentication timeout"])).await;
                        break;
                    }
                }
                _ = &mut auth_deadline, if !self.ever_authenticated => {
                    let _ = send(&mut socket, msg("jwt error", &["authentication timeout"])).await;
                    break;
                }
                // Cancelled when the server is removed from the node.
                _ = ctx.cancelled() => break,
            }
        }
        let _ = socket.send(Message::Close(None)).await;
    }

    /// Whether the event may be forwarded: nothing before authentication (or
    /// after expiry), then according to the event scope.
    fn authorized(&self, e: &Event) -> bool {
        let Some(a) = &self.auth else { return false };
        match e.scope() {
            EventScope::Everyone => true,
            EventScope::Install => a.can(PERM_INSTALL),
            EventScope::Transfer => a.can(PERM_TRANSFER),
            EventScope::Backups => a.can(PERM_BACKUPS),
        }
    }

    /// Whether the current authentication would be refused now. Used when revocation events
    /// were missed: user and `ws/deny` revocations are recorded in denylists, and a suspended
    /// server no longer accepts sessions (deleted servers close sessions through their bus).
    fn revoked_meanwhile(&self) -> bool {
        let Some(a) = &self.auth else { return false };
        self.server.is_suspended()
            || a.jti.as_deref().is_some_and(|j| self.server.is_jti_denied(j, a.iat))
            || events::token_denied(self.server.uuid(), &a.user, a.iat)
    }

    /// Sends `token expiring` once when 60 seconds or less remain, and
    /// `token expired` when `exp` passes (no leeway here, unlike `jwt::decode`).
    /// An expired session stays open but unauthenticated for `AUTH_TIMEOUT`,
    /// waiting for a new `auth`. Only send errors are returned, and they close
    /// the session.
    async fn check_expiry(&mut self, socket: &mut WebSocket) -> Result<(), axum::Error> {
        let now = chrono::Utc::now().timestamp();
        let Some(a) = self.auth.as_mut() else { return Ok(()) };
        let Some(exp) = a.exp else { return Ok(()) };
        if now >= exp {
            self.auth = None;
            self.expired_at = Some(Instant::now());
            return send(socket, msg("token expired", &[])).await;
        }
        if exp - now <= 60 && !a.expiring_sent {
            a.expiring_sent = true;
            return send(socket, msg("token expiring", &[])).await;
        }
        Ok(())
    }

    /// Sends a `daemon error`. Messages not marked `user_visible` are only
    /// shown to holders of `admin.websocket.errors`; others get
    /// `GENERIC_ERROR`.
    async fn error(&self, socket: &mut WebSocket, message: &str, user_visible: bool) {
        let show = user_visible || self.auth.as_ref().map(|a| a.can(PERM_ERRORS)).unwrap_or(false);
        let _ = send(socket, msg("daemon error", &[if show { message } else { GENERIC_ERROR }])).await;
    }

    /// Handles one client message. Malformed or unknown messages, and actions
    /// the token does not permit, are silently ignored.
    async fn on_message(&mut self, socket: &mut WebSocket, text: &str) -> Flow {
        let Ok(m) = serde_json::from_str::<Incoming>(text) else {
            return Flow::Continue;
        };
        let arg = |i: usize| -> String {
            match m.args.get(i) {
                Some(serde_json::Value::String(s)) => s.clone(),
                Some(v) => v.to_string(),
                None => String::new(),
            }
        };
        // `auth` has its own bucket, so renewing an expiring token always gets through.
        if m.event == "auth" && !self.auth_limiter.allow() {
            self.error(socket, "Too many authentication attempts, slow down.", true).await;
            return Flow::Continue;
        }
        if m.event != "auth" && !self.limiter.allow() {
            if !self.throttle_warned {
                self.throttle_warned = true;
                self.error(socket, "Too many messages sent to the websocket, slow down.", true).await;
            }
            return Flow::Continue;
        }
        self.throttle_warned = false;

        if m.event == "auth" {
            return self.authenticate(socket, &arg(0)).await;
        }
        let Some(auth) = self.auth.as_ref() else {
            let _ = send(socket, msg("jwt error", &["authentication required"])).await;
            return Flow::Continue;
        };
        let user = auth.user.clone();

        // `send logs` and `send stats` only require an authenticated session
        // (`websocket.connect`).
        match m.event.as_str() {
            "send logs" => {
                let count = config::get().system.websocket_log_count.max(1);
                if let Ok(lines) = docker::container_logs(self.server.uuid(), count).await {
                    for line in lines {
                        if send(socket, Event::ConsoleOutput(line.into()).to_ws_message()).await.is_err() {
                            return Flow::Close;
                        }
                    }
                }
            }
            "send stats" => {
                if let Ok(json) = serde_json::to_string(&self.server.resources()) {
                    let _ = send(socket, Event::Stats(json.into()).to_ws_message()).await;
                }
            }
            "send command" => {
                // Ignored without `control.console` or while the server is not
                // running; only a failed write to the console is reported.
                if !auth.can(PERM_CONSOLE) {
                    return Flow::Continue;
                }
                let command = arg(0);
                if command.is_empty() || !self.server.state().is_active() {
                    return Flow::Continue;
                }
                if let Err(e) = self.server.send_command(&command).await {
                    self.error(socket, &e.to_string(), true).await;
                    return Flow::Continue;
                }
                activity::record(
                    Activity::new(self.server.uuid(), "server:console.command")
                        .user(Some(user))
                        .ip(self.ip.clone())
                        .metadata(serde_json::json!({ "command": command })),
                );
            }
            "set state" => {
                // As in the Panel, `kill` is covered by `control.stop`.
                let (action, perm) = match arg(0).as_str() {
                    "start" => (PowerAction::Start, PERM_START),
                    "stop" => (PowerAction::Stop, PERM_STOP),
                    "restart" => (PowerAction::Restart, PERM_RESTART),
                    "kill" => (PowerAction::Kill, PERM_STOP),
                    _ => return Flow::Continue,
                };
                if !auth.can(perm) {
                    return Flow::Continue;
                }
                // Recorded when requested, whether or not the action succeeds.
                activity::record(
                    Activity::new(self.server.uuid(), format!("server:power.{}", action.as_str()))
                        .user(Some(user))
                        .ip(self.ip.clone()),
                );
                let res = match action {
                    // Start/restart can take minutes (image pull...): run them in
                    // the background and report failures through the console.
                    PowerAction::Start | PowerAction::Restart => {
                        if let Some(reason) = self.server.busy_reason() {
                            Err(PowerError::Busy(reason))
                        } else if self.server.is_suspended() {
                            Err(PowerError::Suspended)
                        } else {
                            let s = self.server.clone();
                            tokio::spawn(async move {
                                if let Err(e) = s.handle_power_action(action, None).await {
                                    s.events().daemon_message(e.to_string());
                                }
                            });
                            Ok(())
                        }
                    }
                    // Stop and kill only signal the process and do not wait for
                    // it to exit, so they run inline. `None`: fail at once if
                    // another power action is in progress.
                    _ => self.server.handle_power_action(action, None).await,
                };
                if let Err(e) = res {
                    let visible = !matches!(e, PowerError::Other(_));
                    self.error(socket, &e.to_string(), visible).await;
                }
            }
            _ => {}
        }
        Flow::Continue
    }

    /// Handles `auth`, both the first one and token renewals. A token that does
    /// not decode only closes a session that never authenticated; a valid token
    /// that is not allowed here (other server, missing `websocket.connect` or
    /// scope, revoked) always closes it. The first success trades the pending
    /// slot for a server slot and sends the current status.
    async fn authenticate(&mut self, socket: &mut WebSocket, token: &str) -> Flow {
        let secret = config::get().token.clone();
        let decoded = jwt::decode::<WebsocketClaims>(token, secret.as_bytes());
        let (reg, claims) = match decoded {
            Ok(v) => v,
            Err(e) => {
                let _ = send(socket, msg("jwt error", &[&e.to_string()])).await;
                return if self.ever_authenticated { Flow::Continue } else { Flow::Close };
            }
        };
        let auth = Auth {
            user: claims.user_uuid,
            permissions: claims.permissions,
            exp: reg.exp,
            jti: reg.jti,
            iat: reg.iat,
            expiring_sent: false,
        };
        let valid_scope = crate::router::download::has_scope(&claims.scope, "websocket");
        // Revoked by identifier (`ws/deny`), issued to a user deauthorized
        // since, or issued before the daemon booted (revocations are lost on
        // restart).
        let denied = auth.jti.as_deref().is_some_and(|j| self.server.is_jti_denied(j, reg.iat))
            || events::token_denied(self.server.uuid(), &auth.user, reg.iat);
        if claims.server_uuid != self.server.uuid() || !auth.can(PERM_CONNECT) || !valid_scope || denied {
            let _ = send(socket, msg("jwt error", &["you do not have permission to connect to this server"])).await;
            return Flow::Close;
        }
        let first = !self.ever_authenticated;
        if first {
            let Some(slot) = SERVER_SLOTS.acquire(self.server.uuid()) else {
                let _ = send(socket, msg("jwt error", &["too many connections to this server"])).await;
                return Flow::Close;
            };
            self.slot = Some(slot);
            self.pending = None;
        }
        self.auth = Some(auth);
        self.ever_authenticated = true;
        self.expired_at = None;
        if send(socket, msg("auth success", &[])).await.is_err() {
            return Flow::Close;
        }
        if first {
            let _ = send(socket, Event::Status(self.server.state()).to_ws_message()).await;
        }
        Flow::Continue
    }
}

fn msg(event: &str, args: &[&str]) -> String {
    serde_json::json!({ "event": event, "args": args }).to_string()
}

async fn send(socket: &mut WebSocket, text: String) -> Result<(), axum::Error> {
    socket.send(Message::Text(text.into())).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn permissions() {
        let a = Auth {
            user: "u".into(),
            permissions: vec!["*".into()],
            exp: None,
            jti: None,
            iat: None,
            expiring_sent: false,
        };
        assert!(a.can(PERM_CONSOLE));
        assert!(!a.can(PERM_ERRORS));
        let a = Auth {
            user: "u".into(),
            permissions: vec!["websocket.connect".into(), "admin.websocket.errors".into()],
            exp: None,
            jti: None,
            iat: None,
            expiring_sent: false,
        };
        assert!(a.can(PERM_ERRORS));
        assert!(!a.can(PERM_START));
    }

    #[test]
    fn slots() {
        static S: Slots = Slots::new(2);
        let a = S.acquire("k").unwrap();
        let _b = S.acquire("k").unwrap();
        assert!(S.acquire("k").is_none());
        assert!(S.acquire("other").is_some());
        drop(a);
        assert!(S.acquire("k").is_some());
    }

    #[test]
    fn limiter() {
        let mut l = Limiter::new(0.0, 2.0);
        assert!(l.allow());
        assert!(l.allow());
        assert!(!l.allow());
    }
}
