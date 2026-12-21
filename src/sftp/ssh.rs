//! SSH connection handler: authentication against the Panel and channel
//! policy (only the `sftp` subsystem is available).

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, OnceLock};

use russh::server::{Auth, ChannelOpenHandle, Msg, PublicKeyOffer, Session, VerifiedPublicKey};
use russh::{Channel, ChannelId, MethodKind, MethodSet, Pty};
use tokio::sync::oneshot;

use super::auth::{Permissions, SessionContext, authorized_key};
use super::handler::SftpHandler;
use super::limits::{Counter, Slot};
use crate::config;
use crate::remote::{self, SftpAuthError, SftpAuthRequest, SftpAuthType};
use crate::server::Manager;

/// Maximum number of session channels a single connection may keep open.
const MAX_CHANNELS: usize = 8;
/// Requests (env, pty...) refused on a channel before the channel is
/// dropped. Requests are queued on the channel until it is read, a client
/// flooding them must not be able to stall the connection.
const MAX_REFUSED_REQUESTS: u32 = 16;
/// Public keys remembered as rejected for a connection, so that offering the
/// same key again does not cost another Panel request. The oldest entry is
/// evicted first.
const MAX_REJECTED_KEYS: usize = 16;
/// Credentials longer than these limits (in bytes) are rejected without
/// asking the Panel. The secret is the password, or the public key in
/// `authorized_keys` format.
const MAX_USERNAME_LEN: usize = 256;
const MAX_SECRET_LEN: usize = 16 * 1024;

/// State shared by every connection.
pub(crate) struct Shared {
    pub manager: Arc<Manager>,
    pub client: remote::Client,
    /// Unauthenticated connections per IP.
    pub authenticating: Arc<Counter<IpAddr>>,
    /// Authenticated sessions per user, keyed by Panel user UUID (so sessions
    /// on all servers of the user count together), or by SSH username when
    /// the Panel did not send the UUID.
    pub sessions: Arc<Counter<String>>,
}

/// Identity of an authenticated connection, handed to the connection task so
/// that it can watch revocations.
#[derive(Debug, Clone)]
pub(crate) struct Identity {
    /// Panel user UUID (empty if the Panel did not send it).
    pub user: String,
    /// Server UUID.
    pub server: String,
}

/// A session channel opened by the client.
struct OpenChannel {
    /// `None` once handed to the SFTP subsystem (or dropped).
    channel: Option<Channel<Msg>>,
    /// Requests refused on this channel so far (see [`MAX_REFUSED_REQUESTS`]).
    refused: u32,
}

/// SSH handler of one connection. russh calls it from the connection task,
/// one event at a time, so its state needs no locking.
pub(crate) struct SshHandler {
    shared: Arc<Shared>,
    ip: IpAddr,
    /// Random identifier of the connection, sent to the Panel with every
    /// authentication request.
    session_id: String,
    /// Client identification string captured by the stream wrapper of the
    /// `server` module; empty if it could not be read.
    client_version: Arc<OnceLock<String>>,
    /// Held while the connection is not authenticated.
    authenticating: Option<Slot<IpAddr>>,
    /// Held while the session is authenticated.
    session_slot: Option<Slot<String>>,
    /// Set once the Panel accepted the credentials. It never changes
    /// afterwards: further authentication attempts are rejected.
    context: Option<Arc<SessionContext>>,
    /// Consumed by `auth_succeeded`.
    identity_tx: Option<oneshot::Sender<Identity>>,
    /// `(username, key)` pairs already rejected on this connection.
    rejected_keys: Vec<(String, String)>,
    channels: HashMap<ChannelId, OpenChannel>,
}

impl SshHandler {
    pub fn new(
        shared: Arc<Shared>,
        ip: IpAddr,
        authenticating: Slot<IpAddr>,
        client_version: Arc<OnceLock<String>>,
        identity_tx: oneshot::Sender<Identity>,
    ) -> Self {
        Self {
            shared,
            ip,
            session_id: uuid::Uuid::new_v4().simple().to_string(),
            client_version,
            authenticating: Some(authenticating),
            session_slot: None,
            context: None,
            identity_tx: Some(identity_tx),
            rejected_keys: Vec::new(),
            channels: HashMap::new(),
        }
    }

    fn methods() -> MethodSet {
        MethodSet::from(&[MethodKind::PublicKey, MethodKind::Password][..])
    }

    /// Rejection that keeps every method available (russh drops the method
    /// that failed otherwise, preventing a retry on the same connection).
    fn reject() -> Auth {
        Auth::Reject { proceed_with_methods: Some(Self::methods()), partial_success: false }
    }

    fn key_rejected(&self, user: &str, key: &str) -> bool {
        self.rejected_keys.iter().any(|(u, k)| u == user && k == key)
    }

    fn remember_rejected_key(&mut self, user: &str, key: String) {
        if self.rejected_keys.len() >= MAX_REJECTED_KEYS {
            self.rejected_keys.remove(0);
        }
        self.rejected_keys.push((user.to_string(), key));
    }

    /// Validates credentials with the Panel and prepares the session.
    ///
    /// Every failure (bad credentials, Panel rate limit or outage, unknown or
    /// suspended server, session limit) gives the client the same rejection;
    /// the reason is only logged.
    async fn authenticate(&mut self, kind: SftpAuthType, user: &str, secret: String) -> Auth {
        let method = match kind {
            SftpAuthType::Password => "password",
            SftpAuthType::PublicKey => "publickey",
        };
        // Already authenticated: a second login could switch to another
        // server or user on the same connection.
        if self.context.is_some() {
            return Self::reject();
        }
        if user.is_empty() || user.len() > MAX_USERNAME_LEN || secret.is_empty() || secret.len() > MAX_SECRET_LEN {
            tracing::debug!(user, ip = %self.ip, method, "sftp authentication rejected: malformed credentials");
            return Self::reject();
        }
        let request = SftpAuthRequest {
            kind,
            username: user.to_string(),
            password: secret,
            ip: self.ip.to_string(),
            session_id: self.session_id.clone(),
            client_version: self.client_version.get().cloned().unwrap_or_default(),
        };
        let response = match self.shared.client.validate_sftp_credentials(&request).await {
            Ok(r) => r,
            Err(SftpAuthError::InvalidCredentials) => {
                tracing::debug!(user, ip = %self.ip, method, "sftp authentication failed: invalid credentials");
                return Self::reject();
            }
            Err(SftpAuthError::RateLimited) => {
                tracing::warn!(user, ip = %self.ip, method, "sftp authentication failed: rate limited by the panel");
                return Self::reject();
            }
            Err(SftpAuthError::Remote(e)) => {
                tracing::warn!(user, ip = %self.ip, method, error = %e, "unable to validate sftp credentials with the panel");
                return Self::reject();
            }
        };

        let Some(server) = self.shared.manager.get(&response.server) else {
            tracing::warn!(user, ip = %self.ip, server = %response.server, "sftp login refused: server does not exist on this node");
            return Self::reject();
        };
        if server.is_suspended() {
            tracing::info!(user, ip = %self.ip, server = %response.server, "sftp login refused: server is suspended");
            return Self::reject();
        }
        let user_key = if response.user.is_empty() { user.to_string() } else { response.user.clone() };
        let max = config::get().system.sftp.max_connections_per_user;
        // The slot is taken before accepting, so concurrent logins of the same
        // user cannot both pass the limit.
        let Some(slot) = self.shared.sessions.acquire(user_key, max) else {
            tracing::warn!(user, ip = %self.ip, server = %response.server, max, "sftp login refused: too many concurrent sessions for this user");
            return Self::reject();
        };

        tracing::info!(user, ip = %self.ip, server = %response.server, method, "sftp login");
        self.session_slot = Some(slot);
        self.context = Some(Arc::new(SessionContext {
            server,
            user_uuid: response.user,
            username: user.to_string(),
            ip: self.ip.to_string(),
            permissions: Permissions::from_panel(&response.permissions),
        }));
        Auth::Accept
    }

    /// Refuses a channel request and, after too many of them, drops the
    /// channel so that further requests do not pile up.
    fn refuse(&mut self, channel: ChannelId, session: &mut Session, what: &str) -> Result<(), russh::Error> {
        tracing::debug!(ip = %self.ip, request = what, "refused sftp channel request");
        session.channel_failure(channel)?;
        self.count_refusal(channel);
        Ok(())
    }

    /// Counts a refused request; past `MAX_REFUSED_REQUESTS` the channel is
    /// dropped, so that queued requests no longer pile up in it.
    fn count_refusal(&mut self, channel: ChannelId) {
        if let Some(c) = self.channels.get_mut(&channel) {
            c.refused += 1;
            if c.refused > MAX_REFUSED_REQUESTS {
                c.channel = None;
            }
        }
    }

    /// Data on a session channel that did not start the SFTP subsystem has no
    /// reader: russh would queue it in the channel until its buffer is full and
    /// then block the whole connection. Such a channel is dropped and closed.
    fn drop_unread_channel(&mut self, channel: ChannelId, session: &mut Session) -> Result<(), russh::Error> {
        if let Some(c) = self.channels.get_mut(&channel)
            && c.channel.take().is_some()
        {
            tracing::debug!(ip = %self.ip, "data on a session channel without subsystem, closing it");
            session.close(channel)?;
        }
        Ok(())
    }
}

impl russh::server::Handler for SshHandler {
    type Error = russh::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        Ok(self.authenticate(SftpAuthType::Password, user, password.to_string()).await)
    }

    async fn auth_publickey_offered(&mut self, user: &str, offer: PublicKeyOffer<'_>) -> Result<Auth, Self::Error> {
        // Ownership of the key is not proven yet: accept tentatively (the
        // Panel is only asked once the signature has been verified), unless
        // this key was already refused on this connection.
        let Some(key) = authorized_key(offer.public_key) else { return Ok(Self::reject()) };
        if self.context.is_some() || self.key_rejected(user, &key) {
            return Ok(Self::reject());
        }
        Ok(Auth::Accept)
    }

    async fn auth_publickey(&mut self, user: &str, key: VerifiedPublicKey<'_>) -> Result<Auth, Self::Error> {
        let Some(key) = authorized_key(key.public_key) else { return Ok(Self::reject()) };
        if self.key_rejected(user, &key) {
            return Ok(Self::reject());
        }
        let auth = self.authenticate(SftpAuthType::PublicKey, user, key.clone()).await;
        // Any failure is remembered, a Panel outage included: the key is not
        // retried on this connection.
        if auth != Auth::Accept {
            self.remember_rejected_key(user, key);
        }
        Ok(auth)
    }

    async fn auth_succeeded(&mut self, _session: &mut Session) -> Result<(), Self::Error> {
        // The connection is no longer "authenticating": its per IP slot is
        // released, the per user slot taken in `authenticate` now applies.
        self.authenticating = None;
        if let (Some(ctx), Some(tx)) = (&self.context, self.identity_tx.take()) {
            let _ = tx.send(Identity { user: ctx.user_uuid.clone(), server: ctx.server_uuid().to_string() });
        }
        Ok(())
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        // Channels stay in the map until the client closes them, SFTP channels
        // included, so this caps channels open at the same time.
        if self.context.is_none() || self.channels.len() >= MAX_CHANNELS {
            reply.reject(russh::ChannelOpenFailure::ResourceShortage).await;
            return Ok(());
        }
        self.channels.insert(channel.id(), OpenChannel { channel: Some(channel), refused: 0 });
        reply.accept().await;
        Ok(())
    }

    async fn channel_close(&mut self, channel: ChannelId, _session: &mut Session) -> Result<(), Self::Error> {
        self.channels.remove(&channel);
        Ok(())
    }

    async fn channel_eof(&mut self, channel: ChannelId, session: &mut Session) -> Result<(), Self::Error> {
        // Channels running the SFTP subsystem see the EOF on their stream and
        // close themselves once pending replies are sent.
        if let Some(c) = self.channels.get_mut(&channel)
            && c.channel.take().is_some()
        {
            session.close(channel)?;
        }
        Ok(())
    }

    async fn subsystem_request(
        &mut self,
        channel: ChannelId,
        name: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let ctx = match (&self.context, name) {
            (Some(ctx), "sftp") => ctx.clone(),
            _ => return self.refuse(channel, session, "subsystem"),
        };
        // The channel was already handed to a subsystem (or dropped after too
        // many refused requests).
        let Some(ch) = self.channels.get_mut(&channel).and_then(|c| c.channel.take()) else {
            session.channel_failure(channel)?;
            return Ok(());
        };
        session.channel_success(channel)?;
        tracing::debug!(user = %ctx.username, server = %ctx.server_uuid(), ip = %ctx.ip, "sftp subsystem started");
        // `run_with_config` spawns the SFTP loop on its own task and returns at
        // once, so this handler keeps serving the connection. The SFTP handler,
        // with its open files, is dropped when the channel stream ends.
        russh_sftp::server::run_with_config(ch.into_stream(), SftpHandler::new(ctx), SftpHandler::config()).await;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn pty_request(
        &mut self,
        channel: ChannelId,
        _term: &str,
        _col_width: u32,
        _row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        _modes: &[(Pty, u32)],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.refuse(channel, session, "pty")
    }

    async fn x11_request(
        &mut self,
        channel: ChannelId,
        _single_connection: bool,
        _x11_auth_protocol: &str,
        _x11_auth_cookie: &str,
        _x11_screen_number: u32,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.refuse(channel, session, "x11")
    }

    async fn env_request(
        &mut self,
        channel: ChannelId,
        _name: &str,
        _value: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.refuse(channel, session, "env")
    }

    async fn shell_request(&mut self, channel: ChannelId, session: &mut Session) -> Result<(), Self::Error> {
        self.refuse(channel, session, "shell")
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        _data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.refuse(channel, session, "exec")
    }

    async fn window_change_request(
        &mut self,
        channel: ChannelId,
        _col_width: u32,
        _row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.refuse(channel, session, "window-change")
    }

    async fn agent_request(&mut self, channel: ChannelId, _session: &mut Session) -> Result<bool, Self::Error> {
        // russh replies with a failure when `false` is returned.
        self.count_refusal(channel);
        Ok(false)
    }

    async fn signal(
        &mut self,
        channel: ChannelId,
        _signal: russh::Sig,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        // Signals expect no reply: they are ignored, but count towards the
        // refusal limit like other requests.
        self.count_refusal(channel);
        Ok(())
    }

    // Once the SFTP subsystem runs, its data goes to the stream it owns and the
    // map entry no longer holds the channel, so these only act on channels
    // without a subsystem.
    async fn data(&mut self, channel: ChannelId, _data: &[u8], session: &mut Session) -> Result<(), Self::Error> {
        self.drop_unread_channel(channel, session)
    }

    async fn extended_data(
        &mut self,
        channel: ChannelId,
        _code: u32,
        _data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.drop_unread_channel(channel, session)
    }

    // Port forwarding (tcpip-forward, streamlocal-forward, direct-tcpip...)
    // and X11/agent channels are refused by russh's default implementations.
}
