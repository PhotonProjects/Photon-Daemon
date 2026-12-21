//! Permissions granted by the Panel and the context of an authenticated
//! session.

use std::sync::Arc;

use russh::keys::PublicKey;

use crate::server::Server;

/// A file permission handed out by the Panel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Permission {
    /// `file.read`: stat, list directories, realpath, readlink.
    Read,
    /// `file.read-content`: open files for reading.
    ReadContent,
    /// `file.create`: create files, directories and symlinks.
    Create,
    /// `file.update`: write to existing files, setstat, rename.
    Update,
    /// `file.delete`: remove files and directories.
    Delete,
}

impl Permission {
    const fn bit(self) -> u8 {
        match self {
            Permission::Read => 1,
            Permission::ReadContent => 1 << 1,
            Permission::Create => 1 << 2,
            Permission::Update => 1 << 3,
            Permission::Delete => 1 << 4,
        }
    }

    fn from_name(name: &str) -> Option<Self> {
        Some(match name {
            "file.read" => Permission::Read,
            "file.read-content" => Permission::ReadContent,
            "file.create" => Permission::Create,
            "file.update" => Permission::Update,
            "file.delete" => Permission::Delete,
            _ => return None,
        })
    }
}

/// Set of [`Permission`]s, stored as a bit mask.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Permissions(u8);

impl Permissions {
    const ALL: u8 = 0b1_1111;

    /// Parses the permission list returned by the Panel (`*` grants
    /// everything, unknown entries are ignored).
    pub fn from_panel<S: AsRef<str>>(list: &[S]) -> Self {
        let mut bits = 0;
        for p in list {
            let p = p.as_ref().trim();
            if p == "*" {
                return Self(Self::ALL);
            }
            if let Some(p) = Permission::from_name(p) {
                bits |= p.bit();
            }
        }
        Self(bits)
    }

    pub fn has(self, p: Permission) -> bool {
        self.0 & p.bit() != 0
    }
}

/// Everything the SFTP handler needs to know about an authenticated session.
/// Built once at login and shared, read only, by every SFTP channel of the
/// connection.
pub(crate) struct SessionContext {
    /// Server the credentials were validated for, resolved at login.
    pub server: Arc<Server>,
    /// UUID of the Panel user. Empty when the Panel response did not include
    /// it.
    pub user_uuid: String,
    /// SSH username (`user.shortid`).
    pub username: String,
    /// Remote IP address (IPv4-mapped IPv6 addresses are shown as IPv4), as
    /// sent to the Panel and recorded in activity logs.
    pub ip: String,
    /// File permissions granted at login. They are not refreshed: changes made
    /// on the Panel only apply to new sessions, unless the session is revoked.
    pub permissions: Permissions,
}

impl SessionContext {
    pub fn server_uuid(&self) -> &str {
        self.server.uuid()
    }
}

/// Formats a public key the way it appears in `authorized_keys`
/// (`ssh-ed25519 AAAA...`), without comment. This is the form sent to the
/// Panel for public key authentication.
pub(crate) fn authorized_key(key: &PublicKey) -> Option<String> {
    PublicKey::new(key.key_data().clone(), "").to_openssh().ok().map(|s| s.trim().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_panel_permissions() {
        let p = Permissions::from_panel(&["file.read", "file.delete", "control.console", "websocket.connect"]);
        assert!(p.has(Permission::Read));
        assert!(p.has(Permission::Delete));
        assert!(!p.has(Permission::ReadContent));
        assert!(!p.has(Permission::Create));
        assert!(!p.has(Permission::Update));

        let all = Permissions::from_panel(&["control.start", "*"]);
        for perm in
            [Permission::Read, Permission::ReadContent, Permission::Create, Permission::Update, Permission::Delete]
        {
            assert!(all.has(perm));
        }
        assert_eq!(Permissions::from_panel::<&str>(&[]), Permissions::default());
    }

    #[test]
    fn formats_authorized_key() {
        use russh::keys::ssh_key::private::Ed25519Keypair;
        let key = russh::keys::PrivateKey::from(Ed25519Keypair::from_seed(&[3u8; 32]));
        let s = authorized_key(key.public_key()).unwrap();
        assert!(s.starts_with("ssh-ed25519 AAAA"), "{s}");
        assert_eq!(s.split(' ').count(), 2, "{s}");
    }
}
