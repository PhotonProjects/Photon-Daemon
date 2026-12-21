//! Payloads exchanged with the Panel.

use serde::{Deserialize, Serialize};

/// Raw server definition as returned by the Panel. `settings` and
/// `process_configuration` are decoded later by the server module.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct RawServerData {
    #[serde(default)]
    pub uuid: String,
    #[serde(default)]
    pub settings: serde_json::Value,
    #[serde(default)]
    pub process_configuration: serde_json::Value,
}

/// One page of a paginated Panel listing.
#[derive(Debug, Deserialize)]
pub struct Paginated<T> {
    #[serde(default = "Vec::new")]
    pub data: Vec<T>,
    #[serde(default)]
    pub meta: PaginationMeta,
}

#[derive(Debug, Default, Deserialize)]
pub struct PaginationMeta {
    /// Number of the last page; 0 (missing) is treated as a single page.
    #[serde(default)]
    pub last_page: u32,
}

/// Installation script of a server's egg.
#[derive(Debug, Clone, Deserialize)]
pub struct InstallationScript {
    /// Image of the installer container.
    pub container_image: String,
    /// Interpreter running the script; `ash` (the Alpine shell) when missing.
    #[serde(default = "default_entrypoint")]
    pub entrypoint: String,
    #[serde(default)]
    pub script: String,
}

fn default_entrypoint() -> String {
    "ash".into()
}

/// Body of `POST /api/remote/sftp/auth`.
#[derive(Debug, Clone, Serialize)]
pub struct SftpAuthRequest {
    #[serde(rename = "type")]
    pub kind: SftpAuthType,
    /// Login name as typed by the user; the Panel derives both the user and
    /// the server from it.
    pub username: String,
    /// The password, or for public key authentication the key in
    /// `authorized_keys` format (`ssh-ed25519 AAAA...`, no comment).
    pub password: String,
    /// Client address.
    pub ip: String,
    pub session_id: String,
    /// SSH version string of the client.
    pub client_version: String,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SftpAuthType {
    Password,
    PublicKey,
}

/// Successful SFTP authentication.
#[derive(Debug, Clone, Deserialize)]
pub struct SftpAuthResponse {
    /// UUID of the server the session is bound to.
    pub server: String,
    /// UUID of the user; may be empty.
    #[serde(default)]
    pub user: String,
    /// Panel permission names (`file.read`, `file.create`...).
    #[serde(default)]
    pub permissions: Vec<String>,
}

/// Presigned S3 multipart upload of a backup.
#[derive(Debug, Clone, Deserialize)]
pub struct BackupRemoteUploadResponse {
    /// One presigned `PUT` URL per part, in part order.
    pub parts: Vec<String>,
    /// Size of every part but the last, in bytes.
    pub part_size: u64,
}

/// Completion report of a backup.
#[derive(Debug, Clone, Serialize, Default)]
pub struct BackupRequest {
    /// Hex digest of the archive.
    pub checksum: String,
    /// Digest algorithm (`sha1`).
    pub checksum_type: String,
    /// Size of the archive in bytes.
    pub size: u64,
    pub successful: bool,
    /// Uploaded S3 parts, needed by the Panel to complete the multipart
    /// upload; empty for local backups.
    pub parts: Vec<BackupPart>,
}

#[derive(Debug, Clone, Serialize)]
pub struct BackupPart {
    pub etag: String,
    /// 1-based, as in S3.
    pub part_number: u32,
}

/// Error document of the Panel: `{"errors": [{"code": ..., "detail": ...}]}`.
#[derive(Debug, Deserialize)]
pub(super) struct PanelErrors {
    #[serde(default)]
    pub errors: Vec<PanelError>,
}

#[derive(Debug, Deserialize)]
pub(super) struct PanelError {
    #[serde(default)]
    pub code: String,
    #[serde(default)]
    pub detail: String,
}
