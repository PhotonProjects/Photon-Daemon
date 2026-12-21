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

#[derive(Debug, Deserialize)]
pub struct Paginated<T> {
    #[serde(default = "Vec::new")]
    pub data: Vec<T>,
    #[serde(default)]
    pub meta: PaginationMeta,
}

#[derive(Debug, Default, Deserialize)]
pub struct PaginationMeta {
    #[serde(default)]
    pub last_page: u32,
}

#[derive(Debug, Clone, Deserialize)]
pub struct InstallationScript {
    pub container_image: String,
    #[serde(default = "default_entrypoint")]
    pub entrypoint: String,
    #[serde(default)]
    pub script: String,
}

fn default_entrypoint() -> String {
    "ash".into()
}

#[derive(Debug, Clone, Serialize)]
pub struct SftpAuthRequest {
    #[serde(rename = "type")]
    pub kind: SftpAuthType,
    pub username: String,
    pub password: String,
    pub ip: String,
    pub session_id: String,
    pub client_version: String,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SftpAuthType {
    Password,
    PublicKey,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SftpAuthResponse {
    pub server: String,
    #[serde(default)]
    pub user: String,
    #[serde(default)]
    pub permissions: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct BackupRemoteUploadResponse {
    pub parts: Vec<String>,
    pub part_size: u64,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct BackupRequest {
    pub checksum: String,
    pub checksum_type: String,
    pub size: u64,
    pub successful: bool,
    pub parts: Vec<BackupPart>,
}

#[derive(Debug, Clone, Serialize)]
pub struct BackupPart {
    pub etag: String,
    pub part_number: u32,
}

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
