//! Rewrites the configuration files declared by the egg before each boot.

use std::sync::Arc;

use tokio::io::AsyncReadExt;

use super::Server;
use crate::config;
use crate::filesystem::FsError;
use crate::parser;

/// Configuration files larger than this are not parsed.
const MAX_CONFIG_FILE: u64 = 16 * 1024 * 1024;

impl Server {
    /// Applies every configuration file replacement of the egg. Failures are
    /// logged but never prevent the server from booting.
    pub(super) async fn update_config_files(self: &Arc<Self>) {
        let process = self.process_config();
        if process.configs.is_empty() {
            return;
        }
        let server_json = serde_json::to_value(&*self.config()).unwrap_or_default();
        let config_json = config::get().as_json();
        for file in &process.configs {
            if file.file.trim().is_empty() {
                continue;
            }
            let current = match self.fs.open_read(&file.file).await {
                Ok((mut f, stat)) => {
                    if stat.size > MAX_CONFIG_FILE {
                        tracing::warn!(server = %self.uuid, file = %file.file, "configuration file too large, skipping");
                        continue;
                    }
                    let mut buf = Vec::with_capacity(stat.size as usize);
                    if let Err(e) = f.read_to_end(&mut buf).await {
                        tracing::warn!(server = %self.uuid, file = %file.file, error = %e, "unable to read configuration file");
                        continue;
                    }
                    Some(buf)
                }
                Err(FsError::NotFound) => None,
                Err(e) => {
                    tracing::warn!(server = %self.uuid, file = %file.file, error = %e, "unable to open configuration file");
                    continue;
                }
            };
            let ctx = parser::Context { server: &server_json, config: &config_json };
            let updated = match parser::apply(&file.parser, current.as_deref(), &file.replace, &ctx) {
                Ok(u) => u,
                Err(e) => {
                    tracing::warn!(server = %self.uuid, file = %file.file, parser = %file.parser, error = format!("{e:#}"), "unable to process configuration file");
                    continue;
                }
            };
            if current.as_deref() == Some(updated.as_slice()) {
                continue;
            }
            if let Err(e) = self.fs.write_file_trusted(&file.file, updated.as_slice()).await {
                tracing::warn!(server = %self.uuid, file = %file.file, error = %e, "unable to write configuration file");
            } else {
                tracing::debug!(server = %self.uuid, file = %file.file, "updated configuration file");
            }
        }
    }
}
