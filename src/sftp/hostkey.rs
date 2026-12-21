//! Persistent SSH host key (`<root_directory>/.sftp/id_ed25519`).

use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;

use anyhow::{Context, Result};
use russh::keys::ssh_key::LineEnding;
use russh::keys::ssh_key::private::Ed25519Keypair;
use russh::keys::{HashAlg, PrivateKey};

/// Loads the OpenSSH formatted host key at `path`, generating a new Ed25519
/// key (directory `0700`, file `0600`) when it does not exist yet.
pub(crate) fn load_or_generate(path: &Path) -> Result<PrivateKey> {
    match fs::read_to_string(path) {
        Ok(pem) => {
            let key = PrivateKey::from_openssh(pem.trim())
                .with_context(|| format!("invalid sftp host key {}", path.display()))?;
            restrict_permissions(path);
            return Ok(key);
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e).with_context(|| format!("unable to read sftp host key {}", path.display())),
    }

    let dir = path.parent().context("invalid sftp host key path")?;
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .with_context(|| format!("unable to create {}", dir.display()))?;
    // The directory may already exist with looser permissions.
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
        .with_context(|| format!("unable to set permissions of {}", dir.display()))?;

    let key = generate()?;
    let pem = key.to_openssh(LineEnding::LF).context("unable to encode sftp host key")?;

    // Write to a temporary file then rename so a crash never leaves a
    // truncated key behind. A leftover from an earlier crash is removed first
    // because `create_new` refuses to open an existing file.
    let tmp = path.with_extension("tmp");
    let _ = fs::remove_file(&tmp);
    let write = || -> std::io::Result<()> {
        let mut f = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp)?;
        f.write_all(pem.as_bytes())?;
        f.sync_all()?;
        fs::rename(&tmp, path)
    };
    if let Err(e) = write() {
        let _ = fs::remove_file(&tmp);
        return Err(e).with_context(|| format!("unable to write sftp host key {}", path.display()));
    }
    tracing::info!(
        path = %path.display(),
        fingerprint = %key.public_key().fingerprint(HashAlg::Sha256),
        "generated a new sftp host key"
    );
    Ok(key)
}

/// Generates a new Ed25519 key from 32 bytes of the kernel CSPRNG.
fn generate() -> Result<PrivateKey> {
    let mut seed = [0u8; 32];
    fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut seed))
        .context("unable to read random bytes for the sftp host key")?;
    let key = PrivateKey::from(Ed25519Keypair::from_seed(&seed));
    // Clears the local copy of the seed; the key itself stays in memory for
    // as long as the server runs.
    seed.fill(0);
    Ok(key)
}

/// Resets an existing key file to `0600` when group or others have any
/// access to it. Failures are only logged: the key remains usable.
fn restrict_permissions(path: &Path) {
    let Ok(meta) = fs::metadata(path) else { return };
    let mode = meta.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        tracing::warn!(path = %path.display(), mode = format!("{mode:o}"), "sftp host key is readable by other users, fixing permissions");
        if let Err(e) = fs::set_permissions(path, fs::Permissions::from_mode(0o600)) {
            tracing::warn!(path = %path.display(), error = %e, "unable to fix sftp host key permissions");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_then_reloads() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("root/.sftp/id_ed25519");
        let a = load_or_generate(&path).unwrap();
        assert_eq!(a.algorithm(), russh::keys::Algorithm::Ed25519);
        assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(fs::metadata(path.parent().unwrap()).unwrap().permissions().mode() & 0o777, 0o700);
        assert!(fs::read_to_string(&path).unwrap().starts_with("-----BEGIN OPENSSH PRIVATE KEY-----"));
        let b = load_or_generate(&path).unwrap();
        assert_eq!(a.public_key(), b.public_key());
        // Loose permissions are tightened.
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        load_or_generate(&path).unwrap();
        assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
    }
}
