//! `photon-daemon config ...`: inspect and edit the configuration file.
//!
//! These commands only touch the file: a running daemon picks the changes up
//! at its next restart.

use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};

use super::{Cli, ConfigCommand};
use crate::config::{self, Config};

/// Reads the file as a generic YAML document, so that `set` keeps the keys
/// as written (unknown keys included) instead of re-serialising a [`Config`]
/// with every default filled in. Comments are still lost on write.
fn read_raw(cli: &Cli) -> Result<serde_yaml::Value> {
    let raw =
        std::fs::read_to_string(&cli.config).with_context(|| format!("unable to read {}", cli.config.display()))?;
    serde_yaml::from_str(&raw).with_context(|| format!("unable to parse {}", cli.config.display()))
}

/// Deserialises a raw document with the normalisation applied when loading.
fn to_config(doc: &serde_yaml::Value) -> Result<Config> {
    let mut cfg: Config = serde_yaml::from_value(doc.clone())?;
    cfg.normalize();
    Ok(cfg)
}

/// Looks up `key` with the secrets masked by `config show`, whether the key
/// is a secret itself or a section containing one.
fn get_value(cfg: &Config, key: &str) -> Result<serde_yaml::Value> {
    let v = serde_yaml::to_value(cfg.redacted())?;
    config::yaml_get(&v, key).cloned().with_context(|| format!("unknown key {key:?}"))
}

/// Returns the content of the file after `config set key value`, with the
/// validation warnings. Fails, so that nothing is written, when the result
/// would not load or validate.
fn set_value(raw: &serde_yaml::Value, key: &str, value: &str) -> Result<(String, Vec<String>)> {
    // Only allow keys that exist in the schema to avoid silent typos.
    // Registries are a map keyed by registry host, so their keys are
    // absent from the default schema.
    let schema = serde_yaml::to_value(Config::default())?;
    if config::yaml_get(&schema, key).is_none() && !key.starts_with("docker.registries.") {
        bail!("unknown configuration key {key:?}");
    }
    let was_valid = to_config(raw).is_ok_and(|c| c.validate().is_ok());
    // The value is parsed as a YAML scalar (`2022` becomes a number, `true` a
    // boolean); deserialising the whole document then checks that it has the
    // expected type.
    let mut doc = raw.clone();
    config::yaml_set(&mut doc, key, config::parse_scalar(value))?;
    let cfg = to_config(&doc).with_context(|| format!("invalid value for {key}"))?;
    // Store the value as the daemon will read it back (no trailing slash on
    // `remote`, zero intervals replaced by their default, ...).
    if let Some(v) = config::yaml_get(&serde_yaml::to_value(&cfg)?, key) {
        config::yaml_set(&mut doc, key, v.clone())?;
    }
    let refused = || format!("{key} not updated, the configuration would be invalid");
    let warnings = match cfg.validate() {
        Ok(w) => w,
        // `config init` writes a file without Panel URL or node token, which
        // are then set one at a time: while the file is incomplete anyway,
        // only malformed values are refused. A working file must stay valid.
        Err(e) if !was_valid => {
            let mut w = cfg.validate_values().with_context(refused)?;
            w.push(format!("the configuration is not complete yet: {e}"));
            w
        }
        Err(e) => return Err(e.context(refused())),
    };
    Ok((serde_yaml::to_string(&doc)?, warnings))
}

/// Copy of the configuration edited by `config edit`, removed along with its
/// directory when dropped.
///
/// The copy holds the node token and the command usually runs as root, so it
/// is not created at a predictable path of the shared temporary directory,
/// where another user could plant a symlink to a file to overwrite. It goes
/// to a new directory with mode `0700`, which also keeps the editor's swap
/// and backup files private.
struct EditCopy {
    dir: PathBuf,
    file: PathBuf,
}

impl EditCopy {
    fn create(parent: &Path, data: &[u8]) -> Result<Self> {
        use std::os::unix::fs::DirBuilderExt;

        // `mkdir` fails when the name exists, symlinks included; the random
        // name keeps other users from taking it in advance.
        let dir = parent.join(format!("photon-config-{}", uuid::Uuid::new_v4().simple()));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&dir)
            .with_context(|| format!("unable to create {}", dir.display()))?;
        let copy = Self { file: dir.join("config.yml"), dir };
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&copy.file)
            .with_context(|| format!("unable to create {}", copy.file.display()))?;
        f.write_all(data)?;
        Ok(copy)
    }
}

impl Drop for EditCopy {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Prints scalars bare (handy in scripts) and containers as YAML.
fn print_value(v: &serde_yaml::Value) -> Result<()> {
    match v {
        serde_yaml::Value::String(s) => println!("{s}"),
        serde_yaml::Value::Number(n) => println!("{n}"),
        serde_yaml::Value::Bool(b) => println!("{b}"),
        serde_yaml::Value::Null => println!("null"),
        other => print!("{}", serde_yaml::to_string(other)?),
    }
    Ok(())
}

pub fn run(cli: &Cli, cmd: &ConfigCommand) -> Result<()> {
    match cmd {
        ConfigCommand::Path => {
            println!("{}", cli.config.display());
        }
        ConfigCommand::Show { reveal, format } => {
            let cfg = Config::load(&cli.config)?;
            let cfg = if *reveal { cfg } else { cfg.redacted() };
            match format.as_str() {
                "json" => println!("{}", serde_json::to_string_pretty(&cfg)?),
                "yaml" | "yml" => print!("{}", serde_yaml::to_string(&cfg)?),
                other => bail!("unknown format {other:?}, use yaml or json"),
            }
        }
        ConfigCommand::Get { key } => {
            // Read through `Config`, so keys absent from the file print their
            // default value.
            let cfg = Config::load(&cli.config)?;
            print_value(&get_value(&cfg, key)?)?;
        }
        ConfigCommand::Set { key, value } => {
            let (data, warnings) = set_value(&read_raw(cli)?, key, value)?;
            config::write_atomic(&cli.config, data.as_bytes())?;
            println!("\x1b[1;32m✔\x1b[0m {key} updated. Restart the daemon to apply the change.");
            for w in &warnings {
                println!("\x1b[1;33m!\x1b[0m {w}");
            }
        }
        ConfigCommand::Validate => {
            let cfg = Config::load(&cli.config)?;
            let warnings = cfg.validate()?;
            for w in &warnings {
                println!("\x1b[1;33m!\x1b[0m {w}");
            }
            // `validate` does not look at the disk: check the TLS files here.
            if cfg.api.ssl.enabled {
                for f in [&cfg.api.ssl.cert, &cfg.api.ssl.key] {
                    if !Path::new(f).exists() {
                        bail!("TLS file {f} does not exist");
                    }
                }
            }
            println!("\x1b[1;32m✔\x1b[0m {} is valid", cli.config.display());
        }
        ConfigCommand::Init { force } => {
            if cli.config.exists() && !force {
                bail!("{} already exists (use --force to overwrite it)", cli.config.display());
            }
            // A random node UUID; `configure` replaces it with the Panel's.
            let cfg = Config { uuid: uuid::Uuid::new_v4().to_string(), ..Default::default() };
            cfg.save(&cli.config)?;
            println!("\x1b[1;32m✔\x1b[0m Default configuration written to {}", cli.config.display());
            println!("  Set the Panel URL and the node token with:");
            println!("    photon-daemon config set remote https://panel.example.com");
            println!("    photon-daemon config set token_id <id>");
            println!("    photon-daemon config set token <token>");
        }
        ConfigCommand::Edit => {
            // The user edits a copy; the real file is only replaced once the
            // copy loads and validates, so a broken edit never reaches the
            // daemon. The copy is saved byte for byte (comments kept).
            let editor = std::env::var("VISUAL").or_else(|_| std::env::var("EDITOR")).unwrap_or_else(|_| "vi".into());
            let original =
                std::fs::read(&cli.config).with_context(|| format!("unable to read {}", cli.config.display()))?;
            let copy = EditCopy::create(&std::env::temp_dir(), &original)?;
            loop {
                let status = std::process::Command::new(&editor)
                    .arg(&copy.file)
                    .status()
                    .with_context(|| format!("unable to run {editor}"))?;
                if !status.success() {
                    bail!("editor exited with {status}, configuration left untouched");
                }
                let checked =
                    std::fs::read_to_string(&copy.file).context("unable to read the edited copy").and_then(|data| {
                        let cfg = Config::parse(&data).context("unable to parse the configuration")?;
                        Ok((cfg.validate()?, data))
                    });
                match checked {
                    Ok((warnings, data)) => {
                        config::write_atomic(&cli.config, data.as_bytes())?;
                        println!("\x1b[1;32m✔\x1b[0m Configuration saved. Restart the daemon to apply the changes.");
                        for w in &warnings {
                            println!("\x1b[1;33m!\x1b[0m {w}");
                        }
                        return Ok(());
                    }
                    Err(e) => {
                        eprintln!("\x1b[1;31merror:\x1b[0m {e:#}");
                        eprint!("Edit again? [Y/n] ");
                        std::io::stderr().flush()?;
                        let mut line = String::new();
                        // End of input counts as "no": without a terminal the
                        // question would otherwise repeat forever.
                        if std::io::stdin().read_line(&mut line)? == 0 || line.trim().eq_ignore_ascii_case("n") {
                            bail!("configuration left untouched");
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn working_file() -> serde_yaml::Value {
        serde_yaml::from_str(&format!("token_id: tid\ntoken: {}\nremote: https://panel.example.com\n", "a".repeat(40)))
            .unwrap()
    }

    #[test]
    fn get_masks_secrets_like_show() {
        let mut cfg = Config { token: "supersecret-token".into(), ..Default::default() };
        cfg.docker.registries.insert(
            "registry".into(),
            config::RegistryConfiguration { username: "user".into(), password: "registry-password".into() },
        );
        for key in ["token", "docker.registries.registry.password", "docker.registries", "docker"] {
            let shown = serde_yaml::to_string(&get_value(&cfg, key).unwrap()).unwrap();
            assert!(!shown.contains("supersecret-token") && !shown.contains("registry-password"), "{key}: {shown}");
        }
        assert_eq!(get_value(&cfg, "docker.registries.registry.username").unwrap().as_str(), Some("user"));
        assert!(get_value(&cfg, "no.such.key").is_err());
    }

    #[test]
    fn set_refuses_invalid_values() {
        let doc = working_file();
        assert!(set_value(&doc, "api.prot", "8080").is_err());
        assert!(set_value(&doc, "api.port", "http").is_err());
        assert!(set_value(&doc, "remote", "ftp://panel.example.com").is_err());
        assert!(set_value(&doc, "api.ssl.enabled", "true").is_err());
        // Accepted while the file is incomplete, but not on a working one.
        let err = set_value(&doc, "token", "''").unwrap_err();
        assert!(format!("{err:#}").contains("token is missing"), "{err:#}");
    }

    #[test]
    fn set_stores_the_normalised_value_only() {
        let (data, warnings) = set_value(&working_file(), "remote", " https://other.example.com/ ").unwrap();
        assert!(warnings.is_empty());
        let saved: serde_yaml::Value = serde_yaml::from_str(&data).unwrap();
        assert_eq!(config::yaml_get(&saved, "remote").unwrap().as_str(), Some("https://other.example.com"));
        // Keys absent from the file are not filled in with their defaults.
        assert!(config::yaml_get(&saved, "api").is_none());
    }

    #[test]
    fn set_fills_an_initial_file_one_key_at_a_time() {
        let doc = serde_yaml::to_value(Config::default()).unwrap();
        assert!(set_value(&doc, "remote", "panel.example.com").is_err());
        let (data, warnings) = set_value(&doc, "remote", "https://panel.example.com").unwrap();
        assert!(warnings.iter().any(|w| w.contains("not complete")));
        let (data, _) = set_value(&serde_yaml::from_str(&data).unwrap(), "token_id", "tid").unwrap();
        let (_, warnings) = set_value(&serde_yaml::from_str(&data).unwrap(), "token", &"a".repeat(40)).unwrap();
        assert!(warnings.is_empty(), "{warnings:?}");
    }

    #[test]
    fn edit_copy_is_private_and_removed() {
        use std::os::unix::fs::PermissionsExt;

        let parent = tempfile::tempdir().unwrap();
        let copy = EditCopy::create(parent.path(), b"token: x\n").unwrap();
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&copy.dir), 0o700);
        assert_eq!(mode(&copy.file), 0o600);
        assert_eq!(std::fs::read(&copy.file).unwrap(), b"token: x\n");
        let dir = copy.dir.clone();
        drop(copy);
        assert!(!dir.exists());
    }
}
