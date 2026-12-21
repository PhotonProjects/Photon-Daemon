//! `photon-daemon config ...`: inspect and edit the configuration file.

use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;

use anyhow::{Context, Result, bail};

use super::{Cli, ConfigCommand};
use crate::config::{self, Config};

fn read_raw(cli: &Cli) -> Result<serde_yaml::Value> {
    let raw =
        std::fs::read_to_string(&cli.config).with_context(|| format!("unable to read {}", cli.config.display()))?;
    serde_yaml::from_str(&raw).with_context(|| format!("unable to parse {}", cli.config.display()))
}

fn write_raw(cli: &Cli, value: &serde_yaml::Value) -> Result<()> {
    let data = serde_yaml::to_string(value)?;
    let tmp = cli.config.with_extension("yml.tmp");
    {
        let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&tmp)?;
        f.write_all(data.as_bytes())?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, &cli.config)?;
    Ok(())
}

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
            let cfg = Config::load(&cli.config)?;
            let v = serde_yaml::to_value(&cfg)?;
            let found = config::yaml_get(&v, key).with_context(|| format!("unknown key {key:?}"))?;
            let masked = if key == "token" { serde_yaml::Value::String(cfg.redacted().token) } else { found.clone() };
            print_value(&masked)?;
        }
        ConfigCommand::Set { key, value } => {
            let mut raw = read_raw(cli)?;
            // Only allow keys that exist in the schema to avoid silent typos.
            let schema = serde_yaml::to_value(Config::default())?;
            if config::yaml_get(&schema, key).is_none() && !key.starts_with("docker.registries.") {
                bail!("unknown configuration key {key:?}");
            }
            config::yaml_set(&mut raw, key, config::parse_scalar(value))?;
            let mut cfg: Config =
                serde_yaml::from_value(raw.clone()).with_context(|| format!("invalid value for {key}"))?;
            cfg.normalize();
            write_raw(cli, &raw)?;
            println!("\x1b[1;32m✔\x1b[0m {key} updated. Restart the daemon to apply the change.");
        }
        ConfigCommand::Validate => {
            let cfg = Config::load(&cli.config)?;
            let warnings = cfg.validate()?;
            for w in &warnings {
                println!("\x1b[1;33m!\x1b[0m {w}");
            }
            if cfg.api.ssl.enabled {
                for f in [&cfg.api.ssl.cert, &cfg.api.ssl.key] {
                    if !std::path::Path::new(f).exists() {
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
            let cfg = Config { uuid: uuid::Uuid::new_v4().to_string(), ..Default::default() };
            cfg.save(&cli.config)?;
            println!("\x1b[1;32m✔\x1b[0m Default configuration written to {}", cli.config.display());
            println!("  Set the Panel URL and the node token with:");
            println!("    photon-daemon config set remote https://panel.example.com");
            println!("    photon-daemon config set token_id <id>");
            println!("    photon-daemon config set token <token>");
        }
        ConfigCommand::Edit => {
            let editor = std::env::var("VISUAL").or_else(|_| std::env::var("EDITOR")).unwrap_or_else(|_| "vi".into());
            let tmp = std::env::temp_dir().join(format!("photon-config-{}.yml", std::process::id()));
            std::fs::copy(&cli.config, &tmp).with_context(|| format!("unable to read {}", cli.config.display()))?;
            loop {
                let status = std::process::Command::new(&editor)
                    .arg(&tmp)
                    .status()
                    .with_context(|| format!("unable to run {editor}"))?;
                if !status.success() {
                    let _ = std::fs::remove_file(&tmp);
                    bail!("editor exited with {status}, configuration left untouched");
                }
                match Config::load(&tmp).and_then(|c| c.validate().map(|_| c)) {
                    Ok(_) => {
                        let data = std::fs::read(&tmp)?;
                        std::fs::write(&cli.config, data)?;
                        let _ = std::fs::remove_file(&tmp);
                        println!("\x1b[1;32m✔\x1b[0m Configuration saved. Restart the daemon to apply the changes.");
                        return Ok(());
                    }
                    Err(e) => {
                        eprintln!("\x1b[1;31merror:\x1b[0m {e:#}");
                        eprint!("Edit again? [Y/n] ");
                        std::io::stderr().flush()?;
                        let mut line = String::new();
                        std::io::stdin().read_line(&mut line)?;
                        if line.trim().eq_ignore_ascii_case("n") {
                            let _ = std::fs::remove_file(&tmp);
                            bail!("configuration left untouched");
                        }
                    }
                }
            }
        }
    }
    Ok(())
}
