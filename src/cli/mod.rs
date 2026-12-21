//! Command line interface.
//!
//! `///` comments on the clap types below are the `--help` text shown to
//! users; maintainer notes use `//`. Every subcommand except `run` is a short
//! lived helper that does not start the daemon.

mod config_cmd;
mod configure;
pub(crate) mod diagnostics;
mod logs;
mod run;
mod status;

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand};

use crate::config::DEFAULT_CONFIG_PATH;

#[derive(Parser, Debug)]
#[command(
    name = "photon-daemon",
    version,
    about = "Photon Daemon - high performance game server daemon for Photon Panel",
    long_about = "Photon Daemon manages game server containers on this node, exposes the HTTP/WebSocket API used by Photon Panel and runs the embedded SFTP server.\n\nRun without a subcommand to start the daemon.",
    propagate_version = true
)]
pub struct Cli {
    /// Path of the configuration file.
    #[arg(short = 'c', long, global = true, env = "PHOTON_CONFIG", default_value = DEFAULT_CONFIG_PATH)]
    pub config: PathBuf,

    /// Enables debug logging.
    #[arg(short = 'd', long, global = true, env = "PHOTON_DEBUG")]
    pub debug: bool,

    /// Accepts invalid TLS certificates when talking to the Panel (unsafe).
    #[arg(long, global = true)]
    pub ignore_certificate_errors: bool,

    // The TLS options below are not `global`: clap only accepts them before
    // the subcommand (`photon-daemon --auto-tls run`, not `run --auto-tls`)
    // or through their environment variables.
    /// Obtains and renews a TLS certificate for the API automatically (ACME
    /// HTTP-01 challenge, port 80 must be reachable). Requires --tls-hostname.
    #[arg(long, env = "PHOTON_AUTO_TLS")]
    pub auto_tls: bool,

    /// Public hostname of this node, used with --auto-tls.
    #[arg(long, env = "PHOTON_TLS_HOSTNAME", value_name = "HOSTNAME")]
    pub tls_hostname: Option<String>,

    /// Contact e-mail registered with the ACME account (optional).
    #[arg(long, env = "PHOTON_ACME_EMAIL", value_name = "EMAIL")]
    pub acme_email: Option<String>,

    /// ACME directory URL (defaults to Let's Encrypt production).
    #[arg(long, env = "PHOTON_ACME_DIRECTORY", default_value = crate::acme::LETS_ENCRYPT, hide_default_value = true)]
    pub acme_directory: String,

    // Hidden options used by the end-to-end tests (ACME against Pebble).
    /// Additional root certificate trusted for the ACME server (testing).
    #[arg(long, hide = true)]
    pub acme_ca_root: Option<PathBuf>,

    /// Port of the HTTP-01 challenge listener (testing).
    #[arg(long, hide = true, default_value_t = 80)]
    pub acme_http_port: u16,

    #[command(subcommand)]
    pub command: Option<Command>,
}

#[derive(Subcommand, Debug)]
pub enum Command {
    /// Starts the daemon (default when no subcommand is given).
    Run,
    /// Fetches the node configuration from the Panel and writes it to disk.
    Configure(ConfigureArgs),
    /// Collects diagnostic information about this node.
    Diagnostics(DiagnosticsArgs),
    /// Shows the daemon logs or the installation log of a server.
    Logs(LogsArgs),
    /// Inspects or edits the configuration file.
    #[command(subcommand)]
    Config(ConfigCommand),
    /// Shows the status of the running daemon and of its servers.
    Status(StatusArgs),
    /// Prints version information.
    Version,
}

#[derive(Args, Debug)]
pub struct ConfigureArgs {
    /// Base URL of the Panel (e.g. https://panel.example.com).
    #[arg(short = 'p', long)]
    pub panel_url: Option<String>,
    /// Application API key with read access to nodes.
    #[arg(short = 't', long)]
    pub token: Option<String>,
    /// Identifier of the node on the Panel.
    #[arg(short = 'n', long)]
    pub node: Option<String>,
    /// Overwrites an existing configuration file without asking.
    #[arg(long)]
    pub r#override: bool,
    /// Accepts invalid TLS certificates for this request.
    #[arg(long)]
    pub allow_insecure: bool,
}

#[derive(Args, Debug)]
pub struct DiagnosticsArgs {
    /// Includes the Panel URL and API endpoints in the report.
    #[arg(long)]
    pub include_endpoints: bool,
    /// Leaves the latest daemon log lines out of the report.
    #[arg(long)]
    pub no_logs: bool,
    /// Number of log lines to include.
    #[arg(long, default_value_t = 200)]
    pub log_lines: usize,
    /// Uploads the report to a pastebin (hastebin compatible) and prints the URL.
    #[arg(long)]
    pub upload: bool,
    /// Pastebin used with --upload.
    #[arg(long, default_value = "https://hastebin.com")]
    pub paste_url: String,
    /// Writes the report to a file instead of stdout.
    #[arg(short = 'o', long)]
    pub output: Option<PathBuf>,
}

#[derive(Args, Debug)]
pub struct LogsArgs {
    /// Number of lines to show.
    #[arg(short = 'n', long, default_value_t = 100)]
    pub lines: usize,
    /// Keeps the file open and prints new lines as they are written.
    #[arg(short = 'f', long)]
    pub follow: bool,
    /// Shows the installation log of a server instead of the daemon log.
    #[arg(long, value_name = "SERVER_UUID")]
    pub install: Option<String>,
    /// Only shows lines of this level or above (debug, info, warn, error).
    #[arg(short = 'l', long)]
    pub level: Option<String>,
    /// Only shows lines containing this text.
    #[arg(short = 'g', long)]
    pub grep: Option<String>,
}

#[derive(Subcommand, Debug)]
pub enum ConfigCommand {
    /// Prints the configuration (secrets are masked unless --reveal).
    Show {
        #[arg(long)]
        reveal: bool,
        /// Output format: yaml or json.
        #[arg(long, default_value = "yaml")]
        format: String,
    },
    /// Prints the value of a key (dotted path, e.g. api.port).
    Get { key: String },
    /// Sets the value of a key (dotted path, e.g. system.sftp.bind_port 2022).
    Set { key: String, value: String },
    /// Validates the configuration file.
    Validate,
    /// Prints the path of the configuration file.
    Path,
    /// Writes a configuration file with default values.
    Init {
        #[arg(long)]
        force: bool,
    },
    /// Opens the configuration in $EDITOR and validates it afterwards.
    Edit,
}

#[derive(Args, Debug)]
pub struct StatusArgs {
    /// Prints raw JSON.
    #[arg(long)]
    pub json: bool,
}

/// Parses the command line and runs the selected command. Errors are printed
/// with their whole context chain and turn into a failure exit code.
pub fn main() -> ExitCode {
    let cli = Cli::parse();
    // Process wide setup shared by every command, done before any of them can
    // open a TLS connection or read the configuration path.
    crate::utils::init_crypto();
    crate::remote::set_insecure(cli.ignore_certificate_errors);
    crate::config::set_path(cli.config.clone());

    let result = match &cli.command {
        None | Some(Command::Run) => run::run(&cli),
        Some(Command::Configure(a)) => configure::run(&cli, a),
        Some(Command::Diagnostics(a)) => diagnostics::run(&cli, a),
        Some(Command::Logs(a)) => logs::run(&cli, a),
        Some(Command::Config(c)) => config_cmd::run(&cli, c),
        Some(Command::Status(a)) => status::run(&cli, a),
        Some(Command::Version) => {
            crate::banner::print(crate::VERSION);
            println!("Photon Daemon v{}", crate::VERSION);
            println!("  rust target: {}-{}", std::env::consts::ARCH, std::env::consts::OS);
            println!("  license:     AGPL-3.0-or-later");
            Ok(())
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("\x1b[1;31merror:\x1b[0m {e:#}");
            ExitCode::FAILURE
        }
    }
}

/// Builds a small current thread runtime for helper commands. Only `run`
/// needs the multi-threaded runtime of the daemon.
pub(crate) fn block_on<F: std::future::Future>(f: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("unable to build tokio runtime")
        .block_on(f)
}
