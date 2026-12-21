//! Logging setup: a compact, colourised console format plus a plain text log
//! file (`<log_directory>/daemon.log`) written from a background thread so that
//! logging never blocks the async runtime.

use std::fmt::{self, Write as _};
use std::io::IsTerminal;
use std::path::Path;

use tracing::field::{Field, Visit};
use tracing::{Event, Level, Subscriber};
use tracing_subscriber::fmt::format::Writer;
use tracing_subscriber::fmt::{FmtContext, FormatEvent, FormatFields, FormattedFields};
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::registry::LookupSpan;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::{EnvFilter, Layer};

/// Keeps the background log writer alive. Dropping it flushes pending lines.
pub struct LogGuard {
    _file: Option<tracing_appender::non_blocking::WorkerGuard>,
}

// ANSI styles of the console output, only used when stdout is a terminal and
// `NO_COLOR` is unset.
const KEY_COLOR: &str = "\x1b[38;2;178;132;255m";
const RESET: &str = "\x1b[0m";
const DIM: &str = "\x1b[2m";

/// Builds the default filter directive.
///
/// A valid `PHOTON_LOG` (or else `RUST_LOG`) replaces the defaults entirely,
/// `debug` included; an invalid one is ignored. By default dependencies only
/// log warnings.
fn filter(debug: bool) -> EnvFilter {
    if let Ok(env) = std::env::var("PHOTON_LOG").or_else(|_| std::env::var("RUST_LOG"))
        && let Ok(f) = EnvFilter::try_new(env)
    {
        return f;
    }
    let level = if debug { "debug" } else { "info" };
    EnvFilter::new(format!("photon_daemon={level},russh=warn,hyper=warn,bollard=warn,reqwest=warn,warn"))
}

/// Initialises the global logger.
///
/// `log_dir` is optional: CLI helper commands only log to the console.
pub fn init(debug: bool, log_dir: Option<&Path>) -> anyhow::Result<LogGuard> {
    let ansi = std::io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none();
    let console = tracing_subscriber::fmt::layer()
        .with_writer(std::io::stdout)
        .event_format(PhotonFormat { ansi })
        .with_ansi(ansi)
        .with_filter(filter(debug));

    let mut guard = None;
    let file_layer = match log_dir {
        Some(dir) => {
            std::fs::create_dir_all(dir)?;
            // No rotation here: logrotate rotates the file with `copytruncate`,
            // so the file is never reopened.
            let appender = tracing_appender::rolling::never(dir, "daemon.log");
            // `lossy`: once 16 384 lines are waiting for the writer thread, new
            // lines are dropped instead of blocking the logging thread.
            let (writer, g) = tracing_appender::non_blocking::NonBlockingBuilder::default()
                .lossy(true)
                .buffered_lines_limit(16_384)
                .finish(appender);
            guard = Some(g);
            Some(
                tracing_subscriber::fmt::layer()
                    .with_writer(writer)
                    .event_format(PhotonFormat { ansi: false })
                    .with_ansi(false)
                    .with_filter(filter(debug)),
            )
        }
        None => None,
    };

    tracing_subscriber::registry().with(console).with(file_layer).try_init()?;
    Ok(LogGuard { _file: guard })
}

/// Log line format:
/// `INFO  [Dec 21 15:04:05.123] message  key=value key2="some value"`
struct PhotonFormat {
    ansi: bool,
}

impl<S, N> FormatEvent<S, N> for PhotonFormat
where
    S: Subscriber + for<'a> LookupSpan<'a>,
    N: for<'a> FormatFields<'a> + 'static,
{
    fn format_event(&self, ctx: &FmtContext<'_, S, N>, mut w: Writer<'_>, event: &Event<'_>) -> fmt::Result {
        let meta = event.metadata();
        let (label, color) = match *meta.level() {
            Level::ERROR => ("ERROR", "\x1b[1;31m"),
            Level::WARN => ("WARN ", "\x1b[1;33m"),
            Level::INFO => ("INFO ", "\x1b[1;38;2;150;95;255m"),
            Level::DEBUG => ("DEBUG", "\x1b[1;36m"),
            Level::TRACE => ("TRACE", "\x1b[1;90m"),
        };
        let ts = chrono::Local::now().format("%b %d %H:%M:%S%.3f");
        if self.ansi {
            write!(w, "{color}{label}{RESET} {DIM}[{ts}]{RESET} ")?;
        } else {
            write!(w, "{label} [{ts}] ")?;
        }

        let mut v = FieldCollector::default();
        event.record(&mut v);
        // `tracing` orders levels by verbosity: `<= WARN` means WARN and ERROR.
        if self.ansi && *meta.level() <= Level::WARN {
            write!(w, "\x1b[1m{}{RESET}", v.message)?;
        } else {
            w.write_str(&v.message)?;
        }

        let mut extra = String::new();
        for (k, val) in &v.fields {
            if self.ansi {
                let _ = write!(extra, " {KEY_COLOR}{k}{RESET}={val}");
            } else {
                let _ = write!(extra, " {k}={val}");
            }
        }
        // Fields attached to the enclosing spans (e.g. `server=<uuid>`).
        if let Some(scope) = ctx.event_scope() {
            for span in scope.from_root() {
                let ext = span.extensions();
                if let Some(fields) = ext.get::<FormattedFields<N>>()
                    && !fields.is_empty()
                {
                    extra.push(' ');
                    extra.push_str(fields.as_str());
                }
            }
        }
        if !extra.is_empty() {
            w.write_str(" ")?;
            w.write_str(&extra)?;
        }
        // DEBUG and TRACE lines name their module in plain output (the log
        // file, or a console that is not a terminal).
        if *meta.level() >= Level::DEBUG
            && !self.ansi
            && let Some(module) = meta.module_path()
        {
            write!(w, " module={module}")?;
        }
        writeln!(w)
    }
}

/// Splits the `message` field of an event from its other fields. Values that
/// are neither strings nor errors (numbers, booleans, `%`/`?` values) arrive
/// through `record_debug`.
#[derive(Default)]
struct FieldCollector {
    message: String,
    fields: Vec<(&'static str, String)>,
}

/// Quotes, with Rust string escaping, values that would be ambiguous in
/// `key=value` form (empty, whitespace, `"` or `=`).
fn quote(s: &str) -> String {
    if s.is_empty() || s.contains(|c: char| c.is_whitespace() || c == '"' || c == '=') {
        format!("{s:?}")
    } else {
        s.to_string()
    }
}

impl Visit for FieldCollector {
    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() == "message" {
            self.message = value.to_string();
        } else {
            self.fields.push((field.name(), quote(value)));
        }
    }

    fn record_error(&mut self, field: &Field, value: &(dyn std::error::Error + 'static)) {
        // Render the full error chain, it is much more useful than the top level.
        let mut s = value.to_string();
        let mut src = value.source();
        while let Some(e) = src {
            let _ = write!(s, ": {e}");
            src = e.source();
        }
        self.fields.push((field.name(), quote(&s)));
    }

    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        if field.name() == "message" {
            self.message = format!("{value:?}");
        } else {
            self.fields.push((field.name(), quote(&format!("{value:?}"))));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::quote;

    #[test]
    fn quoting() {
        assert_eq!(quote("abc"), "abc");
        assert_eq!(quote("a b"), "\"a b\"");
        assert_eq!(quote(""), "\"\"");
    }
}
