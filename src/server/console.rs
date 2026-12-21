//! Console output processing: line splitting, throttling and startup detection.
//!
//! The attach stream is split into lines. Each line is checked against the egg's startup
//! (`done`) matchers, then rate limited before being broadcast to websockets. All of this runs
//! inline in the attach task, so it must stay cheap and never block.

use std::pin::Pin;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use bollard::container::LogOutput;
use futures_util::{Stream, StreamExt};
use regex::Regex;

use super::Server;
use super::config::ProcessConfiguration;
use crate::config::{self, ConsoleThrottles};
use crate::environment::ProcessState;

/// Longest line forwarded as a single message, in bytes; longer lines are split.
const MAX_LINE: usize = 32 * 1024;
/// Delay after which an incomplete line (prompts, progress bars) is flushed.
const PARTIAL_FLUSH: Duration = Duration::from_millis(80);

/// A `done` entry of the egg: a plain substring, or a regular expression when the entry is
/// prefixed with `regex:`.
enum Matcher {
    Literal(String),
    Regex(Regex),
}

impl Matcher {
    fn matches(&self, line: &str) -> bool {
        match self {
            Matcher::Literal(s) => line.contains(s.as_str()),
            Matcher::Regex(r) => r.is_match(line),
        }
    }
}

/// Compiles the `done` entries. An invalid regex is skipped with a warning so that it does not
/// disable the other entries.
fn compile(process: &ProcessConfiguration) -> Vec<Matcher> {
    process
        .startup
        .done
        .iter()
        .filter_map(|d| match d.strip_prefix("regex:") {
            Some(pattern) => match Regex::new(pattern) {
                Ok(r) => Some(Matcher::Regex(r)),
                Err(e) => {
                    tracing::warn!(pattern, error = %e, "invalid startup detection regex");
                    None
                }
            },
            None => Some(Matcher::Literal(d.clone())),
        })
        .collect()
}

/// Fixed-window limiter of the console output: at most `throttles.lines` lines and
/// `throttles.byte_limit()` bytes per `line_reset_interval` milliseconds. Lines over the
/// limit are dropped, not delayed.
#[derive(Default)]
struct Throttle {
    window_start: Option<Instant>,
    lines: u64,
    bytes: u64,
    /// The throttling notice was already sent during the current window.
    warned: bool,
}

/// Outcome of [`Throttle::check`]. `DropAndWarn` is returned once per window, for the first
/// dropped line.
enum Decision {
    Allow,
    Drop,
    DropAndWarn,
}

impl Throttle {
    /// Accounts for a line of `len` bytes.
    fn check(&mut self, cfg: &ConsoleThrottles, len: usize) -> Decision {
        let now = Instant::now();
        let window = Duration::from_millis(cfg.line_reset_interval.max(1));
        match self.window_start {
            Some(start) if now.duration_since(start) < window => {}
            _ => {
                self.window_start = Some(now);
                self.lines = 0;
                self.bytes = 0;
                self.warned = false;
            }
        }
        self.lines += 1;
        self.bytes = self.bytes.saturating_add(len as u64);
        if self.lines <= cfg.lines.max(1) && self.bytes <= cfg.byte_limit() {
            Decision::Allow
        } else if !self.warned {
            self.warned = true;
            Decision::DropAndWarn
        } else {
            Decision::Drop
        }
    }
}

/// Per-server console state.
pub struct ConsoleState {
    /// Behind an `Arc` so that matching runs on a clone, without holding the lock.
    matchers: RwLock<Arc<Vec<Matcher>>>,
    strip_ansi: RwLock<bool>,
    throttle: Mutex<Throttle>,
}

impl ConsoleState {
    pub fn new(process: &ProcessConfiguration) -> Self {
        Self {
            matchers: RwLock::new(Arc::new(compile(process))),
            strip_ansi: RwLock::new(process.startup.strip_ansi),
            throttle: Mutex::new(Throttle::default()),
        }
    }

    /// Applies a new process configuration from the Panel. The throttle window is kept.
    pub fn update(&self, process: &ProcessConfiguration) {
        *self.matchers.write().expect("matcher lock poisoned") = Arc::new(compile(process));
        *self.strip_ansi.write().expect("strip lock poisoned") = process.startup.strip_ansi;
    }

    /// Returns true when `line` marks the end of the startup. Without any matcher this is
    /// always false, so such a server stays `starting` until it stops.
    fn is_done(&self, line: &str) -> bool {
        let matchers = self.matchers.read().expect("matcher lock poisoned").clone();
        if matchers.is_empty() {
            return false;
        }
        let line = if *self.strip_ansi.read().expect("strip lock poisoned") {
            crate::utils::strip_ansi(line)
        } else {
            std::borrow::Cow::Borrowed(line)
        };
        matchers.iter().any(|m| m.matches(&line))
    }
}

impl Server {
    /// Handles a single console line produced by the server process.
    pub(super) fn on_console_line(&self, line: &str) {
        // Before throttling: a dropped line may be the one marking the end
        // of the startup.
        if self.state() == ProcessState::Starting && self.console.is_done(line) {
            tracing::debug!(server = %self.uuid, "detected server startup completion");
            self.set_state(ProcessState::Running);
        }
        let cfg = config::get();
        if cfg.throttles.enabled {
            let decision =
                self.console.throttle.lock().expect("throttle lock poisoned").check(&cfg.throttles, line.len());
            match decision {
                Decision::Allow => {}
                Decision::Drop => return,
                Decision::DropAndWarn => {
                    self.events.daemon_message("Server is outputting console data too quickly -- throttling...");
                    return;
                }
            }
        }
        if self.events.has_subscribers() {
            self.events.console(line);
        }
    }
}

/// Reads a Docker output stream and calls `on_line` for every complete line.
/// Incomplete lines are flushed after a short delay so that prompts show up.
///
/// A flushed partial line and the rest of it are delivered as two lines. Splitting at
/// [`MAX_LINE`] or on a flush may cut a multi-byte UTF-8 character, which then shows up as
/// U+FFFD. Returns when the stream ends or fails.
pub async fn read_lines<F>(
    mut output: Pin<Box<dyn Stream<Item = Result<LogOutput, bollard::errors::Error>> + Send>>,
    mut on_line: F,
) where
    F: FnMut(&str),
{
    let mut buf: Vec<u8> = Vec::with_capacity(4096);
    // TTY output ends lines with CRLF: the trailing CR is removed, inner ones are kept.
    let emit = |bytes: &[u8], on_line: &mut F| {
        let bytes = bytes.strip_suffix(b"\r").unwrap_or(bytes);
        let s = String::from_utf8_lossy(bytes);
        on_line(&s);
    };
    loop {
        // Only wait with a deadline while a partial line is pending.
        let next = if buf.is_empty() {
            output.next().await
        } else {
            match tokio::time::timeout(PARTIAL_FLUSH, output.next()).await {
                Ok(n) => n,
                Err(_) => {
                    emit(&buf, &mut on_line);
                    buf.clear();
                    continue;
                }
            }
        };
        match next {
            Some(Ok(chunk)) => {
                buf.extend_from_slice(chunk.as_ref());
                let mut start = 0;
                while let Some(pos) = buf[start..].iter().position(|b| *b == b'\n') {
                    emit(&buf[start..start + pos], &mut on_line);
                    start += pos + 1;
                }
                if start > 0 {
                    buf.drain(..start);
                }
                while buf.len() > MAX_LINE {
                    let rest = buf.split_off(MAX_LINE);
                    emit(&buf, &mut on_line);
                    buf = rest;
                }
            }
            Some(Err(e)) => {
                tracing::debug!(error = %e, "container output stream error");
                break;
            }
            None => break,
        }
    }
    if !buf.is_empty() {
        emit(&buf, &mut on_line);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;

    #[test]
    fn throttle_window() {
        let cfg = ConsoleThrottles { enabled: true, lines: 3, bytes: 0, line_reset_interval: 10_000 };
        let mut t = Throttle::default();
        assert!(matches!(t.check(&cfg, 10), Decision::Allow));
        assert!(matches!(t.check(&cfg, 10), Decision::Allow));
        assert!(matches!(t.check(&cfg, 10), Decision::Allow));
        assert!(matches!(t.check(&cfg, 10), Decision::DropAndWarn));
        assert!(matches!(t.check(&cfg, 10), Decision::Drop));
    }

    #[test]
    fn throttle_bytes() {
        let cfg = ConsoleThrottles { enabled: true, lines: 100, bytes: 0, line_reset_interval: 10_000 };
        assert_eq!(cfg.byte_limit(), 25_600);
        let mut t = Throttle::default();
        assert!(matches!(t.check(&cfg, 20_000), Decision::Allow));
        assert!(matches!(t.check(&cfg, 5_600), Decision::Allow));
        assert!(matches!(t.check(&cfg, 1), Decision::DropAndWarn));
        let cfg = ConsoleThrottles { bytes: 10, ..cfg };
        let mut t = Throttle::default();
        assert!(matches!(t.check(&cfg, 11), Decision::DropAndWarn));
    }

    #[test]
    fn done_matchers() {
        let p: ProcessConfiguration = serde_json::from_value(serde_json::json!({
            "startup": { "done": [")! For help, type ", "regex:^Server started on port \\d+$"] }
        }))
        .unwrap();
        let c = ConsoleState::new(&p);
        assert!(c.is_done("[12:00:00 INFO]: Done (3.1s)! For help, type \"help\""));
        assert!(c.is_done("Server started on port 25565"));
        assert!(!c.is_done("Loading world"));
    }

    #[tokio::test]
    async fn splits_lines_across_chunks() {
        let chunks: Vec<Result<LogOutput, bollard::errors::Error>> = vec![
            Ok(LogOutput::Console { message: Bytes::from_static(b"hello wor") }),
            Ok(LogOutput::Console { message: Bytes::from_static(b"ld\r\nsecond\nthi") }),
            Ok(LogOutput::Console { message: Bytes::from_static(b"rd") }),
        ];
        let stream = futures_util::stream::iter(chunks);
        let mut lines = Vec::new();
        read_lines(Box::pin(stream), |l| lines.push(l.to_string())).await;
        assert_eq!(lines, vec!["hello world", "second", "third"]);
    }
}
