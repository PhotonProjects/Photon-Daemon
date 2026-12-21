//! `photon-daemon logs`: shows (and follows) the daemon or installation logs.

use std::io::{IsTerminal, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, bail};

use super::{Cli, LogsArgs};
use crate::config::Config;

/// Log levels by increasing severity; the index is the rank.
const LEVELS: [&str; 5] = ["TRACE", "DEBUG", "INFO", "WARN", "ERROR"];

/// Rank of a level name, case insensitive (`warning` is accepted for `warn`).
fn level_rank(l: &str) -> Option<usize> {
    let l = l.to_uppercase();
    let l = if l == "WARNING" { "WARN".to_string() } else { l };
    LEVELS.iter().position(|x| *x == l)
}

/// Reads the last `n` lines of a file without loading it entirely. Also
/// returns the file length, from which `--follow` continues.
pub(crate) fn tail(path: &Path, n: usize) -> Result<(Vec<String>, u64)> {
    let mut f = std::fs::File::open(path).with_context(|| format!("unable to open {}", path.display()))?;
    let len = f.metadata()?.len();
    let mut pos = len;
    let mut buf: Vec<u8> = Vec::new();
    let chunk = 64 * 1024u64;
    // Read 64 KiB chunks backwards until more than `n` newlines are buffered:
    // the extra one guarantees the first kept line is complete.
    while pos > 0 && buf.iter().filter(|b| **b == b'\n').count() <= n {
        let start = pos.saturating_sub(chunk);
        let mut part = vec![0u8; (pos - start) as usize];
        f.seek(SeekFrom::Start(start))?;
        f.read_exact(&mut part)?;
        part.extend_from_slice(&buf);
        buf = part;
        pos = start;
    }
    let text = String::from_utf8_lossy(&buf);
    let lines: Vec<String> = text.lines().map(str::to_string).collect();
    let skip = lines.len().saturating_sub(n);
    Ok((lines.into_iter().skip(skip).collect(), len))
}

struct Filter {
    /// Minimum rank in [`LEVELS`].
    min_level: Option<usize>,
    /// Case insensitive substring.
    grep: Option<String>,
    color: bool,
}

impl Filter {
    /// The level is the first word of a daemon log line. Lines without one
    /// (continuations, installation logs) always pass the level filter.
    fn accept(&self, line: &str) -> bool {
        if let Some(min) = self.min_level {
            let lvl = line.split_whitespace().next().and_then(level_rank);
            if let Some(l) = lvl
                && l < min
            {
                return false;
            }
        }
        if let Some(g) = &self.grep
            && !line.to_lowercase().contains(&g.to_lowercase())
        {
            return false;
        }
        true
    }

    /// Colours the level word only.
    fn render(&self, line: &str) -> String {
        if !self.color {
            return line.to_string();
        }
        let color = match line.split_whitespace().next() {
            Some("ERROR") => "\x1b[1;31m",
            Some("WARN") => "\x1b[1;33m",
            Some("INFO") => "\x1b[1;38;2;150;95;255m",
            Some("DEBUG") => "\x1b[1;36m",
            Some("TRACE") => "\x1b[1;90m",
            _ => return line.to_string(),
        };
        match line.find(' ') {
            Some(i) => format!("{color}{}\x1b[0m{}", &line[..i], &line[i..]),
            None => line.to_string(),
        }
    }
}

pub fn run(cli: &Cli, a: &LogsArgs) -> Result<()> {
    let cfg = Config::load(&cli.config).unwrap_or_default();
    let path: PathBuf = match &a.install {
        Some(uuid) => {
            // Validated before being used in a path, so it cannot point
            // outside the installation log directory.
            if uuid::Uuid::parse_str(uuid).is_err() {
                bail!("{uuid:?} is not a valid server uuid");
            }
            cfg.install_log_directory().join(format!("{uuid}.log"))
        }
        None => cfg.daemon_log_file(),
    };
    if !path.exists() {
        bail!("log file {} does not exist (yet)", path.display());
    }
    let filter = Filter {
        min_level: match &a.level {
            Some(l) => {
                Some(level_rank(l).with_context(|| format!("unknown level {l:?} (use debug, info, warn or error)"))?)
            }
            None => None,
        },
        grep: a.grep.clone(),
        color: std::io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none(),
    };

    let (lines, mut pos) = tail(&path, a.lines)?;
    let mut out = std::io::stdout().lock();
    for l in lines.iter().filter(|l| filter.accept(l)) {
        writeln!(out, "{}", filter.render(l))?;
    }
    out.flush()?;
    drop(out);
    if !a.follow {
        return Ok(());
    }

    // Follow by polling. The file is reopened at every poll so a file
    // replaced by rotation is picked up. `partial` holds an incomplete last
    // line until its newline arrives. Runs until interrupted.
    let mut partial = String::new();
    loop {
        std::thread::sleep(Duration::from_millis(400));
        let mut f = match std::fs::File::open(&path) {
            Ok(f) => f,
            Err(_) => continue,
        };
        let len = f.metadata().map(|m| m.len()).unwrap_or(0);
        if len < pos {
            // Truncated (log rotation with copytruncate). A file truncated and
            // grown past `pos` again between two polls is not detected.
            pos = 0;
            partial.clear();
        }
        if len == pos {
            continue;
        }
        f.seek(SeekFrom::Start(pos))?;
        let mut buf = Vec::with_capacity((len - pos) as usize);
        f.take(len - pos).read_to_end(&mut buf)?;
        pos = len;
        // Decoded per chunk: a multi-byte character split across two polls
        // shows up as replacement characters.
        partial.push_str(&String::from_utf8_lossy(&buf));
        let mut out = std::io::stdout().lock();
        while let Some(i) = partial.find('\n') {
            let line: String = partial.drain(..=i).collect();
            let line = line.trim_end_matches(['\n', '\r']);
            if filter.accept(line) {
                writeln!(out, "{}", filter.render(line))?;
            }
        }
        out.flush()?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tails_files() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("x.log");
        let content: String = (0..1000).map(|i| format!("INFO  line {i}\n")).collect();
        std::fs::write(&p, content).unwrap();
        let (lines, _) = tail(&p, 3).unwrap();
        assert_eq!(lines, vec!["INFO  line 997", "INFO  line 998", "INFO  line 999"]);
    }

    #[test]
    fn filters_levels() {
        let f = Filter { min_level: level_rank("warn"), grep: None, color: false };
        assert!(!f.accept("INFO  [Dec 21] hello"));
        assert!(f.accept("ERROR [Dec 21] boom"));
        assert!(f.accept("continuation line"));
    }
}
