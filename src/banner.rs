//! Boot banner: the Photon Daemon logo drawn with block characters.
//!
//! The art was traced from the official logo (cdn.photonpanel.dev/logos/daemon.png)
//! with quadrant characters, which give 2x2 "pixels" per terminal cell. The
//! icon is hand-tuned on that grid so the four arrows stay readable at this
//! size. Colours are flat, like the logo: purple icon, wordmark in the
//! terminal's own foreground colour.

use std::io::{IsTerminal, Write};

/// The icon: four arrows pointing to the corners.
const ICON: [&str; 8] = [
    "▄██████  ██████▄",
    "████▖      ▗████",
    "██▌▜█▙    ▟█▛▐██",
    "▀▀▘ ▝▀    ▀▘ ▝▀▀",
    "▄▄▖ ▗▄    ▄▖ ▗▄▄",
    "██▌▟█▛    ▜█▙▐██",
    "████▘      ▝████",
    "▀██████  ██████▀",
];

/// "Photon", printed to the right of the first icon rows.
const WORDMARK: [&str; 6] = [
    "▄▄▄▄▄▄▄▖  ▐██                 ▗▄▖",
    "██▛▀▀▀██▙ ▐██▗▄▄▄▖    ▗▄▄▄▄   ▐██▄▖   ▄▄▄▄▖   ▄▄▖▄▄▄▄",
    "██▌   ▟██ ▐██▛▀▀██▌ ▗██▀▀▀██▄ ▐██▀▀ ▟█▛▀▀▜█▙▖ ███▀▀▜██",
    "███████▀▘ ▐██   ▐█▌ ▐█▌   ▐██ ▐██   ██    ██▌ ██▌   ██",
    "██▌       ▐██   ▐█▌ ▝██▄▄▄██▀ ▐██▄▄ ▜█▙▄▄▄██▘ ██▌   ██",
    "▀▀▘       ▝▀▀   ▝▀▘   ▀▀▀▀▀    ▝▀▀▀   ▀▀▀▀▘   ▀▀▘   ▀▀",
];

/// Printed in plain text under the wordmark, aligned on its right edge, as in
/// the logo.
const SUBTITLE: &str = "Daemon";

/// Columns between the icon and the wordmark (the logo's proportions).
const GAP: usize = 12;

/// Purple of the logo icon (#7A1EFB).
const BRAND: (u8, u8, u8) = (122, 30, 251);

fn colors_enabled() -> bool {
    std::env::var_os("NO_COLOR").is_none() && std::io::stdout().is_terminal()
}

/// Renders the full boot banner.
pub fn render(version: &str, color: bool) -> String {
    let purple = |s: &str| {
        if color { format!("\x1b[38;2;{};{};{}m{s}\x1b[0m", BRAND.0, BRAND.1, BRAND.2) } else { s.to_string() }
    };
    let dim = |s: &str| if color { format!("\x1b[2m{s}\x1b[0m") } else { s.to_string() };

    let word_width = WORDMARK.iter().map(|l| l.chars().count()).max().unwrap_or(0);
    let mut out = String::with_capacity(4096);
    out.push('\n');
    for (i, icon) in ICON.iter().enumerate() {
        out.push_str("  ");
        out.push_str(&purple(icon));
        let right = match i {
            _ if i < WORDMARK.len() => WORDMARK[i].to_string(),
            _ if i == ICON.len() - 1 => format!("{SUBTITLE:>word_width$}"),
            _ => String::new(),
        };
        if !right.is_empty() {
            out.push_str(&" ".repeat(GAP));
            out.push_str(&right);
        }
        out.push('\n');
    }
    out.push('\n');
    out.push_str(&format!("  {}\n", dim("Copyright © 2026 Photon Projects, by M4xyll and Jamesfrench")));
    out.push_str(&format!("  {}\n", dim(&format!("AGPL-3.0-or-later · Photon Daemon v{version}"))));
    out.push('\n');
    out
}

/// Prints the boot banner to stdout.
pub fn print(version: &str) {
    let s = render(version, colors_enabled());
    let mut stdout = std::io::stdout().lock();
    let _ = stdout.write_all(s.as_bytes());
    let _ = stdout.flush();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn art_is_rectangular() {
        let w = ICON[0].chars().count();
        assert!(ICON.iter().all(|l| l.chars().count() == w));
        assert!(WORDMARK.iter().all(|l| *l == l.trim_end()));
        assert!(WORDMARK.len() < ICON.len());
    }

    #[test]
    fn renders_without_color() {
        let s = render("1.2.3", false);
        assert!(s.contains("Photon Daemon v1.2.3"));
        assert!(s.contains("Photon Projects"));
        assert!(!s.contains('\x1b'));
        // "Daemon" ends where the wordmark ends.
        let lines: Vec<&str> = s.lines().collect();
        let width = |l: &str| l.chars().count();
        let wordmark_end = lines[1..=WORDMARK.len()].iter().map(|l| width(l)).max().unwrap();
        assert_eq!(width(lines[ICON.len()]), wordmark_end);
        // Fits in a common terminal.
        assert!(lines.iter().all(|l| width(l) <= 90));
    }
}
