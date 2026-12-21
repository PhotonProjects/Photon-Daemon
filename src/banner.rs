//! Boot banner: the Photon logo rendered as ASCII art.

use std::io::{IsTerminal, Write};

/// The Photon "expand" logo (four arrows pointing to the corners).
const ICON: [&str; 14] = [
    "███████████      ███████████",
    "█████████▀        ▀█████████",
    "███████▀            ▀███████",
    "█████▀██▄          ▄██▀█████",
    "███▀   ▀██▄      ▄██▀   ▀███",
    "▀▀       ▀██    ██▀       ▀▀",
    "                            ",
    "                            ",
    "▄▄       ▄██    ██▄       ▄▄",
    "███▄   ▄██▀      ▀██▄   ▄███",
    "█████▄██▀          ▀██▄█████",
    "███████▄            ▄███████",
    "█████████▄        ▄█████████",
    "███████████      ███████████",
];

const WORDMARK: [&str; 6] = [
    "██████╗ ██╗  ██╗ ██████╗ ████████╗ ██████╗ ███╗   ██╗",
    "██╔══██╗██║  ██║██╔═══██╗╚══██╔══╝██╔═══██╗████╗  ██║",
    "██████╔╝███████║██║   ██║   ██║   ██║   ██║██╔██╗ ██║",
    "██╔═══╝ ██╔══██║██║   ██║   ██║   ██║   ██║██║╚██╗██║",
    "██║     ██║  ██║╚██████╔╝   ██║   ╚██████╔╝██║ ╚████║",
    "╚═╝     ╚═╝  ╚═╝ ╚═════╝    ╚═╝    ╚═════╝ ╚═╝  ╚═══╝",
];

/// Brand colour of the logo (#7B2FF7).
const BRAND: (u8, u8, u8) = (123, 47, 247);
/// Lighter end of the wordmark gradient.
const BRAND_LIGHT: (u8, u8, u8) = (178, 132, 255);

fn colors_enabled() -> bool {
    std::env::var_os("NO_COLOR").is_none() && std::io::stdout().is_terminal()
}

fn rgb(c: (u8, u8, u8), s: &str, color: bool) -> String {
    if color { format!("\x1b[38;2;{};{};{}m{}\x1b[0m", c.0, c.1, c.2, s) } else { s.to_string() }
}

/// Linear interpolation between two colours, `t` from 0.0 (`a`) to 1.0 (`b`).
fn lerp(a: (u8, u8, u8), b: (u8, u8, u8), t: f32) -> (u8, u8, u8) {
    let f = |x: u8, y: u8| (x as f32 + (y as f32 - x as f32) * t).round() as u8;
    (f(a.0, b.0), f(a.1, b.1), f(a.2, b.2))
}

/// Renders the full boot banner.
pub fn render(version: &str, color: bool) -> String {
    let dim = |s: &str| if color { format!("\x1b[2m{s}\x1b[0m") } else { s.to_string() };
    let bold = |s: &str| if color { format!("\x1b[1m{s}\x1b[0m") } else { s.to_string() };

    // `right[i]` is printed to the right of icon row `i`: the wordmark fills
    // rows 2 to 7 (with a vertical gradient) and the tagline rows 9 to 11.
    let mut right: Vec<String> = vec![String::new(); ICON.len()];
    for (i, line) in WORDMARK.iter().enumerate() {
        let t = i as f32 / (WORDMARK.len() - 1) as f32;
        right[i + 2] = rgb(lerp(BRAND, BRAND_LIGHT, t), line, color);
    }
    right[9] = format!("{}  {}", rgb(BRAND_LIGHT, "─── D A E M O N ───", color), bold(&format!("v{version}")));
    right[10] = dim("High performance game server daemon, written in Rust");
    right[11] = dim("Copyright © 2026 Photon Panel · AGPL-3.0-or-later");

    let mut out = String::with_capacity(4096);
    out.push('\n');
    for (i, icon) in ICON.iter().enumerate() {
        out.push_str("  ");
        out.push_str(&rgb(BRAND, icon, color));
        if !right[i].is_empty() {
            out.push_str("    ");
            out.push_str(&right[i]);
        }
        out.push('\n');
    }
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
    fn icon_is_rectangular() {
        let w = ICON[0].chars().count();
        assert!(ICON.iter().all(|l| l.chars().count() == w));
        let w = WORDMARK[0].chars().count();
        assert!(WORDMARK.iter().all(|l| l.chars().count() == w));
    }

    #[test]
    fn renders_without_color() {
        let s = render("1.2.3", false);
        assert!(s.contains("v1.2.3"));
        assert!(!s.contains('\x1b'));
    }
}
