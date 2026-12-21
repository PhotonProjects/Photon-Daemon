//! `properties` parser (Java `.properties`, e.g. Minecraft `server.properties`).
//!
//! `match` is the (unescaped) key. Matching entries are rewritten in place,
//! keeping their indentation, raw key and separator (`=`, `:`, ` = `, or
//! whitespace); every other line is kept byte for byte. Missing keys are
//! appended as `key=value`. Values are written raw (no escaping) except line
//! breaks, which would otherwise break the file structure. Keys are escaped
//! only when required. Continuation lines (`\` at the end of a line) are
//! understood and collapsed into a single line when the entry is rewritten.

use super::Replacement;
use super::text::{Line, Lines};

pub(crate) fn apply(body: &str, newline: &'static str, replacements: &[Replacement]) -> String {
    let mut lines = Lines::parse(body, newline);
    for rep in replacements {
        let key = rep.key.trim();
        let mut found = false;
        let mut i = 0;
        while i < lines.len() {
            let Some(entry) = Entry::parse(&lines.lines, i) else {
                i += 1;
                continue;
            };
            // Every occurrence of the key is processed (duplicates included).
            // `found` is set even when the condition does not apply, so an
            // existing key is never appended a second time.
            if entry.key == key {
                found = true;
                if let Some(value) = rep.text_for(Some(&entry.value)) {
                    let content = entry.rewrite(&value);
                    // The rewritten entry is a single physical line ending
                    // like the last line of the original entry.
                    let ending = lines.lines[entry.end - 1].ending;
                    lines.lines.splice(entry.start..entry.end, [Line { content, ending }]);
                    i = entry.start + 1;
                    continue;
                }
            }
            i = entry.end;
        }
        if !found
            && !rep.is_conditional()
            && let Some(value) = rep.text_for(None)
        {
            lines.push(format!("{}={}", escape_key(key), sanitize_value(&value)));
        }
    }
    lines.render()
}

/// Whitespace as defined by `java.util.Properties`.
fn is_ws(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\x0c')
}

/// A key/value entry spanning physical lines `start..end`.
struct Entry {
    start: usize,
    end: usize,
    /// Indentation + raw key, kept as is.
    prefix: String,
    /// Raw separator (`=`, ` = `, `:`, ` `...).
    separator: String,
    /// Value as written (escapes kept), continuation lines joined.
    raw_value: String,
    /// Unescaped key, compared with `match`.
    key: String,
    /// Unescaped value, compared with `if_value`.
    value: String,
}

impl Entry {
    /// Parses the entry starting at physical line `start`. `None` for blank
    /// and comment lines (`#` or `!` after optional whitespace).
    fn parse(lines: &[Line], start: usize) -> Option<Self> {
        let first = lines.get(start)?.content.as_str();
        let trimmed = first.trim_start_matches(is_ws);
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with('!') {
            return None;
        }

        // Join the logical line. As in Java, leading whitespace of
        // continuation lines is dropped, and a continuation on the last line
        // of the file simply ends the entry.
        let mut logical = String::new();
        let mut end = start;
        loop {
            let content = lines[end].content.as_str();
            let part = if end == start { content } else { content.trim_start_matches(is_ws) };
            end += 1;
            match continued(part) {
                Some(head) => {
                    logical.push_str(head);
                    if end >= lines.len() {
                        break;
                    }
                }
                None => {
                    logical.push_str(part);
                    break;
                }
            }
        }

        // The key ends at the first unescaped `=`, `:` or whitespace. The
        // separator is the whitespace that follows, at most one `=` or `:`,
        // and the whitespace after it.
        let key_start = logical.len() - logical.trim_start_matches(is_ws).len();
        let mut key_end = logical.len();
        let mut escaped = false;
        for (i, c) in logical[key_start..].char_indices() {
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '=' || c == ':' || is_ws(c) {
                key_end = key_start + i;
                break;
            }
        }
        let after_key = &logical[key_end..];
        let mut value_start = key_end + (after_key.len() - after_key.trim_start_matches(is_ws).len());
        if logical[value_start..].starts_with(['=', ':']) {
            value_start += 1;
            let rest = &logical[value_start..];
            value_start += rest.len() - rest.trim_start_matches(is_ws).len();
        }

        let raw_key = &logical[key_start..key_end];
        let raw_value = &logical[value_start..];
        Some(Self {
            start,
            end,
            prefix: logical[..key_end].to_owned(),
            separator: logical[key_end..value_start].to_owned(),
            raw_value: raw_value.to_owned(),
            key: unescape(raw_key),
            value: unescape(raw_value),
        })
    }

    fn rewrite(&self, value: &str) -> String {
        // `key` alone (or `key ` with no value) has no usable separator.
        let separator = if self.separator.contains(['=', ':']) || !self.raw_value.is_empty() {
            self.separator.as_str()
        } else {
            "="
        };
        format!("{}{}{}", self.prefix, separator, sanitize_value(value))
    }
}

/// If `line` ends with an odd number of backslashes (continuation), returns
/// it without the last one.
fn continued(line: &str) -> Option<&str> {
    let backslashes = line.len() - line.trim_end_matches('\\').len();
    (backslashes % 2 == 1).then(|| &line[..line.len() - 1])
}

/// Resolves Java escapes: `\t`, `\n`, `\r`, `\f`, `\uXXXX`; any other escaped
/// character stands for itself. An invalid `\u` sequence yields a literal `u`
/// instead of failing like Java does.
fn unescape(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('t') => out.push('\t'),
            Some('n') => out.push('\n'),
            Some('r') => out.push('\r'),
            Some('f') => out.push('\x0c'),
            Some('u') => {
                let hex: String = chars.clone().take(4).collect();
                match u32::from_str_radix(&hex, 16).ok().filter(|_| hex.len() == 4).and_then(char::from_u32) {
                    Some(decoded) => {
                        out.push(decoded);
                        chars.nth(3);
                    }
                    None => out.push('u'),
                }
            }
            Some(other) => out.push(other),
            None => {}
        }
    }
    out
}

/// Escapes a key appended to the file. `#` and `!` only need escaping at the
/// start, where they would begin a comment. Non ASCII characters are written
/// as is.
fn escape_key(key: &str) -> String {
    let mut out = String::with_capacity(key.len());
    for (i, c) in key.chars().enumerate() {
        match c {
            '\\' => out.push_str("\\\\"),
            ' ' => out.push_str("\\ "),
            '=' => out.push_str("\\="),
            ':' => out.push_str("\\:"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\x0c' => out.push_str("\\f"),
            '#' | '!' if i == 0 => {
                out.push('\\');
                out.push(c);
            }
            _ => out.push(c),
        }
    }
    out
}

/// Escapes line breaks so a value cannot start a new entry. Everything else
/// is written as is: a value ending with an odd number of backslashes would
/// turn the next line into a continuation.
fn sanitize_value(value: &str) -> String {
    value.replace('\r', "\\r").replace('\n', "\\n")
}
