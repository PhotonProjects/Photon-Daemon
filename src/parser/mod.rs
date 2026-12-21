//! Egg configuration file parser.
//!
//! Eggs describe configuration files (e.g. `server.properties`) that must be
//! updated before every boot so that ports, IPs, memory... always match the
//! server allocation. This module is a pure transformation: it receives the
//! current file content (if any) and returns the new content. Reading and
//! writing the file is done by the caller through the sandboxed filesystem.
//!
//! # Replacements
//!
//! Every [`ConfigurationFileReplacement`] targets one or more values (`match`)
//! and sets them to `replace_with`:
//!
//! * String values go through placeholder substitution (`{{server.X}}`,
//!   `{{config.X}}`, `{{env.X}}`, see [`placeholders`]). Other JSON values
//!   (numbers, booleans, null) are used as is.
//! * `if_value` makes the replacement conditional: it only applies to values
//!   whose current value equals `if_value`, or matches the regular expression
//!   when `if_value` is `regex:<expr>`. In the regex case the replacement may
//!   reference capture groups (`$1`, `${name}`), expanded after placeholder
//!   substitution (`$` characters coming from placeholder values are literal).
//!   Conditional replacements never create missing keys. An invalid regex
//!   skips that replacement (logged) instead of failing the whole file.
//! * Unconditional replacements create the target when it does not exist,
//!   except for the `file` parser and through `*` wildcards.
//! * Replacements are applied in order, each one seeing the result of the
//!   previous ones. An empty `match` is ignored.
//!
//! # Formats
//!
//! * `properties`, `ini`, `file`: line based, untouched lines are kept byte
//!   for byte (comments, blank lines, order, separators). Files that are not
//!   valid UTF-8 are processed as Latin-1 so they are not corrupted.
//! * `yaml` (`yml`), `json`: parsed and re-serialised (key order is kept,
//!   YAML comments are lost). After substitution a string `replace_with` that
//!   looks like an integer (no leading zero, fits 64 bits) or a decimal whose
//!   textual form round-trips (`1.5` but not `1.50`) becomes a number, and
//!   `true` / `false` become booleans; anything else stays a string.
//! * `xml`: parsed into a lossless tree; only the modified elements are
//!   rewritten.
//!
//! CRLF line endings and a UTF-8 BOM are preserved. Invalid YAML/JSON/XML
//! returns an error; nothing in this module panics on malformed input.

// The boot sequence is the only (non test) caller of `apply`.

mod file;
mod ini;
mod json;
mod path;
mod placeholders;
mod properties;
mod text;
mod xml;
mod yaml;

#[cfg(test)]
mod tests;

use anyhow::{Context as _, bail};
use regex::Regex;
use serde_json::Value;

use crate::server::config::ConfigurationFileReplacement;

/// Values available to `{{...}}` placeholders.
pub struct Context<'a> {
    /// The server configuration (`settings` object) as JSON.
    pub server: &'a serde_json::Value,
    /// The daemon configuration as JSON, with secrets removed (the result
    /// ends up in files readable by the server owner).
    pub config: &'a serde_json::Value,
}

/// Applies `replacements` to `content` using the parser named `parser`
/// (`file`, `properties`, `ini`, `yaml`, `json`, `xml`). `content` is `None`
/// when the file does not exist yet.
///
/// Errors (unknown parser, undecodable or unparsable document) concern the
/// whole file: the caller then leaves it untouched. Individual replacements
/// that cannot be used are skipped instead.
pub fn apply(
    parser: &str,
    content: Option<&[u8]>,
    replacements: &[ConfigurationFileReplacement],
    ctx: &Context<'_>,
) -> anyhow::Result<Vec<u8>> {
    let kind = ParserKind::from_name(parser)?;
    let replacements: Vec<Replacement> = replacements.iter().filter_map(|r| Replacement::prepare(r, ctx)).collect();
    let doc = text::Document::decode(content, kind.is_line_based())
        .with_context(|| format!("cannot read configuration file for the `{}` parser", kind.name()))?;

    let body = match kind {
        ParserKind::File => file::apply(&doc.body, doc.newline, &replacements),
        ParserKind::Properties => properties::apply(&doc.body, doc.newline, &replacements),
        ParserKind::Ini => ini::apply(&doc.body, doc.newline, &replacements),
        ParserKind::Yaml => text::with_newline(yaml::apply(&doc.body, &replacements)?, doc.newline),
        ParserKind::Json => text::with_newline(json::apply(&doc.body, &replacements)?, doc.newline),
        ParserKind::Xml => xml::apply(&doc.body, doc.newline, &replacements)?,
    };
    Ok(doc.encode(&body))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ParserKind {
    File,
    Properties,
    Ini,
    Yaml,
    Json,
    Xml,
}

impl ParserKind {
    fn from_name(name: &str) -> anyhow::Result<Self> {
        Ok(match name.trim().to_ascii_lowercase().as_str() {
            "file" => Self::File,
            "properties" => Self::Properties,
            "ini" => Self::Ini,
            "yaml" | "yml" => Self::Yaml,
            "json" => Self::Json,
            "xml" => Self::Xml,
            _ => bail!("unsupported configuration file parser `{name}`"),
        })
    }

    fn name(self) -> &'static str {
        match self {
            Self::File => "file",
            Self::Properties => "properties",
            Self::Ini => "ini",
            Self::Yaml => "yaml",
            Self::Json => "json",
            Self::Xml => "xml",
        }
    }

    /// Line based parsers edit lines in place and accept non UTF-8 files
    /// (decoded as Latin-1).
    fn is_line_based(self) -> bool {
        matches!(self, Self::File | Self::Properties | Self::Ini)
    }
}

/// When a replacement applies.
#[derive(Debug)]
pub(crate) enum Condition {
    /// No `if_value`.
    Always,
    /// `if_value`: exact comparison with the current textual value.
    Equals(String),
    /// `if_value` = `regex:<expr>`, searched in the current textual value.
    Regex(Regex),
}

/// A replacement ready to be applied: placeholders already substituted and
/// the condition compiled.
#[derive(Debug)]
pub(crate) struct Replacement {
    /// The `match` expression, interpreted by each parser.
    pub key: String,
    pub condition: Condition,
    /// `replace_with` after placeholder substitution.
    pub value: Value,
    /// `replace_with` was a JSON string (eligible for typed conversion).
    pub from_string: bool,
}

impl Replacement {
    fn prepare(raw: &ConfigurationFileReplacement, ctx: &Context<'_>) -> Option<Self> {
        if raw.match_.trim().is_empty() {
            tracing::warn!("ignoring configuration replacement with an empty match");
            return None;
        }
        let condition = match raw.if_value.as_deref() {
            None => Condition::Always,
            Some(v) => match v.strip_prefix("regex:") {
                Some(expr) => match Regex::new(expr) {
                    Ok(re) => Condition::Regex(re),
                    Err(err) => {
                        tracing::warn!(r#match = %raw.match_, error = %err, "ignoring configuration replacement with an invalid regex");
                        return None;
                    }
                },
                None => Condition::Equals(v.to_owned()),
            },
        };
        // With a regex condition the value is later used as a capture
        // expansion template, where `$` is special: `$` coming from
        // placeholder values must stay literal.
        let escape_dollar = matches!(condition, Condition::Regex(_));
        let (value, from_string) = match &raw.replace_with {
            Value::String(s) => (Value::String(placeholders::substitute(s, ctx, escape_dollar)), true),
            other => (other.clone(), false),
        };
        Some(Self { key: raw.match_.clone(), condition, value, from_string })
    }

    /// The replacement has an `if_value` (it never creates missing targets).
    pub fn is_conditional(&self) -> bool {
        !matches!(self.condition, Condition::Always)
    }

    /// New textual value of a target whose current value is `current`
    /// (`None` when the target does not exist), or `None` when the
    /// replacement does not apply to it.
    pub fn text_for(&self, current: Option<&str>) -> Option<String> {
        match &self.condition {
            Condition::Always => Some(value_to_text(&self.value)),
            Condition::Equals(expected) => (current? == expected).then(|| value_to_text(&self.value)),
            // The regex is not anchored: it may match anywhere in the current
            // value (`^...$` restricts it to the whole value). The result is
            // the template expanded with the captures of the first match, and
            // it replaces the whole current value, not only the matched part.
            Condition::Regex(re) => {
                let caps = re.captures(current?)?;
                Some(match &self.value {
                    Value::String(template) => {
                        let mut out = String::new();
                        caps.expand(template, &mut out);
                        out
                    }
                    other => value_to_text(other),
                })
            }
        }
    }

    /// Like [`Self::text_for`] but returns a typed JSON value (see the module
    /// documentation for the typing rules).
    pub fn typed_for(&self, current: Option<&str>) -> Option<Value> {
        if self.from_string {
            self.text_for(current).map(|s| typed_value(&s))
        } else {
            self.text_for(current).map(|_| self.value.clone())
        }
    }
}

/// Renders a JSON value as raw text (strings without quotes, null as empty).
pub(crate) fn value_to_text(value: &Value) -> String {
    match value {
        Value::Null => String::new(),
        Value::String(s) => s.clone(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        other => other.to_string(),
    }
}

/// Converts a substituted string to a number / bool when it unambiguously
/// is one, so that `"{{server.build.default.port}}"` is written as `25565`.
pub(crate) fn typed_value(s: &str) -> Value {
    match s {
        "true" => return Value::Bool(true),
        "false" => return Value::Bool(false),
        _ => {}
    }
    let digits = s.strip_prefix('-').unwrap_or(s);
    // ASCII digits without a leading zero: `007` stays a string, since a
    // number would lose the zeros.
    let plain = |d: &str| !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit()) && (d == "0" || !d.starts_with('0'));
    // Integers try `i64` first for negative values, then `u64` for the largest
    // positive ones; anything bigger stays a string. Decimals (the `else`
    // branch) must round-trip textually, so `1.20` (such as a version number)
    // stays a string instead of becoming `1.2`.
    if plain(digits) {
        if let Ok(i) = s.parse::<i64>() {
            return Value::from(i);
        }
        if let Ok(u) = s.parse::<u64>() {
            return Value::from(u);
        }
    } else if let Some((int, frac)) = digits.split_once('.')
        && plain(int)
        && !frac.is_empty()
        && frac.bytes().all(|b| b.is_ascii_digit())
        && let Some(n) = s.parse::<f64>().ok().and_then(serde_json::Number::from_f64)
        && n.to_string() == s
    {
        return Value::Number(n);
    }
    Value::String(s.to_owned())
}
