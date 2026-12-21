//! Byte level helpers shared by every parser: BOM / encoding handling, line
//! ending detection and a line model that keeps the original terminators.

use anyhow::{Result, bail};

const BOM: &[u8] = b"\xEF\xBB\xBF";

/// A decoded configuration file.
pub(crate) struct Document {
    /// File content without BOM.
    pub body: String,
    /// Line terminator used by the file (`"\r\n"` or `"\n"`), used for the
    /// lines we add or for re-serialised formats.
    pub newline: &'static str,
    bom: bool,
    /// The file was not valid UTF-8 and was decoded byte per byte (Latin-1),
    /// so it must be encoded back the same way.
    latin1: bool,
}

impl Document {
    /// Decodes `content` (`None` = missing file = empty document).
    ///
    /// Invalid UTF-8 is accepted only when `allow_latin1` is set (line based
    /// formats): the file is then decoded as Latin-1 so that untouched bytes
    /// are written back unchanged.
    pub fn decode(content: Option<&[u8]>, allow_latin1: bool) -> Result<Self> {
        let raw = content.unwrap_or_default();
        let (bom, raw) = match raw.strip_prefix(BOM) {
            Some(rest) => (true, rest),
            None => (false, raw),
        };
        let (body, latin1) = match std::str::from_utf8(raw) {
            Ok(s) => (s.to_owned(), false),
            Err(_) if allow_latin1 => {
                tracing::debug!("configuration file is not valid UTF-8, processing it as Latin-1");
                (raw.iter().map(|&b| char::from(b)).collect(), true)
            }
            Err(e) => bail!("file is not valid UTF-8 (invalid data at byte {})", e.valid_up_to()),
        };
        let newline = detect_newline(&body);
        Ok(Self { body, newline, bom, latin1 })
    }

    /// Encodes `body` back to bytes, restoring the BOM and the encoding.
    pub fn encode(&self, body: &str) -> Vec<u8> {
        let mut out = Vec::with_capacity(body.len() + BOM.len());
        if self.bom {
            out.extend_from_slice(BOM);
        }
        if self.latin1 {
            let mut buf = [0u8; 4];
            for c in body.chars() {
                match u8::try_from(u32::from(c)) {
                    Ok(b) => out.push(b),
                    // Characters introduced by a replacement that do not fit
                    // in Latin-1 are written as UTF-8.
                    Err(_) => out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes()),
                }
            }
        } else {
            out.extend_from_slice(body.as_bytes());
        }
        out
    }
}

/// Line terminator of the first line of `s` (`"\n"` when there is none).
/// Re-serialised formats use it for every line; line based formats keep the
/// existing terminators and only use it for added lines.
pub(crate) fn detect_newline(s: &str) -> &'static str {
    match s.find('\n') {
        Some(i) if s[..i].ends_with('\r') => "\r\n",
        _ => "\n",
    }
}

/// Converts the `\n` line endings produced by a serializer to `newline`.
/// Existing `\r\n` pairs are normalised first so they are not turned into
/// `\r\r\n`.
pub(crate) fn with_newline(s: String, newline: &str) -> String {
    if newline == "\n" { s } else { s.replace("\r\n", "\n").replace('\n', newline) }
}

/// A physical line and its original terminator (`""` for a last line without
/// terminator).
#[derive(Debug, Clone)]
pub(crate) struct Line {
    pub content: String,
    pub ending: &'static str,
}

/// A file as a list of lines, rendered back byte for byte when untouched.
pub(crate) struct Lines {
    pub lines: Vec<Line>,
    /// Terminator given to inserted lines (the file's own, see
    /// [`detect_newline`]).
    newline: &'static str,
}

impl Lines {
    pub fn parse(body: &str, newline: &'static str) -> Self {
        let mut lines = Vec::new();
        let mut rest = body;
        while !rest.is_empty() {
            match rest.find('\n') {
                Some(i) => {
                    let (content, ending) = match rest[..i].strip_suffix('\r') {
                        Some(content) => (content, "\r\n"),
                        None => (&rest[..i], "\n"),
                    };
                    lines.push(Line { content: content.to_owned(), ending });
                    rest = &rest[i + 1..];
                }
                None => {
                    lines.push(Line { content: rest.to_owned(), ending: "" });
                    break;
                }
            }
        }
        Self { lines, newline }
    }

    pub fn len(&self) -> usize {
        self.lines.len()
    }

    /// Inserts a new line before index `at` (`at == len()` appends).
    pub fn insert(&mut self, at: usize, content: String) {
        let at = at.min(self.lines.len());
        // Appending after a last line without terminator: give that line one,
        // otherwise both would be rendered on the same line. The new line is
        // always terminated.
        if at == self.lines.len()
            && let Some(last) = self.lines.last_mut()
            && last.ending.is_empty()
        {
            last.ending = self.newline;
        }
        self.lines.insert(at, Line { content, ending: self.newline });
    }

    pub fn push(&mut self, content: String) {
        self.insert(self.lines.len(), content);
    }

    pub fn render(&self) -> String {
        let mut out = String::with_capacity(self.lines.iter().map(|l| l.content.len() + 2).sum());
        for line in &self.lines {
            out.push_str(&line.content);
            out.push_str(line.ending);
        }
        out
    }
}
