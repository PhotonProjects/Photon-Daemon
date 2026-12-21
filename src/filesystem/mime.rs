//! MIME type detection for the file manager.
//!
//! The Panel decides whether a file can be opened in the editor from its MIME
//! type, so anything that looks like text must be reported as `text/*` (or a
//! well known textual `application/*` type), never as
//! `application/octet-stream`.

/// Number of leading bytes inspected.
pub(crate) const SAMPLE_SIZE: usize = 512;

// `inode/*` types follow the names used by `file --mime-type`.
pub(crate) const DIRECTORY: &str = "inode/directory";
pub(crate) const SYMLINK: &str = "inode/symlink";
pub(crate) const EMPTY: &str = "inode/x-empty";
pub(crate) const BINARY: &str = "application/octet-stream";

/// Textual `application/*` types accepted from the extension database.
const TEXTUAL_APPLICATION_TYPES: &[&str] = &[
    "application/json",
    "application/xml",
    "application/javascript",
    "application/x-javascript",
    "application/yaml",
    "application/x-yaml",
    "application/toml",
    "application/x-sh",
];

/// Text encoding guessed from a sample, reported as the `charset` of
/// `text/plain`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Text {
    Utf8,
    Utf16Le,
    Utf16Be,
    Latin1,
}

/// Detects the MIME type of a regular file from its name and its first bytes
/// (`sample`, empty for an empty file).
pub(crate) fn detect(name: &str, sample: &[u8]) -> String {
    if sample.is_empty() {
        return EMPTY.to_owned();
    }
    if let Some(text) = text_kind(sample) {
        // Text based formats recognised by their content (scripts, HTML...).
        if let Some(kind) = infer::get(sample)
            && kind.mime_type().starts_with("text/")
        {
            return kind.mime_type().to_owned();
        }
        if let Some(guess) = textual_guess(name) {
            return guess.to_owned();
        }
        return match text {
            Text::Utf8 => "text/plain; charset=utf-8",
            Text::Utf16Le => "text/plain; charset=utf-16le",
            Text::Utf16Be => "text/plain; charset=utf-16be",
            Text::Latin1 => "text/plain; charset=iso-8859-1",
        }
        .to_owned();
    }
    match infer::get(sample) {
        // A jar is a zip archive; report it as such only when the extension
        // says so, since the content alone cannot tell them apart.
        Some(kind) if kind.mime_type() == "application/zip" && has_extension(name, "jar") => {
            "application/jar".to_owned()
        }
        Some(kind) => kind.mime_type().to_owned(),
        None => BINARY.to_owned(),
    }
}

/// MIME type for the extension of `name`, if it is a textual one.
fn textual_guess(name: &str) -> Option<&'static str> {
    let guess = mime_guess::from_path(name).first_raw()?;
    (guess.starts_with("text/") || TEXTUAL_APPLICATION_TYPES.contains(&guess)).then_some(guess)
}

/// Case-insensitive extension check; a bare `.ext` (hidden file without a
/// stem) does not count.
fn has_extension(name: &str, ext: &str) -> bool {
    name.rsplit_once('.').is_some_and(|(stem, e)| !stem.is_empty() && e.eq_ignore_ascii_case(ext))
}

/// Returns the text encoding of `sample` when it looks like text.
fn text_kind(sample: &[u8]) -> Option<Text> {
    if sample.starts_with(&[0xff, 0xfe]) {
        return Some(Text::Utf16Le);
    }
    if sample.starts_with(&[0xfe, 0xff]) {
        return Some(Text::Utf16Be);
    }
    if sample.contains(&0) {
        return None;
    }
    match std::str::from_utf8(sample) {
        Ok(_) => Some(Text::Utf8),
        // The sample may end in the middle of a multi-byte character.
        Err(err) if err.error_len().is_none() => Some(Text::Utf8),
        // Legacy 8-bit encodings: accept when no binary control byte shows up
        // (random binary data contains some almost surely within 512 bytes).
        Err(_) => (!sample.iter().any(|&b| is_binary_control(b))).then_some(Text::Latin1),
    }
}

/// Control bytes (C0 and DEL) that do not occur in text. Tab, line feed,
/// vertical tab, form feed, carriage return and escape (`0x1b`, used by ANSI
/// colour codes in logs) are allowed.
fn is_binary_control(b: u8) -> bool {
    matches!(b, 0x00..=0x08 | 0x0e..=0x1a | 0x1c..=0x1f | 0x7f)
}

/// MIME type of special files.
pub(crate) fn special(kind: rustix::fs::FileType) -> &'static str {
    use rustix::fs::FileType;
    match kind {
        FileType::Directory => DIRECTORY,
        FileType::Symlink => SYMLINK,
        FileType::Fifo => "inode/fifo",
        FileType::Socket => "inode/socket",
        FileType::CharacterDevice => "inode/chardevice",
        FileType::BlockDevice => "inode/blockdevice",
        _ => BINARY,
    }
}
