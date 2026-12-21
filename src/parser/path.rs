//! Path expressions for the tree formats (YAML / JSON) and the generic walker
//! applying a replacement to every matching value.
//!
//! Syntax: dot separated keys (`a.b.c`), indexes `a[0].b` or `a.0.b`
//! (numeric keys index arrays, and are plain keys on maps), `*` / `[*]`
//! wildcard (every element of an array / value of a map), `\` escapes the
//! next character (`a\.b` is the single key `a.b`, `\*` a literal `*` key),
//! `["key"]` / `['key']` for bracketed keys.

use anyhow::Result;

use super::Replacement;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Segment {
    /// Map key. A numeric key also indexes sequences.
    Key(String),
    /// `[n]`. Applied to a map, it looks up the key `"n"`.
    Index(usize),
    /// `*` or `[*]`.
    Wildcard,
}

/// Parses a path expression. Never fails: malformed brackets are taken as
/// literal key characters.
pub(crate) fn parse(path: &str) -> Vec<Segment> {
    let mut segments = Vec::new();
    let mut current = String::new();
    // The current key contains escaped characters (so `\*` is not a wildcard
    // and an escaped-only key is not skipped).
    let mut literal = false;
    let mut chars = path.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                current.push(chars.next().unwrap_or('\\'));
                literal = true;
            }
            '.' => flush(&mut segments, &mut current, &mut literal),
            '[' => {
                let rest = chars.as_str();
                match rest.find(']') {
                    Some(end) => {
                        flush(&mut segments, &mut current, &mut literal);
                        segments.push(bracket(rest[..end].trim()));
                        chars = rest[end + 1..].chars();
                    }
                    None => current.push('['),
                }
            }
            _ => current.push(c),
        }
    }
    flush(&mut segments, &mut current, &mut literal);
    segments
}

/// Ends the current key. Empty keys (`a..b`, leading or trailing dots, a dot
/// after `]`) are dropped.
fn flush(segments: &mut Vec<Segment>, current: &mut String, literal: &mut bool) {
    if current.is_empty() && !*literal {
        return;
    }
    let key = std::mem::take(current);
    segments.push(if key == "*" && !*literal { Segment::Wildcard } else { Segment::Key(key) });
    *literal = false;
}

/// Segment for the content of `[...]`: wildcard, index, or a key with
/// optional matching quotes.
fn bracket(inner: &str) -> Segment {
    if inner == "*" {
        return Segment::Wildcard;
    }
    if let Some(index) = parse_index(inner) {
        return Segment::Index(index);
    }
    let unquoted =
        ['"', '\''].iter().find_map(|q| inner.strip_prefix(*q).and_then(|s| s.strip_suffix(*q))).unwrap_or(inner);
    Segment::Key(unquoted.to_owned())
}

/// A non-negative decimal integer made of ASCII digits only (no sign or
/// spaces, unlike `str::parse`, which accepts a leading `+`).
pub(crate) fn parse_index(s: &str) -> Option<usize> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

/// Shape of a node, as far as path walking is concerned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    Map,
    Seq,
    /// Null can be turned into a map or a sequence when creating a path.
    Null,
    Scalar,
}

/// Minimal tree abstraction implemented by the JSON and YAML values.
pub(crate) trait Tree: Sized {
    fn null() -> Self;
    fn new_map() -> Self;
    fn new_seq() -> Self;
    fn kind(&self) -> Kind;
    /// Textual value of a scalar (null is `""`), `None` for containers.
    fn scalar_text(&self) -> Option<String>;
    fn has_key(&self, key: &str) -> bool;
    fn key_mut(&mut self, key: &str) -> Option<&mut Self>;
    /// Appends `key` to a map and returns the new child.
    fn insert_key(&mut self, key: &str, value: Self) -> Option<&mut Self>;
    fn seq_len(&self) -> usize;
    fn index_mut(&mut self, index: usize) -> Option<&mut Self>;
    /// Appends to a sequence and returns the new child.
    fn push(&mut self, value: Self) -> Option<&mut Self>;
    /// Every direct child (map values or sequence items), for wildcards.
    fn children_mut(&mut self) -> Vec<&mut Self>;
    /// Converts a replacement value into a node of this tree.
    fn from_json(value: serde_json::Value) -> Result<Self>;
}

/// Applies `rep` to every value of `root` matching `segments` and returns the
/// number of values written. Unconditional replacements create the missing
/// keys (maps, and arrays when appending at index `len`), except at or below
/// a wildcard.
pub(crate) fn apply<T: Tree>(root: &mut T, segments: &[Segment], rep: &Replacement) -> Result<usize> {
    walk(root, segments, rep, !rep.is_conditional())
}

/// `create` tells whether missing keys may be created on the way down; it is
/// off for conditional replacements and below a wildcard.
fn walk<T: Tree>(node: &mut T, segments: &[Segment], rep: &Replacement, create: bool) -> Result<usize> {
    // End of the path: the target is replaced whatever its type. Containers
    // have no scalar text, so only an unconditional replacement overwrites
    // them.
    let Some((segment, rest)) = segments.split_first() else {
        let current = node.scalar_text();
        return Ok(match rep.typed_for(current.as_deref()) {
            Some(value) => {
                *node = T::from_json(value)?;
                1
            }
            None => 0,
        });
    };
    match segment {
        Segment::Wildcard => {
            let mut count = 0;
            for child in node.children_mut() {
                count += walk(child, rest, rep, false)?;
            }
            Ok(count)
        }
        Segment::Index(index) => descend_index(node, *index, rest, rep, create),
        Segment::Key(key) => match (node.kind(), parse_index(key)) {
            (Kind::Seq, Some(index)) => descend_index(node, index, rest, rep, create),
            (Kind::Seq, None) => Ok(0),
            _ => descend_key(node, key, rest, rep, create),
        },
    }
}

/// Whether the remaining segments can be created from nothing. Index 0 is
/// the only index that exists once a new sequence gets its first item.
fn buildable(rest: &[Segment]) -> bool {
    rest.iter().all(|s| match s {
        Segment::Key(_) => true,
        Segment::Index(i) => *i == 0,
        Segment::Wildcard => false,
    })
}

fn descend_key<T: Tree>(node: &mut T, key: &str, rest: &[Segment], rep: &Replacement, create: bool) -> Result<usize> {
    // Only null becomes a map: an existing scalar or sequence is never
    // clobbered to go deeper. The whole remaining path is checked before
    // creating anything, so a path that cannot be completed leaves no
    // partial structure behind.
    if node.kind() == Kind::Null && create && buildable(rest) {
        *node = T::new_map();
    }
    if node.kind() != Kind::Map {
        return Ok(0);
    }
    if node.has_key(key) {
        return match node.key_mut(key) {
            Some(child) => walk(child, rest, rep, create),
            None => Ok(0),
        };
    }
    if !create || !buildable(rest) {
        return Ok(0);
    }
    match node.insert_key(key, T::null()) {
        Some(child) => walk(child, rest, rep, create),
        None => Ok(0),
    }
}

fn descend_index<T: Tree>(
    node: &mut T,
    index: usize,
    rest: &[Segment],
    rep: &Replacement,
    create: bool,
) -> Result<usize> {
    match node.kind() {
        Kind::Map => descend_key(node, &index.to_string(), rest, rep, create),
        Kind::Null if create && index == 0 && buildable(rest) => {
            *node = T::new_seq();
            match node.push(T::null()) {
                Some(child) => walk(child, rest, rep, create),
                None => Ok(0),
            }
        }
        Kind::Seq => {
            let len = node.seq_len();
            // A missing item can only be appended right at the end (`index ==
            // len`): holes are never filled with nulls.
            if index < len {
                match node.index_mut(index) {
                    Some(child) => walk(child, rest, rep, create),
                    None => Ok(0),
                }
            } else if index == len && create && buildable(rest) {
                match node.push(T::null()) {
                    Some(child) => walk(child, rest, rep, create),
                    None => Ok(0),
                }
            } else {
                Ok(0)
            }
        }
        _ => Ok(0),
    }
}
