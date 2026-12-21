//! `json` parser: path based replacements, pretty printed output (4 spaces,
//! original key order, which relies on the `preserve_order` feature of
//! `serde_json`). The original formatting is not kept.

use anyhow::{Context as _, Result};
use serde::Serialize;
use serde_json::Value;

use super::Replacement;
use super::path::{self, Kind, Tree};

pub(crate) fn apply(body: &str, replacements: &[Replacement]) -> Result<String> {
    let mut root: Value = if body.trim().is_empty() {
        Value::Object(serde_json::Map::new())
    } else {
        serde_json::from_str(body).context("invalid JSON document")?
    };
    // A `null` document is treated as an empty one.
    if root.is_null() {
        root = Value::Object(serde_json::Map::new());
    }
    for rep in replacements {
        let segments = path::parse(rep.key.trim());
        if segments.is_empty() {
            continue;
        }
        if path::apply(&mut root, &segments, rep)? == 0 {
            tracing::debug!(r#match = %rep.key, "JSON configuration replacement matched nothing");
        }
    }

    let mut out = Vec::with_capacity(body.len() + 64);
    let mut ser =
        serde_json::Serializer::with_formatter(&mut out, serde_json::ser::PrettyFormatter::with_indent(b"    "));
    root.serialize(&mut ser).context("cannot serialize JSON document")?;
    let mut out = String::from_utf8(out).context("serialized JSON is not UTF-8")?;
    // The serializer emits no final newline: add one when the source had one
    // or the file is new.
    if body.trim().is_empty() || body.ends_with('\n') {
        out.push('\n');
    }
    Ok(out)
}

impl Tree for Value {
    fn null() -> Self {
        Value::Null
    }

    fn new_map() -> Self {
        Value::Object(serde_json::Map::new())
    }

    fn new_seq() -> Self {
        Value::Array(Vec::new())
    }

    fn kind(&self) -> Kind {
        match self {
            Value::Object(_) => Kind::Map,
            Value::Array(_) => Kind::Seq,
            Value::Null => Kind::Null,
            _ => Kind::Scalar,
        }
    }

    fn scalar_text(&self) -> Option<String> {
        match self {
            Value::Object(_) | Value::Array(_) => None,
            other => Some(super::value_to_text(other)),
        }
    }

    fn has_key(&self, key: &str) -> bool {
        self.as_object().is_some_and(|m| m.contains_key(key))
    }

    fn key_mut(&mut self, key: &str) -> Option<&mut Self> {
        self.as_object_mut()?.get_mut(key)
    }

    fn insert_key(&mut self, key: &str, value: Self) -> Option<&mut Self> {
        let map = self.as_object_mut()?;
        map.insert(key.to_owned(), value);
        map.get_mut(key)
    }

    fn seq_len(&self) -> usize {
        self.as_array().map_or(0, Vec::len)
    }

    fn index_mut(&mut self, index: usize) -> Option<&mut Self> {
        self.as_array_mut()?.get_mut(index)
    }

    fn push(&mut self, value: Self) -> Option<&mut Self> {
        let items = self.as_array_mut()?;
        items.push(value);
        items.last_mut()
    }

    fn children_mut(&mut self) -> Vec<&mut Self> {
        match self {
            Value::Object(map) => map.values_mut().collect(),
            Value::Array(items) => items.iter_mut().collect(),
            _ => Vec::new(),
        }
    }

    fn from_json(value: serde_json::Value) -> Result<Self> {
        Ok(value)
    }
}
