//! `yaml` parser: path based replacements on a `serde_yaml` tree. Mapping
//! order is kept; comments are lost on re-serialisation, and quoting and
//! layout follow the serializer's style.
//!
//! Tagged values (`!custom`) are looked through, so paths traverse them. The
//! tag of a container is kept, but a replaced value loses its tag.

use anyhow::{Context as _, Result};
use serde_yaml::{Mapping, Value};

use super::Replacement;
use super::path::{self, Kind, Tree};

pub(crate) fn apply(body: &str, replacements: &[Replacement]) -> Result<String> {
    let mut root: Value = if body.trim().is_empty() {
        Value::Mapping(Mapping::new())
    } else {
        serde_yaml::from_str(body).context("invalid YAML document")?
    };
    if root.is_null() {
        // Only comments, or `~`.
        root = Value::Mapping(Mapping::new());
    }
    for rep in replacements {
        let segments = path::parse(rep.key.trim());
        if segments.is_empty() {
            continue;
        }
        if path::apply(&mut root, &segments, rep)? == 0 {
            tracing::debug!(r#match = %rep.key, "YAML configuration replacement matched nothing");
        }
    }
    serde_yaml::to_string(&root).context("cannot serialize YAML document")
}

fn untag(value: &Value) -> &Value {
    match value {
        Value::Tagged(tagged) => untag(&tagged.value),
        other => other,
    }
}

fn untag_mut(value: &mut Value) -> &mut Value {
    match value {
        Value::Tagged(tagged) => untag_mut(&mut tagged.value),
        other => other,
    }
}

/// YAML keys may be strings, numbers or booleans; they are compared through
/// their textual form.
fn key_matches(key: &Value, wanted: &str) -> bool {
    match untag(key) {
        Value::String(s) => s == wanted,
        Value::Number(n) => n.to_string() == wanted,
        Value::Bool(b) => b.to_string() == wanted,
        _ => false,
    }
}

impl Tree for Value {
    fn null() -> Self {
        Value::Null
    }

    fn new_map() -> Self {
        Value::Mapping(Mapping::new())
    }

    fn new_seq() -> Self {
        Value::Sequence(Vec::new())
    }

    fn kind(&self) -> Kind {
        match untag(self) {
            Value::Mapping(_) => Kind::Map,
            Value::Sequence(_) => Kind::Seq,
            Value::Null => Kind::Null,
            _ => Kind::Scalar,
        }
    }

    fn scalar_text(&self) -> Option<String> {
        match untag(self) {
            Value::Null => Some(String::new()),
            Value::Bool(b) => Some(b.to_string()),
            Value::Number(n) => Some(n.to_string()),
            Value::String(s) => Some(s.clone()),
            _ => None,
        }
    }

    fn has_key(&self, key: &str) -> bool {
        untag(self).as_mapping().is_some_and(|m| m.keys().any(|k| key_matches(k, key)))
    }

    fn key_mut(&mut self, key: &str) -> Option<&mut Self> {
        untag_mut(self).as_mapping_mut()?.iter_mut().find(|(k, _)| key_matches(k, key)).map(|(_, v)| v)
    }

    // Keys created by replacements are always strings.
    fn insert_key(&mut self, key: &str, value: Self) -> Option<&mut Self> {
        let map = untag_mut(self).as_mapping_mut()?;
        map.insert(Value::String(key.to_owned()), value);
        map.get_mut(key)
    }

    fn seq_len(&self) -> usize {
        untag(self).as_sequence().map_or(0, Vec::len)
    }

    fn index_mut(&mut self, index: usize) -> Option<&mut Self> {
        untag_mut(self).as_sequence_mut()?.get_mut(index)
    }

    fn push(&mut self, value: Self) -> Option<&mut Self> {
        let items = untag_mut(self).as_sequence_mut()?;
        items.push(value);
        items.last_mut()
    }

    fn children_mut(&mut self) -> Vec<&mut Self> {
        match untag_mut(self) {
            Value::Mapping(map) => map.values_mut().collect(),
            Value::Sequence(items) => items.iter_mut().collect(),
            _ => Vec::new(),
        }
    }

    fn from_json(value: serde_json::Value) -> Result<Self> {
        serde_yaml::to_value(value).context("cannot convert replacement value to YAML")
    }
}
