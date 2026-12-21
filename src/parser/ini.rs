//! `ini` parser.
//!
//! `match` is `section.key` or `[section].key`; a match without section part
//! targets top-level keys (before the first section). Section names may
//! contain dots (`/Script/Engine.GameSession.MaxPlayers`): the split point is
//! chosen among the sections that exist in the file (preferring one that
//! already holds the key, then the longest section name), falling back to the
//! last dot.
//!
//! Matching keys are rewritten in place keeping indentation, key and the
//! spacing around the separator (`key=value`, `key = value`); the whole rest
//! of the line is the value (inline comments are not interpreted since values
//! may contain `;` or `#`). Every key occurrence is updated, in every section
//! with that name. Missing keys are added after the last entry of their
//! section, mirroring the separator style of the section (or of the file);
//! missing sections are appended at the end of the file.

use super::Replacement;
use super::text::Lines;

pub(crate) fn apply(body: &str, newline: &'static str, replacements: &[Replacement]) -> String {
    let mut lines = Lines::parse(body, newline);
    for rep in replacements {
        apply_one(&mut lines, rep);
    }
    lines.render()
}

#[derive(Debug)]
enum Kind {
    Other,
    Section(String),
    Pair {
        key: String,
        value: String,
        /// Byte offset where the value starts (everything before is kept).
        value_start: usize,
        /// Separator with its surrounding spaces, e.g. `" = "`.
        separator: String,
    },
}

fn classify(line: &str) -> Kind {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with(';') || trimmed.starts_with('#') {
        return Kind::Other;
    }
    if let Some(rest) = trimmed.strip_prefix('[')
        && let Some(end) = rest.find(']')
    {
        return Kind::Section(rest[..end].trim().to_owned());
    }
    let Some(sep) = line.find('=').or_else(|| line.find(':')) else {
        return Kind::Other;
    };
    let key = line[..sep].trim();
    if key.is_empty() {
        return Kind::Other;
    }
    let key_end = line[..sep].trim_end().len();
    let after = &line[sep + 1..];
    let value_start = sep + 1 + (after.len() - after.trim_start_matches([' ', '\t']).len());
    Kind::Pair {
        key: key.to_owned(),
        value: line[value_start..].trim_end().to_owned(),
        value_start,
        separator: line[key_end..value_start].to_owned(),
    }
}

/// A region of lines holding the keys of one section occurrence.
struct Region {
    /// Index of the header line (`None` for the top-level region).
    header: Option<usize>,
    name: Option<String>,
    /// Lines `start..end` (after the header).
    start: usize,
    end: usize,
}

fn regions(kinds: &[Kind]) -> Vec<Region> {
    let mut out = vec![Region { header: None, name: None, start: 0, end: kinds.len() }];
    for (i, kind) in kinds.iter().enumerate() {
        if let Kind::Section(name) = kind {
            if let Some(last) = out.last_mut() {
                last.end = i;
            }
            out.push(Region { header: Some(i), name: Some(name.clone()), start: i + 1, end: kinds.len() });
        }
    }
    out
}

fn has_key(kinds: &[Kind], region: &Region, key: &str) -> bool {
    kinds[region.start..region.end].iter().any(|k| matches!(k, Kind::Pair { key: k, .. } if k == key))
}

/// Splits `path` into (section, key).
fn split_target(path: &str, kinds: &[Kind], regions: &[Region]) -> Option<(Option<String>, String)> {
    if let Some(rest) = path.strip_prefix('[') {
        let end = rest.find(']')?;
        let key = rest[end + 1..].strip_prefix('.').unwrap_or(&rest[end + 1..]).trim();
        return (!key.is_empty()).then(|| (Some(rest[..end].trim().to_owned()), key.to_owned()));
    }
    if !path.contains('.') {
        return Some((None, path.to_owned()));
    }
    let mut best: Option<(usize, bool)> = None; // (dot position, key exists)
    for (pos, _) in path.match_indices('.') {
        let (section, key) = (&path[..pos], &path[pos + 1..]);
        let matching: Vec<&Region> = regions.iter().filter(|r| r.name.as_deref() == Some(section)).collect();
        if matching.is_empty() || key.is_empty() {
            continue;
        }
        let exists = matching.iter().any(|r| has_key(kinds, r, key));
        // Later dots mean longer section names: prefer them unless the key
        // only exists with an earlier split.
        if best.is_none_or(|(_, best_exists)| exists || !best_exists) {
            best = Some((pos, exists));
        }
    }
    let pos = match best {
        Some((pos, _)) => pos,
        None => path.rfind('.')?,
    };
    let key = &path[pos + 1..];
    (!key.is_empty()).then(|| (Some(path[..pos].to_owned()), key.to_owned()))
}

fn apply_one(lines: &mut Lines, rep: &Replacement) {
    let kinds: Vec<Kind> = lines.lines.iter().map(|l| classify(&l.content)).collect();
    let regions = regions(&kinds);
    let Some((section, key)) = split_target(rep.key.trim(), &kinds, &regions) else {
        tracing::debug!(r#match = %rep.key, "invalid INI configuration match");
        return;
    };
    let targets: Vec<&Region> = regions.iter().filter(|r| r.name == section).collect();

    let mut found = false;
    for region in &targets {
        for i in region.start..region.end {
            if let Kind::Pair { key: k, value, value_start, .. } = &kinds[i]
                && *k == key
            {
                found = true;
                if let Some(new) = rep.text_for(Some(value)) {
                    let line = &mut lines.lines[i];
                    line.content = format!("{}{}", &line.content[..*value_start], single_line(&new));
                }
            }
        }
    }
    if found || rep.is_conditional() {
        return;
    }
    let Some(new) = rep.text_for(None) else { return };

    match targets.first() {
        Some(region) => {
            let entry = format!("{key}{}{}", separator_for(&kinds, Some(region)), single_line(&new));
            let last_pair = (region.start..region.end).rev().find(|&i| matches!(kinds[i], Kind::Pair { .. }));
            let at = match (last_pair, region.header) {
                (Some(i), _) => i + 1,
                (None, Some(header)) => header + 1,
                // Top-level without any key.
                (None, None) if regions.len() > 1 => 0,
                (None, None) => lines.len(),
            };
            lines.insert(at, entry);
        }
        None => {
            // Missing section, only reachable with a section name.
            let Some(name) = section else { return };
            if lines.lines.last().is_some_and(|l| !l.content.trim().is_empty()) {
                lines.push(String::new());
            }
            lines.push(format!("[{name}]"));
            lines.push(format!("{key}{}{}", separator_for(&kinds, None), single_line(&new)));
        }
    }
}

/// Separator style of the first entry of `region`, else of the file, else `=`.
fn separator_for(kinds: &[Kind], region: Option<&Region>) -> String {
    let in_region = region.map_or(&kinds[..0], |r| &kinds[r.start..r.end]);
    in_region
        .iter()
        .chain(kinds.iter())
        .find_map(|k| match k {
            Kind::Pair { separator, .. } => Some(separator.clone()),
            _ => None,
        })
        .unwrap_or_else(|| "=".to_owned())
}

fn single_line(value: &str) -> String {
    value.replace(['\r', '\n'], " ")
}
