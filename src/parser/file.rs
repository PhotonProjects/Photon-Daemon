//! `file` parser: plain line replacement.
//!
//! Every line starting with `match` (exact prefix of the raw line, leading
//! whitespace included) is replaced entirely by the resolved `replace_with`.
//! With `if_value`, the condition is evaluated against the whole line. Lines
//! are never appended.

use super::Replacement;
use super::text::Lines;

pub(crate) fn apply(body: &str, newline: &'static str, replacements: &[Replacement]) -> String {
    let mut lines = Lines::parse(body, newline);
    for rep in replacements {
        let mut matched = false;
        // Every matching line is rewritten, not only the first one.
        for line in lines.lines.iter_mut().filter(|l| l.content.starts_with(rep.key.as_str())) {
            matched = true;
            if let Some(new) = rep.text_for(Some(&line.content)) {
                line.content = new;
            }
        }
        if !matched {
            tracing::debug!(r#match = %rep.key, "file configuration replacement matched no line");
        }
    }
    lines.render()
}
