//! `xml` parser.
//!
//! The document is read with `quick-xml` into a lossless tree: every node
//! keeps its raw source text, so untouched parts (declaration, doctype,
//! comments, attributes quoting, whitespace, entities) are written back byte
//! for byte and only the modified tags/text are regenerated.
//!
//! `match` is an element path: `Root/Child/Leaf` (a leading `/` or `./` is
//! accepted; `.` is the separator when the path has no `/`). The first step
//! matches the document element. Steps may be `*` (any element) and carry
//! predicates: `[@attr='value']`, `[@attr]`, `[n]` (1-based position). A
//! terminal `@attr` step (or `Leaf@attr`) targets an attribute instead of the
//! text. Element names without prefix also match prefixed elements by local
//! name.
//!
//! The text (or attribute) of every match is set. For `if_value`, the current
//! text is compared trimmed. When nothing matches, an unconditional
//! replacement creates the missing elements (wildcard-free paths only;
//! predicates may only select existing elements) with an indentation
//! consistent with the document. A missing / blank file gets an XML
//! declaration and the document element.

use std::borrow::Cow;
use std::ops::Range;

use anyhow::{Result, anyhow, bail};
use quick_xml::escape::{escape, partial_escape, unescape};
use quick_xml::events::{BytesStart, Event};
use quick_xml::reader::Reader;

use super::Replacement;

const DECLARATION: &str = r#"<?xml version="1.0" encoding="utf-8"?>"#;
/// Maximum element nesting accepted (protects the recursive tree walks).
const MAX_DEPTH: usize = 512;

pub(crate) fn apply(body: &str, newline: &'static str, replacements: &[Replacement]) -> Result<String> {
    let mut doc = parse(body)?;
    let unit = indent_unit(&doc);
    for rep in replacements {
        let xpath = match XPath::parse(rep.key.trim()) {
            Ok(xpath) => xpath,
            Err(err) => {
                tracing::warn!(r#match = %rep.key, error = %err, "ignoring invalid XML configuration path");
                continue;
            }
        };
        let attribute = xpath.attribute.as_deref();
        let matches = find(&doc, &xpath.steps);
        let mut written = 0usize;
        for path in &matches {
            if let Some(el) = element_at_mut(&mut doc, path)
                && el.set(attribute, rep)
            {
                written += 1;
            }
        }
        if matches.is_empty()
            && !rep.is_conditional()
            && let Some(el) = create(&mut doc, &xpath.steps, &unit, newline)
            && el.set(attribute, rep)
        {
            written += 1;
        }
        if written == 0 {
            tracing::debug!(r#match = %rep.key, "XML configuration replacement matched nothing");
        }
    }
    let mut out = String::with_capacity(body.len() + 64);
    render(&doc, &mut out);
    Ok(out)
}

#[derive(Debug)]
enum Node {
    Element(Element),
    /// Character data, escaped, as in the source.
    Text(String),
    /// Entity or character reference, as in the source (`&amp;`).
    Ref(String),
    CData {
        /// `<![CDATA[...]]>` as in the source.
        raw: String,
        /// Literal content (CDATA needs no unescaping).
        content: String,
    },
    /// Comment, declaration, processing instruction or doctype, raw.
    Markup(String),
}

impl Node {
    fn is_text(&self) -> bool {
        matches!(self, Node::Text(_) | Node::Ref(_) | Node::CData { .. })
    }
}

#[derive(Debug)]
struct Element {
    /// Qualified name as written (`prefix:local`).
    name: String,
    /// Raw start tag: `<name attr="v">` or `<name/>`.
    start: String,
    self_closing: bool,
    children: Vec<Node>,
    /// Raw end tag (empty when self closing).
    end: String,
}

/// Parses `src` into top-level nodes. Mismatched or unclosed tags and
/// malformed attributes are errors.
fn parse(src: &str) -> Result<Vec<Node>> {
    let mut reader = Reader::from_str(src);
    // A bare `&` (common in hand written game configs) is kept as text
    // instead of failing the whole document.
    reader.config_mut().allow_dangling_amp = true;
    let position = |r: &Reader<&[u8]>| usize::try_from(r.buffer_position()).unwrap_or(usize::MAX);

    // Open elements, innermost last; closed ones move into their parent's
    // children, or into `top` at depth zero.
    let mut stack: Vec<Element> = Vec::new();
    let mut top = Vec::new();
    loop {
        let start = position(&reader);
        let event = reader
            .read_event()
            .map_err(|e| anyhow!("invalid XML document at byte {}: {e}", reader.error_position()))?;
        // Every node keeps the exact source slice its event was read from.
        let raw = src.get(start..position(&reader)).unwrap_or_default().to_owned();
        let node = match event {
            Event::Start(e) => {
                if stack.len() >= MAX_DEPTH {
                    bail!("invalid XML document: elements nested deeper than {MAX_DEPTH} levels");
                }
                check_attributes(&e, start)?;
                let name = e.name().as_ref().to_owned();
                stack.push(Element { name, start: raw, self_closing: false, children: Vec::new(), end: String::new() });
                continue;
            }
            Event::Empty(e) => {
                check_attributes(&e, start)?;
                let name = e.name().as_ref().to_owned();
                Node::Element(Element {
                    name,
                    start: raw,
                    self_closing: true,
                    children: Vec::new(),
                    end: String::new(),
                })
            }
            Event::End(_) => {
                let Some(mut el) = stack.pop() else {
                    bail!("invalid XML document: unexpected closing tag at byte {start}");
                };
                el.end = raw;
                Node::Element(el)
            }
            Event::Text(_) => Node::Text(raw),
            Event::GeneralRef(_) => Node::Ref(raw),
            Event::CData(e) => Node::CData { content: e.into_inner().into_owned(), raw },
            Event::Comment(_) | Event::Decl(_) | Event::PI(_) | Event::DocType(_) => Node::Markup(raw),
            Event::Eof => break,
        };
        match stack.last_mut() {
            Some(parent) => parent.children.push(node),
            None => top.push(node),
        }
    }
    if let Some(el) = stack.last() {
        bail!("invalid XML document: element <{}> is not closed", el.name);
    }
    Ok(top)
}

/// Attributes are parsed lazily by `quick-xml`: validate them eagerly so a
/// malformed tag is reported instead of being silently kept.
fn check_attributes(tag: &BytesStart<'_>, offset: usize) -> Result<()> {
    for attr in tag.attributes() {
        attr.map_err(|e| anyhow!("invalid XML document: bad attribute in the tag at byte {offset}: {e}"))?;
    }
    Ok(())
}

fn render(nodes: &[Node], out: &mut String) {
    for node in nodes {
        match node {
            Node::Element(el) => {
                out.push_str(&el.start);
                if !el.self_closing {
                    render(&el.children, out);
                    out.push_str(&el.end);
                }
            }
            Node::Text(raw) | Node::Ref(raw) | Node::Markup(raw) | Node::CData { raw, .. } => out.push_str(raw),
        }
    }
}

fn unescape_or_raw(raw: &str) -> String {
    unescape(raw).map(Cow::into_owned).unwrap_or_else(|_| raw.to_owned())
}

fn is_blank(s: &str) -> bool {
    s.chars().all(|c| matches!(c, ' ' | '\t' | '\r' | '\n'))
}

/// Location of an attribute inside a raw start tag.
struct AttrSpan {
    name: Range<usize>,
    value: Range<usize>,
    quoted: bool,
}

/// Scans the attributes of a raw start tag (`<name a="1" b='2'>`).
///
/// Attributes are edited in the raw tag so that quoting, spacing and order are
/// kept. Tags come from documents already validated by [`check_attributes`],
/// but the scanner also terminates on malformed input.
fn scan_attributes(tag: &str) -> Vec<AttrSpan> {
    let bytes = tag.as_bytes();
    let len = bytes.len();
    let is_ws = |b: u8| matches!(b, b' ' | b'\t' | b'\r' | b'\n');
    let mut out = Vec::new();
    // Skip `<` and the element name.
    let mut i = 1;
    while i < len && !is_ws(bytes[i]) && bytes[i] != b'/' && bytes[i] != b'>' {
        i += 1;
    }
    loop {
        while i < len && is_ws(bytes[i]) {
            i += 1;
        }
        if i >= len || bytes[i] == b'/' || bytes[i] == b'>' {
            break;
        }
        let name_start = i;
        while i < len && !is_ws(bytes[i]) && !matches!(bytes[i], b'=' | b'/' | b'>') {
            i += 1;
        }
        let name = name_start..i;
        while i < len && is_ws(bytes[i]) {
            i += 1;
        }
        // A name without `=` is not a valid attribute: skip it. An empty name
        // means a stray character, skipped to guarantee progress.
        if i >= len || bytes[i] != b'=' {
            if name.is_empty() {
                i += 1;
            }
            continue;
        }
        i += 1;
        while i < len && is_ws(bytes[i]) {
            i += 1;
        }
        if i < len && matches!(bytes[i], b'"' | b'\'') {
            let quote = bytes[i];
            i += 1;
            let value_start = i;
            while i < len && bytes[i] != quote {
                i += 1;
            }
            out.push(AttrSpan { name, value: value_start..i, quoted: true });
            i += 1;
        } else {
            let value_start = i;
            while i < len && !is_ws(bytes[i]) && bytes[i] != b'>' {
                i += 1;
            }
            out.push(AttrSpan { name, value: value_start..i, quoted: false });
        }
    }
    out
}

impl Element {
    /// A new, empty `<name/>` element.
    fn new(name: &str) -> Self {
        Self {
            name: name.to_owned(),
            start: format!("<{name}/>"),
            self_closing: true,
            children: Vec::new(),
            end: String::new(),
        }
    }

    fn find_attribute(&self, name: &str) -> Option<AttrSpan> {
        scan_attributes(&self.start).into_iter().find(|a| self.start.get(a.name.clone()) == Some(name))
    }

    fn attribute(&self, name: &str) -> Option<String> {
        let span = self.find_attribute(name)?;
        self.start.get(span.value).map(unescape_or_raw)
    }

    /// Sets an attribute in the raw start tag. Existing attributes keep their
    /// quotes; unquoted ones get double quotes; new ones are added before the
    /// closing `>` or `/>`.
    fn set_attribute(&mut self, name: &str, value: &str) {
        // Full escaping (quotes included) is valid in either quote style.
        let escaped = escape(value);
        match self.find_attribute(name) {
            Some(span) if span.quoted => self.start.replace_range(span.value, &escaped),
            Some(span) => self.start.replace_range(span.value, &format!("\"{escaped}\"")),
            None => {
                let head = self.start.strip_suffix('>').unwrap_or(&self.start);
                let head = head.strip_suffix('/').unwrap_or(head);
                let at = head.trim_end().len();
                self.start.insert_str(at, &format!(" {name}=\"{escaped}\""));
            }
        }
    }

    /// Converts `<name/>` into `<name></name>`.
    fn open(&mut self) {
        if !self.self_closing {
            return;
        }
        let head = self.start.strip_suffix("/>").unwrap_or(&self.start).trim_end();
        self.start = format!("{head}>");
        self.end = format!("</{}>", self.name);
        self.self_closing = false;
    }

    /// End of the leading content (children before the first element).
    fn leading_end(&self) -> usize {
        self.children.iter().position(|n| matches!(n, Node::Element(_))).unwrap_or(self.children.len())
    }

    /// Unescaped leading content: text, references and CDATA before the first
    /// child element. Comments are skipped.
    fn text(&self) -> String {
        let mut out = String::new();
        for node in &self.children[..self.leading_end()] {
            match node {
                Node::Text(raw) | Node::Ref(raw) => out.push_str(&unescape_or_raw(raw)),
                Node::CData { content, .. } => out.push_str(content),
                _ => {}
            }
        }
        out
    }

    /// Replaces the leading text nodes (text, references, CDATA) with a single
    /// text node placed where the first one was (or first, if there was none).
    /// Comments and child elements are kept. Only `<`, `>` and `&` need
    /// escaping in text.
    fn set_text(&mut self, value: &str) {
        self.open();
        let end = self.leading_end();
        let at = self.children[..end].iter().position(Node::is_text).unwrap_or(0);
        let mut index = 0;
        self.children.retain(|n| {
            let keep = index >= end || !n.is_text();
            index += 1;
            keep
        });
        self.children.insert(at, Node::Text(partial_escape(value).into_owned()));
    }

    /// Applies `rep` to the text or to `attribute`. Returns whether it applied.
    /// A missing attribute has no current value, so only an unconditional
    /// replacement creates it.
    fn set(&mut self, attribute: Option<&str>, rep: &Replacement) -> bool {
        match attribute {
            Some(name) => {
                let current = self.attribute(name);
                match rep.text_for(current.as_deref()) {
                    Some(value) => {
                        self.set_attribute(name, &value);
                        true
                    }
                    None => false,
                }
            }
            None => {
                let current = self.text();
                match rep.text_for(Some(current.trim())) {
                    Some(value) => {
                        self.set_text(&value);
                        true
                    }
                    None => false,
                }
            }
        }
    }

    /// Appends `child` after the last child element, reusing the sibling
    /// indentation. `indent` is the indentation of `self`. Returns the index
    /// of the new child.
    fn append_child(&mut self, child: Element, indent: &str, unit: &str, newline: &str) -> usize {
        self.open();
        // Whitespace placed before the new child: the one preceding the last
        // existing child element if it spans a line break, else a fresh line
        // indented one level deeper than `self`.
        let separator = self
            .children
            .iter()
            .rposition(|n| matches!(n, Node::Element(_)))
            .and_then(|i| i.checked_sub(1))
            .and_then(|i| match &self.children[i] {
                Node::Text(t) if is_blank(t) && t.contains('\n') => Some(t.clone()),
                _ => None,
            })
            .unwrap_or_else(|| format!("{newline}{indent}{unit}"));
        // Trailing whitespace before the end tag stays last, so the end tag
        // keeps its indentation. Otherwise one is added for it.
        if matches!(self.children.last(), Some(Node::Text(t)) if is_blank(t)) {
            let at = self.children.len() - 1;
            self.children.insert(at, Node::Element(child));
            self.children.insert(at, Node::Text(separator));
            at + 1
        } else {
            self.children.push(Node::Text(separator));
            self.children.push(Node::Element(child));
            self.children.push(Node::Text(format!("{newline}{indent}")));
            self.children.len() - 2
        }
    }
}

/// Indentation of the node at `index`, from the whitespace preceding it.
fn indent_before(nodes: &[Node], index: usize) -> Option<String> {
    match nodes.get(index.checked_sub(1)?)? {
        Node::Text(t) => {
            let (_, last) = t.rsplit_once('\n')?;
            is_blank(last).then(|| last.to_owned())
        }
        _ => None,
    }
}

/// Indentation unit of the document (from the children of the document
/// element), two spaces by default.
fn indent_unit(doc: &[Node]) -> String {
    doc.iter()
        .find_map(|n| match n {
            Node::Element(root) => (0..root.children.len())
                .filter(|&i| matches!(root.children[i], Node::Element(_)))
                .find_map(|i| indent_before(&root.children, i).filter(|s| !s.is_empty())),
            _ => None,
        })
        .unwrap_or_else(|| "  ".to_owned())
}

#[derive(Debug)]
enum Predicate {
    /// `[@name]` or `[@name='value']`.
    Attr(String, Option<String>),
    /// `[n]`, 1-based.
    Position(usize),
}

#[derive(Debug)]
struct Step {
    /// Element name or `*`.
    name: String,
    predicates: Vec<Predicate>,
}

/// Parsed `match` expression: a small XPath subset (see the module
/// documentation).
#[derive(Debug)]
struct XPath {
    steps: Vec<Step>,
    /// Target attribute; `None` targets the element text.
    attribute: Option<String>,
}

/// Splits `s` on `sep`, ignoring separators inside brackets or quotes.
fn split_outside(s: &str, sep: char) -> Vec<&str> {
    let mut parts = Vec::new();
    let (mut depth, mut quote, mut last) = (0usize, None::<char>, 0);
    for (i, c) in s.char_indices() {
        match (quote, c) {
            (Some(q), _) if c == q => quote = None,
            (Some(_), _) => {}
            (None, '\'' | '"') if depth > 0 => quote = Some(c),
            (None, '[') => depth += 1,
            (None, ']') => depth = depth.saturating_sub(1),
            (None, _) if c == sep && depth == 0 => {
                parts.push(&s[last..i]);
                last = i + c.len_utf8();
            }
            _ => {}
        }
    }
    parts.push(&s[last..]);
    parts
}

fn unquote(s: &str) -> &str {
    ['"', '\''].iter().find_map(|q| s.strip_prefix(*q).and_then(|v| v.strip_suffix(*q))).unwrap_or(s)
}

impl XPath {
    fn parse(expr: &str) -> std::result::Result<Self, String> {
        let expr = expr.trim();
        let expr = expr.strip_prefix("./").or_else(|| expr.strip_prefix('/')).unwrap_or(expr);
        // Without any `/` the path is dotted (`Root.Child.Leaf`, the style of
        // the other parsers); with `/` present, dots belong to element names.
        let separator = if split_outside(expr, '/').len() > 1 { '/' } else { '.' };
        let mut steps = Vec::new();
        let mut attribute = None;
        for part in split_outside(expr, separator).into_iter().map(str::trim).filter(|p| !p.is_empty()) {
            if attribute.is_some() {
                return Err("an attribute must be the last step".into());
            }
            if let Some(attr) = part.strip_prefix('@') {
                attribute = Some(attr.trim().to_owned());
                continue;
            }
            let (step, attr) = Step::parse(part)?;
            steps.push(step);
            attribute = attr;
        }
        if steps.is_empty() {
            return Err("the path has no element".into());
        }
        if attribute.as_deref().is_some_and(str::is_empty) {
            return Err("empty attribute name".into());
        }
        Ok(Self { steps, attribute })
    }
}

impl Step {
    /// Parses `name[pred]...[@attr]`, returning an optional trailing attribute.
    fn parse(part: &str) -> std::result::Result<(Self, Option<String>), String> {
        let name_end = part.find(['[', '@']).unwrap_or(part.len());
        let name = part[..name_end].trim();
        if name.is_empty() {
            return Err(format!("missing element name in `{part}`"));
        }
        let mut rest = &part[name_end..];
        let mut predicates = Vec::new();
        while let Some(inner) = rest.strip_prefix('[') {
            let mut quote = None;
            let close = inner
                .char_indices()
                .find(|&(_, c)| match quote {
                    Some(q) => {
                        if c == q {
                            quote = None;
                        }
                        false
                    }
                    None if c == '\'' || c == '"' => {
                        quote = Some(c);
                        false
                    }
                    None => c == ']',
                })
                .map(|(i, _)| i)
                .ok_or_else(|| format!("unclosed predicate in `{part}`"))?;
            predicates.push(Predicate::parse(inner[..close].trim())?);
            rest = inner[close + 1..].trim_start();
        }
        let attribute = match rest.strip_prefix('@') {
            Some(attr) => Some(attr.trim().to_owned()),
            None if rest.is_empty() => None,
            None => return Err(format!("unexpected `{rest}` in `{part}`")),
        };
        Ok((Self { name: name.to_owned(), predicates }, attribute))
    }

    fn matches_name(&self, name: &str) -> bool {
        self.name == "*"
            || self.name == name
            || (!self.name.contains(':') && name.rsplit_once(':').is_some_and(|(_, local)| local == self.name))
    }

    fn is_simple(&self) -> bool {
        self.name != "*" && self.predicates.is_empty()
    }

    /// Indexes of the element nodes of `nodes` selected by this step.
    /// Predicates apply in order, each to the result of the previous one, as
    /// in XPath: `[@a][2]` is the second element having `a`.
    fn select(&self, nodes: &[Node]) -> Vec<usize> {
        let mut selected: Vec<usize> = nodes
            .iter()
            .enumerate()
            .filter_map(|(i, n)| match n {
                Node::Element(el) if self.matches_name(&el.name) => Some(i),
                _ => None,
            })
            .collect();
        for predicate in &self.predicates {
            selected = match predicate {
                Predicate::Position(n) => selected.get(n - 1).copied().into_iter().collect(),
                Predicate::Attr(name, expected) => selected
                    .into_iter()
                    .filter(|&i| match &nodes[i] {
                        Node::Element(el) => {
                            let value = el.attribute(name);
                            match expected {
                                Some(expected) => value.as_deref() == Some(expected.as_str()),
                                None => value.is_some(),
                            }
                        }
                        _ => false,
                    })
                    .collect(),
            };
        }
        selected
    }
}

impl Predicate {
    fn parse(inner: &str) -> std::result::Result<Self, String> {
        if let Some(n) = super::path::parse_index(inner) {
            return if n == 0 { Err("positions start at 1".into()) } else { Ok(Self::Position(n)) };
        }
        let Some(attr) = inner.strip_prefix('@') else {
            return Err(format!("unsupported predicate `[{inner}]`"));
        };
        Ok(match attr.split_once('=') {
            Some((name, value)) => Self::Attr(name.trim().to_owned(), Some(unquote(value.trim()).to_owned())),
            None => Self::Attr(attr.trim().to_owned(), None),
        })
    }
}

/// Index paths of every element matching `steps` (the first step matches
/// the document element).
fn find(doc: &[Node], steps: &[Step]) -> Vec<Vec<usize>> {
    fn collect(nodes: &[Node], steps: &[Step], prefix: &mut Vec<usize>, out: &mut Vec<Vec<usize>>) {
        let Some((step, rest)) = steps.split_first() else { return };
        for i in step.select(nodes) {
            prefix.push(i);
            if rest.is_empty() {
                out.push(prefix.clone());
            } else if let Node::Element(el) = &nodes[i] {
                collect(&el.children, rest, prefix, out);
            }
            prefix.pop();
        }
    }
    let mut out = Vec::new();
    collect(doc, steps, &mut Vec::new(), &mut out);
    out
}

fn element_at_mut<'a>(nodes: &'a mut [Node], path: &[usize]) -> Option<&'a mut Element> {
    let (&first, rest) = path.split_first()?;
    match nodes.get_mut(first)? {
        Node::Element(el) => {
            if rest.is_empty() {
                Some(el)
            } else {
                element_at_mut(&mut el.children, rest)
            }
        }
        _ => None,
    }
}

/// Creates the missing elements of `steps` and returns the target element.
fn create<'a>(doc: &'a mut Vec<Node>, steps: &[Step], unit: &str, newline: &str) -> Option<&'a mut Element> {
    if steps.iter().any(|s| s.name == "*") {
        return None;
    }
    let (root_step, rest) = steps.split_first()?;
    let index = match root_step.select(doc).first() {
        Some(&i) => i,
        None => {
            // A document has a single root element.
            if !root_step.is_simple() || doc.iter().any(|n| matches!(n, Node::Element(_))) {
                return None;
            }
            if doc.iter().all(|n| matches!(n, Node::Text(t) if is_blank(t))) {
                doc.clear();
                doc.push(Node::Markup(DECLARATION.to_owned()));
                doc.push(Node::Text(newline.to_owned()));
            } else if !matches!(doc.last(), Some(Node::Text(t)) if t.ends_with('\n')) {
                doc.push(Node::Text(newline.to_owned()));
            }
            doc.push(Node::Element(Element::new(&root_step.name)));
            doc.push(Node::Text(newline.to_owned()));
            doc.len() - 2
        }
    };
    match doc.get_mut(index)? {
        Node::Element(root) => create_in(root, rest, "", unit, newline),
        _ => None,
    }
}

/// Walks `steps` below `el`, reusing the first existing match of each step
/// and appending the missing elements. `indent` is the indentation of `el`.
fn create_in<'a>(
    el: &'a mut Element,
    steps: &[Step],
    indent: &str,
    unit: &str,
    newline: &str,
) -> Option<&'a mut Element> {
    let Some((step, rest)) = steps.split_first() else { return Some(el) };
    let index = match step.select(&el.children).first() {
        Some(&i) => i,
        None if step.is_simple() => el.append_child(Element::new(&step.name), indent, unit, newline),
        None => return None,
    };
    let child_indent = indent_before(&el.children, index).unwrap_or_else(|| format!("{indent}{unit}"));
    match el.children.get_mut(index)? {
        Node::Element(child) => create_in(child, rest, &child_indent, unit, newline),
        _ => None,
    }
}
