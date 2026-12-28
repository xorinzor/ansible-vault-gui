//! Locates scalar values in YAML text and replaces them without touching the rest of the document.

use std::ops::Range;

use saphyr_parser::{Event, Parser, ScalarStyle, Tag};

use crate::vault::ENVELOPE_HEADER;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Plain,
    Vault,
}

#[derive(Debug, Clone)]
pub struct Entry {
    pub path: String,
    /// The parts of the path. Kept apart because a key can contain dots and brackets.
    pub segments: Vec<String>,
    pub kind: Kind,
    pub value: String,
    /// 1-based line on which the value starts.
    pub line: usize,
    /// Byte range of the value, including its tag and anchor.
    pub span: Range<usize>,
    anchor: Option<String>,
    /// Comment behind a block scalar header, such as `| # comment`.
    header_comment: Option<String>,
    indent: usize,
    in_flow: bool,
}

struct Container {
    path: String,
    segments: Vec<String>,
    in_flow: bool,
    position: Position,
}

enum Position {
    Index(usize),
    Key,
    Value { key: String, column: usize },
}

impl Container {
    fn child_path(&self) -> String {
        match &self.position {
            Position::Index(index) => format!("{}[{index}]", self.path),
            Position::Key => format!("{}?", self.path),
            Position::Value { key, .. } if self.path.is_empty() => key.clone(),
            Position::Value { key, .. } if self.path.ends_with(' ') => {
                format!("{}{key}", self.path)
            }
            Position::Value { key, .. } => format!("{}.{key}", self.path),
        }
    }

    fn child_segments(&self) -> Vec<String> {
        let segment = match &self.position {
            Position::Index(index) => format!("[{index}]"),
            Position::Key => "?".to_owned(),
            Position::Value { key, .. } => key.clone(),
        };
        self.segments.iter().cloned().chain([segment]).collect()
    }

    fn advance(&mut self, key: &str, column: usize) {
        self.position = match &self.position {
            Position::Index(index) => Position::Index(index + 1),
            Position::Key => Position::Value {
                key: key.to_owned(),
                column,
            },
            Position::Value { .. } => Position::Key,
        };
    }
}

/// Lists every scalar value that Ansible Vault can encrypt or decrypt.
///
/// Skips nulls and values with a custom tag, because neither survives the round trip.
pub fn entries(text: &str) -> Result<Vec<Entry>, String> {
    let offsets: Vec<usize> = text
        .char_indices()
        .map(|(offset, _)| offset)
        .chain([text.len()])
        .collect();
    let byte_offset = |char_index: usize| offsets[char_index.min(offsets.len() - 1)];

    let mut entries = Vec::new();
    let mut stack: Vec<Container> = Vec::new();
    let mut document = 0;

    for event in Parser::new_from_str(text) {
        let (event, span) = event.map_err(|error| error.to_string())?;
        let range = byte_offset(span.start.index())..byte_offset(span.end.index());
        let column = span.start.col();

        match event {
            Event::DocumentStart(_) => document += 1,
            Event::SequenceStart(..) | Event::MappingStart(..) => {
                let (_, body) = split_properties(&text[range]);
                let (path, segments) = match stack.last() {
                    Some(parent) => (parent.child_path(), parent.child_segments()),
                    None if document > 1 => (
                        format!("document {document}: "),
                        vec![format!("document {document}")],
                    ),
                    None => (String::new(), Vec::new()),
                };
                stack.push(Container {
                    path,
                    segments,
                    in_flow: body.starts_with(['{', '['])
                        || stack.last().is_some_and(|parent| parent.in_flow),
                    position: match event {
                        Event::SequenceStart(..) => Position::Index(0),
                        _ => Position::Key,
                    },
                });
            }
            Event::SequenceEnd | Event::MappingEnd => {
                stack.pop();
                if let Some(parent) = stack.last_mut() {
                    parent.advance("?", column);
                }
            }
            Event::Alias(..) => {
                if let Some(parent) = stack.last_mut() {
                    parent.advance("*", column);
                }
            }
            Event::Scalar(value, style, _, tag) => {
                let Some(parent) = stack.last_mut() else {
                    continue;
                };
                let indent = match &parent.position {
                    Position::Index(_) => Some(column),
                    Position::Value { column, .. } => Some(column + 2),
                    Position::Key => None,
                };
                if let Some(indent) = indent
                    && let Some(kind) = kind(&value, style, tag.as_deref())
                {
                    entries.push(entry(
                        text,
                        range,
                        style,
                        Entry {
                            path: parent.child_path(),
                            segments: parent.child_segments(),
                            kind,
                            value: value.to_string(),
                            line: span.start.line(),
                            span: 0..0,
                            anchor: None,
                            header_comment: None,
                            indent,
                            in_flow: parent.in_flow,
                        },
                    ));
                }
                parent.advance(&value, column);
            }
            _ => {}
        }
    }
    Ok(entries)
}

fn kind(value: &str, style: ScalarStyle, tag: Option<&Tag>) -> Option<Kind> {
    match tag {
        Some(tag) if tag.handle == "!" && matches!(&*tag.suffix, "vault" | "vault-encrypted") => {
            Some(Kind::Vault)
        }
        Some(tag) if tag.is_yaml_core_schema() && &*tag.suffix == "str" => Some(Kind::Plain),
        Some(_) => None,
        None if style == ScalarStyle::Plain
            && matches!(value, "" | "~" | "null" | "Null" | "NULL") =>
        {
            None
        }
        None => Some(Kind::Plain),
    }
}

/// Fills in the position details, correcting spans that the parser reports too wide.
fn entry(text: &str, range: Range<usize>, style: ScalarStyle, mut entry: Entry) -> Entry {
    let source = &text[range.clone()];
    let (anchor, body) = split_properties(source);
    let body_start = source.len() - body.len();
    entry.anchor = anchor.map(str::to_owned);

    let body_length = match style {
        ScalarStyle::SingleQuoted => single_quoted_length(body),
        ScalarStyle::DoubleQuoted => double_quoted_length(body),
        ScalarStyle::Plain => body.trim_end().len(),
        ScalarStyle::Literal | ScalarStyle::Folded => {
            let header = body.lines().next().unwrap_or_default();
            entry.header_comment = header
                .find('#')
                .map(|at| header[at..].trim_end().to_owned());
            // The parser adds a line break at the end of the input; PyYAML does not.
            if range.end == text.len() && !text.ends_with('\n') && entry.value.ends_with('\n') {
                entry.value.pop();
            }
            body.trim_end().len()
        }
    };
    entry.span = range.start..range.start + body_start + body_length;
    entry
}

/// Splits leading `&anchor` and `!tag` properties from a node's source.
fn split_properties(source: &str) -> (Option<&str>, &str) {
    let mut anchor = None;
    let mut rest = source;
    while rest.starts_with(['&', '!']) {
        let end = rest.find(char::is_whitespace).unwrap_or(rest.len());
        if rest.starts_with('&') {
            anchor = Some(&rest[..end]);
        }
        rest = rest[end..].trim_start();
    }
    (anchor, rest)
}

/// Measures a quoted scalar at the start of `body`. Takes all of it if the quote never ends.
pub fn single_quoted_length(body: &str) -> usize {
    let bytes = body.as_bytes();
    let mut index = 1;
    while index < bytes.len() {
        if bytes[index] == b'\'' {
            if bytes.get(index + 1) != Some(&b'\'') {
                return index + 1;
            }
            index += 1;
        }
        index += 1;
    }
    body.len()
}

/// Measures a quoted scalar at the start of `body`. Takes all of it if the quote never ends.
pub fn double_quoted_length(body: &str) -> usize {
    let bytes = body.as_bytes();
    let mut index = 1;
    while index < bytes.len() {
        match bytes[index] {
            b'"' => return index + 1,
            b'\\' => index += 2,
            _ => index += 1,
        }
    }
    body.len()
}

/// Returns the vault envelope if `text` consists of nothing else.
///
/// Accepts indented envelopes and a leading `!vault |`, as copied from a YAML file.
pub fn vault_envelope(text: &str) -> Option<String> {
    let mut lines = text
        .trim_start_matches('\u{feff}')
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .peekable();
    if lines.peek()?.starts_with("!vault") {
        lines.next();
    }
    let header = lines.next()?;
    if !header.starts_with(ENVELOPE_HEADER) {
        return None;
    }
    let mut envelope = format!("{header}\n");
    for line in lines {
        if !line.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return None;
        }
        envelope.push_str(line);
        envelope.push('\n');
    }
    Some(envelope)
}

/// Replaces the value at `index` with an encrypted `!vault` value.
pub fn insert_encrypted(text: &str, index: usize, envelope: &str) -> Result<String, String> {
    let before = entries(text)?;
    let entry = before.get(index).ok_or("The value no longer exists.")?;
    let lines: Vec<&str> = envelope.lines().collect();

    let candidate = if entry.in_flow {
        let value = double_quoted(&format!("{}\n", lines.join("\n")));
        replace_inline(text, entry, &format!("!vault {value}"))
    } else {
        replace_with_block(text, entry, "!vault |", &lines, true)
    };
    let expected = format!("{}\n", lines.join("\n"));
    if is_faithful(&before, index, &candidate, Kind::Vault, &expected) {
        Ok(candidate)
    } else {
        Err(unsupported_layout(entry))
    }
}

/// Replaces the encrypted value at `index` with its decrypted text.
pub fn insert_decrypted(text: &str, index: usize, plaintext: &str) -> Result<String, String> {
    let before = entries(text)?;
    let entry = before.get(index).ok_or("The value no longer exists.")?;

    let mut candidates = Vec::new();
    if !entry.in_flow && fits_literal_block(plaintext) {
        let ends_with_newline = plaintext.ends_with('\n');
        let header = if ends_with_newline { "|" } else { "|-" };
        let lines: Vec<&str> = plaintext
            .strip_suffix('\n')
            .unwrap_or(plaintext)
            .split('\n')
            .collect();
        candidates.push(replace_with_block(
            text,
            entry,
            header,
            &lines,
            ends_with_newline,
        ));
    }
    candidates.push(replace_inline(text, entry, &inline_scalar(plaintext)));

    candidates
        .into_iter()
        .find(|candidate| is_faithful(&before, index, candidate, Kind::Plain, plaintext))
        .ok_or_else(|| unsupported_layout(entry))
}

fn unsupported_layout(entry: &Entry) -> String {
    format!(
        "Cannot replace `{}` without changing other parts of the YAML. Edit it by hand.",
        entry.path
    )
}

/// Checks that only the value at `index` changed, and that it changed as intended.
fn is_faithful(before: &[Entry], index: usize, after: &str, kind: Kind, value: &str) -> bool {
    let Ok(after) = entries(after) else {
        return false;
    };
    after.len() == before.len()
        && before
            .iter()
            .zip(&after)
            .enumerate()
            .all(|(at, (old, new))| {
                let (kind, value) = if at == index {
                    (kind, value)
                } else {
                    (old.kind, old.value.as_str())
                };
                old.path == new.path && new.kind == kind && new.value == value
            })
}

fn anchor_prefix(entry: &Entry) -> String {
    entry
        .anchor
        .as_ref()
        .map(|anchor| format!("{anchor} "))
        .unwrap_or_default()
}

fn replace_inline(text: &str, entry: &Entry, value: &str) -> String {
    let before = &text[..entry.span.start];
    let separator = if before.ends_with(':') { " " } else { "" };
    let comment = entry
        .header_comment
        .as_ref()
        .map(|comment| format!(" {comment}"))
        .unwrap_or_default();
    format!(
        "{before}{separator}{}{value}{comment}{}",
        anchor_prefix(entry),
        &text[entry.span.end..]
    )
}

fn replace_with_block(
    text: &str,
    entry: &Entry,
    header: &str,
    lines: &[&str],
    ends_with_newline: bool,
) -> String {
    let newline = if text.contains("\r\n") { "\r\n" } else { "\n" };
    let after = &text[entry.span.end..];
    let line_end = after.find(['\r', '\n']).unwrap_or(after.len());
    let (same_line, following) = after.split_at(line_end);

    let mut result = text[..entry.span.start].to_owned();
    result.push_str(&anchor_prefix(entry));
    result.push_str(header);
    let comment = entry.header_comment.as_deref().unwrap_or(same_line.trim());
    if !comment.is_empty() {
        result.push(' ');
        result.push_str(comment);
    }
    for line in lines {
        result.push_str(newline);
        if !line.is_empty() {
            result.push_str(&" ".repeat(entry.indent));
            result.push_str(line);
        }
    }
    if following.is_empty() && ends_with_newline {
        result.push_str(newline);
    }
    result.push_str(following);
    result
}

fn is_printable(character: char) -> bool {
    !character.is_control() && !matches!(character, '\u{2028}' | '\u{2029}' | '\u{feff}')
}

fn fits_literal_block(plaintext: &str) -> bool {
    plaintext.contains('\n')
        && !plaintext.starts_with(char::is_whitespace)
        // Blank lines behind the value in the document would become part of it.
        && !plaintext.ends_with("\n\n")
        && plaintext
            .chars()
            .all(|character| matches!(character, '\n' | '\t') || is_printable(character))
}

/// Formats text as a single-line scalar that YAML 1.1 and 1.2 both read back as a string.
fn inline_scalar(plaintext: &str) -> String {
    if is_safe_unquoted(plaintext) {
        return plaintext.to_owned();
    }
    if !plaintext.chars().all(is_printable) {
        return double_quoted(plaintext);
    }
    if plaintext.contains(['"', '\\']) {
        return format!("'{}'", plaintext.replace('\'', "''"));
    }
    format!("\"{plaintext}\"")
}

fn is_safe_unquoted(plaintext: &str) -> bool {
    const RESERVED: [&str; 9] = ["y", "n", "yes", "no", "true", "false", "on", "off", "null"];
    plaintext.starts_with(|first: char| first.is_ascii_alphabetic() || matches!(first, '_' | '/'))
        && !plaintext.ends_with(' ')
        && plaintext.chars().all(|character| {
            character.is_ascii_alphanumeric()
                || matches!(character, '_' | '.' | '/' | '@' | '+' | '-' | ' ')
        })
        && !RESERVED.contains(&plaintext.to_ascii_lowercase().as_str())
}

fn double_quoted(plaintext: &str) -> String {
    let mut quoted = String::from("\"");
    for character in plaintext.chars() {
        match character {
            '"' => quoted.push_str("\\\""),
            '\\' => quoted.push_str("\\\\"),
            '\n' => quoted.push_str("\\n"),
            '\r' => quoted.push_str("\\r"),
            '\t' => quoted.push_str("\\t"),
            _ if is_printable(character) => quoted.push(character),
            _ => quoted.push_str(&format!("\\u{:04X}", u32::from(character))),
        }
    }
    quoted.push('"');
    quoted
}

#[cfg(test)]
mod tests {
    use super::*;

    const ENVELOPE: &str = "$ANSIBLE_VAULT;1.1;AES256\n6162\n6364\n";

    fn index_of(text: &str, path: &str) -> usize {
        entries(text)
            .unwrap()
            .iter()
            .position(|entry| entry.path == path)
            .unwrap_or_else(|| panic!("no entry {path}"))
    }

    fn encrypt(text: &str, path: &str) -> String {
        insert_encrypted(text, index_of(text, path), ENVELOPE).unwrap()
    }

    fn decrypt(text: &str, path: &str, plaintext: &str) -> String {
        insert_decrypted(text, index_of(text, path), plaintext).unwrap()
    }

    #[test]
    fn lists_nested_paths_and_kinds() {
        let text = "db:\n  users:\n    - name: root\n      password: !vault |\n        $ANSIBLE_VAULT;1.1;AES256\n        61\n  empty:\n  none: ~\n  custom: !unsafe x\nflow: {a: [b, c]}\n---\nsecond: 1\n";
        let found: Vec<_> = entries(text)
            .unwrap()
            .into_iter()
            .map(|entry| (entry.path, entry.kind))
            .collect();
        assert_eq!(
            found,
            [
                ("db.users[0].name".into(), Kind::Plain),
                ("db.users[0].password".into(), Kind::Vault),
                ("flow.a[0]".into(), Kind::Plain),
                ("flow.a[1]".into(), Kind::Plain),
                ("document 2: second".into(), Kind::Plain),
            ]
        );
    }

    #[test]
    fn splits_paths_into_segments() {
        let text = "a.b:\n  - c: 1\n---\nd: [2]\n";
        let segments: Vec<_> = entries(text)
            .unwrap()
            .into_iter()
            .map(|entry| entry.segments)
            .collect();
        assert_eq!(
            segments,
            [vec!["a.b", "[0]", "c"], vec!["document 2", "d", "[0]"]]
        );
    }

    #[test]
    fn keeps_paths_aligned_after_aliases_and_complex_keys() {
        let text = "a: &x 1\nb: *x\n? [p, q]\n: r\nc: 2\n";
        let paths: Vec<_> = entries(text)
            .unwrap()
            .into_iter()
            .map(|entry| entry.path)
            .collect();
        assert_eq!(paths, ["a", "?[0]", "?[1]", "?", "c"]);
    }

    #[test]
    fn reports_invalid_yaml() {
        assert!(entries("a: b\n c: d\n").is_err());
    }

    #[test]
    fn encrypts_plain_value_and_keeps_comment() {
        assert_eq!(
            encrypt("# top\na: é b # why\nc: d\n", "a"),
            "# top\na: !vault | # why\n  $ANSIBLE_VAULT;1.1;AES256\n  6162\n  6364\nc: d\n"
        );
    }

    #[test]
    fn encrypts_quoted_value_followed_by_comment() {
        for value in ["'it''s # x'", "\"a \\\" # b\""] {
            assert_eq!(
                encrypt(&format!("a: {value} # why\n"), "a"),
                "a: !vault | # why\n  $ANSIBLE_VAULT;1.1;AES256\n  6162\n  6364\n"
            );
        }
    }

    #[test]
    fn encrypts_block_value_and_keeps_what_follows() {
        assert_eq!(
            encrypt(
                "a:\n  - k: |- # why\n      x\n       y\n\n    # next\n    j: 1\n",
                "a[0].k"
            ),
            "a:\n  - k: !vault | # why\n      $ANSIBLE_VAULT;1.1;AES256\n      6162\n      6364\n\n    # next\n    j: 1\n"
        );
    }

    #[test]
    fn encrypts_sequence_items_and_keeps_anchor() {
        assert_eq!(
            encrypt("a:\n- &x !!str b\n- c\n", "a[0]"),
            "a:\n- &x !vault |\n  $ANSIBLE_VAULT;1.1;AES256\n  6162\n  6364\n- c\n"
        );
    }

    #[test]
    fn encrypts_inside_flow_collections() {
        assert_eq!(
            encrypt("a: {b: c, d: [e]}\n", "a.b"),
            "a: {b: !vault \"$ANSIBLE_VAULT;1.1;AES256\\n6162\\n6364\\n\", d: [e]}\n"
        );
    }

    #[test]
    fn keeps_windows_line_endings() {
        assert_eq!(
            encrypt("a: b\r\nc: d\r\n", "a"),
            "a: !vault |\r\n  $ANSIBLE_VAULT;1.1;AES256\r\n  6162\r\n  6364\r\nc: d\r\n"
        );
    }

    #[test]
    fn encrypts_last_value_without_trailing_newline() {
        let encrypted = encrypt("a: b", "a");
        assert_eq!(entries(&encrypted).unwrap()[0].value, ENVELOPE);
    }

    #[test]
    fn decrypting_restores_the_original_document() {
        for (text, path, plaintext) in [
            ("a: b # why\nc: d\n", "a", "b"),
            ("a: \"8080\"\n", "a", "8080"),
            ("a: \"yes\"\n", "a", "yes"),
            ("a: \"\"\n", "a", ""),
            ("a: \"{{ b }}\"\n", "a", "{{ b }}"),
            ("a: 'x\"\\y'\n", "a", "x\"\\y"),
            ("a: |\n  x\n\n   y\n\n# next\nb: 1\n", "a", "x\n\n y\n"),
            ("a: |-\n  x\n  y\n\nb: 1\n", "a", "x\ny"),
            ("a: \"x\\n\\n\"\n\nb: 1\n", "a", "x\n\n"),
            ("a: \"  x\\ny\"\n", "a", "  x\ny"),
            ("a: \"x\\r\\ny\\u0007\"\n", "a", "x\r\ny\u{7}"),
            ("a: [\"x\\ny\", z]\n", "a[0]", "x\ny"),
        ] {
            let encrypted = encrypt(text, path);
            assert_eq!(decrypt(&encrypted, path, plaintext), text);
        }
    }

    #[test]
    fn recognises_pasted_envelopes() {
        for text in [
            ENVELOPE.to_owned(),
            format!("\n{}", ENVELOPE.replace('\n', "\r\n")),
            "!vault |\n          $ANSIBLE_VAULT;1.1;AES256\n          6162\n          6364".into(),
        ] {
            assert_eq!(vault_envelope(&text).as_deref(), Some(ENVELOPE));
        }
        assert_eq!(
            vault_envelope("a: !vault |\n  $ANSIBLE_VAULT;1.1;AES256\n  61\n"),
            None
        );
        assert_eq!(
            vault_envelope("$ANSIBLE_VAULT;1.1;AES256\nplain text\n"),
            None
        );
        assert_eq!(vault_envelope(""), None);
    }
}
