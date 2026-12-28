//! Finds the parts of YAML text to color.
//!
//! Does not use the YAML parser, because that stops at the first mistake. The rest of the
//! document would lose its colors whenever the user is in the middle of typing.

use std::ops::Range;

use eframe::egui::{Color32, Visuals};

use crate::yaml::{double_quoted_length, single_quoted_length};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Kind {
    Key,
    Text,
    /// A number, boolean, or null.
    Literal,
    Comment,
    /// A tag, anchor, or alias.
    Property,
}

impl Kind {
    pub(super) fn color(self, visuals: &Visuals) -> Color32 {
        let (dark, light) = match self {
            Self::Key => (0x9cdcfe, 0x0451a5),
            Self::Text => (0xce9178, 0xa31515),
            Self::Literal => (0xb5cea8, 0x096b47),
            Self::Comment => (0x7cab68, 0x207020),
            Self::Property => (0xc99ae0, 0x800080),
        };
        let [_, red, green, blue] = u32::to_be_bytes(if visuals.dark_mode { dark } else { light });
        Color32::from_rgb(red, green, blue)
    }
}

#[derive(Debug, Clone, PartialEq)]
pub(super) struct Token {
    pub(super) span: Range<usize>,
    pub(super) kind: Kind,
}

/// Lists the tokens in order. Leaves out punctuation and whitespace.
pub(super) fn tokens(text: &str) -> Vec<Token> {
    let mut lexer = Lexer {
        text,
        position: 0,
        line_start: 0,
        flow_depth: 0,
        parent_column: None,
        tokens: Vec::new(),
    };
    while lexer.position < text.len() {
        lexer.advance();
    }
    lexer.tokens
}

struct Lexer<'a> {
    text: &'a str,
    position: usize,
    line_start: usize,
    /// How many `[` and `{` are open.
    flow_depth: usize,
    /// Column of the last key or dash. The lines of a block scalar are indented further.
    parent_column: Option<usize>,
    tokens: Vec<Token>,
}

impl Lexer<'_> {
    fn byte(&self, index: usize) -> Option<u8> {
        self.text.as_bytes().get(index).copied()
    }

    fn is_blank(&self, index: usize) -> bool {
        self.byte(index)
            .is_none_or(|byte| byte.is_ascii_whitespace())
    }

    fn is_flow_end(&self, index: usize) -> bool {
        self.flow_depth > 0 && matches!(self.byte(index), Some(b',' | b'[' | b']' | b'{' | b'}'))
    }

    fn line_end(&self, from: usize) -> usize {
        self.text[from..]
            .find('\n')
            .map_or(self.text.len(), |length| from + length)
    }

    fn is_document_marker(&self, line_start: usize) -> bool {
        let line = &self.text[line_start..];
        (line.starts_with("---") || line.starts_with("...")) && self.is_blank(line_start + 3)
    }

    fn push(&mut self, end: usize, kind: Kind) {
        self.tokens.push(Token {
            span: self.position..end,
            kind,
        });
        self.position = end;
    }

    fn advance(&mut self) {
        let start = self.position;
        let Some(byte) = self.byte(start) else {
            return;
        };
        match byte {
            b'\n' => {
                self.position += 1;
                self.line_start = self.position;
            }
            _ if byte.is_ascii_whitespace() => self.position += 1,
            b'#' => self.push(self.line_end(start), Kind::Comment),
            b'-' | b'.' if start == self.line_start && self.is_document_marker(start) => {
                self.position += 3;
                self.flow_depth = 0;
                self.parent_column = None;
            }
            b'-' | b'?' if self.is_blank(start + 1) => {
                self.parent_column = Some(start - self.line_start);
                self.position += 1;
            }
            b':' if self.flow_depth > 0 || self.is_blank(start + 1) => self.position += 1,
            b'[' | b'{' => {
                self.flow_depth += 1;
                self.position += 1;
            }
            b']' | b'}' if self.flow_depth > 0 => {
                self.flow_depth -= 1;
                self.position += 1;
            }
            b',' if self.flow_depth > 0 => self.position += 1,
            b'!' | b'&' | b'*' => {
                let end = (start + 1..)
                    .find(|index| self.is_blank(*index) || self.is_flow_end(*index))
                    .unwrap_or(self.text.len());
                self.push(end, Kind::Property);
            }
            b'|' | b'>' if self.flow_depth == 0 => self.block_scalar(),
            b'"' => self.quoted(double_quoted_length(&self.text[start..])),
            b'\'' => self.quoted(single_quoted_length(&self.text[start..])),
            _ => self.plain(),
        }
    }

    fn block_scalar(&mut self) {
        let header_end = self.line_end(self.position);
        if let Some(comment) = self.text[self.position..header_end].find('#') {
            self.position += comment;
            self.push(header_end, Kind::Comment);
        }
        self.position = (header_end + 1).min(self.text.len());

        let mut end = self.position;
        while end < self.text.len() {
            let line_end = self.line_end(end);
            let line = &self.text[end..line_end];
            let indent = line.len() - line.trim_start_matches(' ').len();
            let is_inside = self.parent_column.is_none_or(|column| indent > column);
            if !line.trim().is_empty() && (!is_inside || self.is_document_marker(end)) {
                break;
            }
            end = (line_end + 1).min(self.text.len());
        }
        if end > self.position {
            self.push(end, Kind::Text);
        }
        self.line_start = end;
    }

    fn quoted(&mut self, length: usize) {
        let start = self.position;
        let end = start + length;
        let after = &self.text[end..];
        let colon = end + after.len() - after.trim_start_matches([' ', '\t']).len();
        let is_key = self.byte(colon) == Some(b':')
            && (self.flow_depth > 0 || self.is_blank(colon + 1))
            && !self.text[start..end].contains('\n');
        self.scalar(end, if is_key { Kind::Key } else { Kind::Text });
        if let Some(newline) = self.text[start..end].rfind('\n') {
            self.line_start = start + newline + 1;
        }
    }

    fn plain(&mut self) {
        let start = self.position;
        let line_end = self.line_end(start);
        let ends_key = |index: usize| {
            self.byte(index) == Some(b':')
                && (self.is_blank(index + 1) || self.is_flow_end(index + 1))
        };
        let end = (start + 1..line_end)
            .find(|index| {
                ends_key(*index)
                    || self.is_flow_end(*index)
                    || self.byte(*index) == Some(b'#') && self.is_blank(index - 1)
            })
            .unwrap_or(line_end);
        let is_key = ends_key(end);
        let value = self.text[start..end].trim_end();
        let kind = if is_key {
            Kind::Key
        } else if is_literal(value) {
            Kind::Literal
        } else {
            Kind::Text
        };
        self.scalar(start + value.len(), kind);
    }

    fn scalar(&mut self, end: usize, kind: Kind) {
        if kind == Kind::Key && self.flow_depth == 0 {
            self.parent_column = Some(self.position - self.line_start);
        }
        self.push(end, kind);
    }
}

/// Follows YAML 1.1 like Ansible, so `yes` is a boolean.
fn is_literal(value: &str) -> bool {
    let is_word = [
        "true", "false", "yes", "no", "on", "off", "null", "~", ".nan", ".inf", "+.inf", "-.inf",
    ]
    .iter()
    .any(|word| value.eq_ignore_ascii_case(word));
    let digits = value.trim_start_matches(['+', '-']);
    let is_decimal = digits.starts_with(|first: char| first.is_ascii_digit() || first == '.')
        && value.parse::<f64>().is_ok();
    let is_hexadecimal = digits.strip_prefix("0x").is_some_and(|digits| {
        !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_hexdigit())
    });
    is_word || is_decimal || is_hexadecimal
}

#[cfg(test)]
mod tests {
    use super::{Kind::*, *};

    fn found(text: &str) -> Vec<(&str, Kind)> {
        tokens(text)
            .into_iter()
            .map(|token| (&text[token.span], token.kind))
            .collect()
    }

    #[test]
    fn finds_keys_values_and_comments() {
        assert_eq!(
            found("---\n# top\na b: c#d # e\n- url: http://x:1\n  'q': \"r: #\" # s\n"),
            [
                ("# top", Comment),
                ("a b", Key),
                ("c#d", Text),
                ("# e", Comment),
                ("url", Key),
                ("http://x:1", Text),
                ("'q'", Key),
                ("\"r: #\"", Text),
                ("# s", Comment),
            ]
        );
    }

    #[test]
    fn tells_literals_from_text() {
        for value in ["1", "-1.5", "0x1F", "1e3", "yes", "True", "null", "~"] {
            assert_eq!(found(value), [(value, Literal)]);
        }
        for value in ["1.2.3", "10.0.0.1", "inf", "nan", "yesterday", "-x", "0x"] {
            assert_eq!(found(value), [(value, Text)]);
        }
    }

    #[test]
    fn reads_flow_collections() {
        assert_eq!(
            found("a: {b: [1, c d], \"e\":f, g: *h}\ni: j, k\n"),
            [
                ("a", Key),
                ("b", Key),
                ("1", Literal),
                ("c d", Text),
                ("\"e\"", Key),
                ("f", Text),
                ("g", Key),
                ("*h", Property),
                ("i", Key),
                ("j, k", Text),
            ]
        );
    }

    #[test]
    fn ends_block_scalars_at_the_indent_of_their_key() {
        assert_eq!(
            found("- a: &x |- # why\n    b: 1\n\n    # c\n  d: !t e\n- >\n f\n- 2\n"),
            [
                ("a", Key),
                ("&x", Property),
                ("# why", Comment),
                ("    b: 1\n\n    # c\n", Text),
                ("d", Key),
                ("!t", Property),
                ("e", Text),
                (" f\n", Text),
                ("2", Literal),
            ]
        );
    }

    #[test]
    fn continues_quoted_text_on_the_next_line() {
        assert_eq!(
            found("a: 'b\n  c: ''d'\ne: |\n  f\ng: 1"),
            [
                ("a", Key),
                ("'b\n  c: ''d'", Text),
                ("e", Key),
                ("  f\n", Text),
                ("g", Key),
                ("1", Literal),
            ]
        );
    }

    #[test]
    fn survives_unfinished_text() {
        let text =
            "é: \"ü\\\" ñ\"\r\n- {'a': [é, !t &x *y]}\n? |2-\n   ö\n: >\n--- |\nb\n...\n]},:-'";
        let boundaries = || text.char_indices().map(|(index, _)| index);
        for start in boundaries() {
            for end in boundaries().filter(|end| *end >= start) {
                let part = &text[start..end];
                let mut position = 0;
                for token in tokens(part) {
                    assert!(position <= token.span.start && token.span.start < token.span.end);
                    assert!(part.get(token.span.clone()).is_some());
                    position = token.span.end;
                }
            }
        }
    }
}
