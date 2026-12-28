//! Indents with spaces, because YAML does not allow tabs there.

use std::{any::TypeId, ops::Range};

use eframe::egui::{
    TextBuffer,
    text::{CCursor, CharIndex},
};

use super::syntax::{self, Kind};

/// The document, as the editor changes it.
pub(super) struct IndentedText<'a>(pub(super) &'a mut String);

impl TextBuffer for IndentedText<'_> {
    fn is_mutable(&self) -> bool {
        true
    }

    fn as_str(&self) -> &str {
        self.0
    }

    /// Keeps tabs in pasted text, because a script in a block scalar can need them.
    fn insert_text(&mut self, text: &str, index: CharIndex) -> usize {
        if text == "\t" {
            let spaces = " ".repeat(width(self.0));
            self.0.insert_text(&spaces, index)
        } else {
            self.0.insert_text(text, index)
        }
    }

    fn delete_char_range(&mut self, range: Range<CharIndex>) {
        self.0.delete_char_range(range);
    }

    fn replace_with(&mut self, text: &str) {
        self.0.replace_with(text);
    }

    fn decrease_indentation(&mut self, cursor: &mut CCursor) {
        let offset: usize = self.byte_index_from_char_index(cursor.index).into();
        let line_start = line_start(self.0, offset);
        let line = &self.0[line_start..];
        let removed = if line.starts_with('\t') {
            1
        } else {
            leading_spaces(line).min(width(self.0))
        };
        self.0.drain(line_start..line_start + removed);
        *cursor -= removed.min(offset - line_start);
    }

    fn type_id(&self) -> TypeId {
        TypeId::of::<IndentedText<'static>>()
    }
}

/// Returns 4 if most nested lines use that many spaces, or else 2.
fn width(text: &str) -> usize {
    let tokens: Vec<_> = syntax::tokens(text)
        .into_iter()
        .filter(|token| token.kind != Kind::Comment)
        .collect();
    let mut twos = 0;
    let mut fours = 0;
    for pair in tokens.windows(2) {
        let [parent, child] = [&pair[0], &pair[1]].map(|token| token.span.start);
        // The token of a block scalar starts with its indentation, which can have any width.
        let is_nested = pair[0].kind == Kind::Key
            && line_start(text, child) > parent
            && !text[child..].starts_with(' ');
        if !is_nested {
            continue;
        }
        let child_line = line_start(text, child);
        let indent = leading_spaces(&text[child_line..]);
        match indent.checked_sub(parent - line_start(text, parent)) {
            Some(2) => twos += 1,
            Some(4) => fours += 1,
            _ => {}
        }
    }
    if fours > twos { 4 } else { 2 }
}

fn line_start(text: &str, offset: usize) -> usize {
    text[..offset].rfind('\n').map_or(0, |newline| newline + 1)
}

fn leading_spaces(line: &str) -> usize {
    line.len() - line.trim_start_matches(' ').len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn follows_the_indentation_of_the_document() {
        for (text, expected) in [
            ("", 2),
            ("a: 1\n", 2),
            ("a:\n  b: 1\n", 2),
            ("a:\n    b: 1\n", 4),
            ("a: # why\n    # c\n    - 1\n", 4),
            ("- a:\n    b: 1\n", 2),
            ("- a:\n      b: 1\n", 4),
            ("a:\n- b\nc:\n    d: 1\n", 4),
            ("a:\n    b:\n      c:\n        d: 1\n", 2),
        ] {
            assert_eq!(width(text), expected, "{text:?}");
        }
    }

    #[test]
    fn ignores_the_indentation_of_block_scalars() {
        let text = "a:\n  b: |\n      if x:\n          y\n  c: !vault |\n      61\n";
        assert_eq!(width(text), 2);
    }

    #[test]
    fn unindents_without_moving_the_cursor_to_another_line() {
        for (text, cursor, expected, expected_cursor) in [
            ("a:\n    é: 1", 9, "a:\né: 1", 5),
            ("a:\n  b:\n    c", 12, "a:\n  b:\n  c", 10),
            ("a:\n  b", 4, "a:\nb", 3),
            ("a:\n b", 5, "a:\nb", 4),
            ("a:\n\tb", 5, "a:\nb", 4),
            ("a", 1, "a", 1),
        ] {
            let mut text = text.to_owned();
            let mut cursor = CCursor::new(cursor);
            IndentedText(&mut text).decrease_indentation(&mut cursor);
            assert_eq!((text.as_str(), cursor.index.0), (expected, expected_cursor));
        }
    }
}
