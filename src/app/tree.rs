//! Shows the YAML values as a tree with branches that collapse.

use std::collections::HashSet;

use eframe::egui::{
    Atom, Button, IdSalt, Response, ScrollArea, TextStyle, TextWrapMode, Ui, Vec2, WidgetText,
    collapsing_header::paint_default_icon,
};

use super::{App, encryption_marker, passwords::name_field};
use crate::yaml::Entry;

const INDENT: f32 = 16.0;
const ARROW_SIZE: f32 = 12.0;
const GAP: f32 = 6.0;

type Branch = Vec<String>;

#[derive(Default)]
pub(super) struct Tree {
    collapsed: HashSet<Branch>,
    /// Kept apart, so that a search shows every match and leaves the tree as it was.
    collapsed_in_search: HashSet<Branch>,
}

impl Tree {
    pub(super) fn search_changed(&mut self) {
        self.collapsed_in_search.clear();
    }

    /// Expands every branch around a value.
    pub(super) fn reveal(&mut self, segments: &[String]) {
        for collapsed in [&mut self.collapsed, &mut self.collapsed_in_search] {
            collapsed.retain(|branch| !segments.starts_with(branch));
        }
    }

    fn collapsed(&mut self, is_search: bool) -> &mut HashSet<Branch> {
        if is_search {
            &mut self.collapsed_in_search
        } else {
            &mut self.collapsed
        }
    }
}

#[derive(Debug, PartialEq)]
enum Node {
    Branch { path: Branch, is_open: bool },
    Value(usize),
}

#[derive(Debug, PartialEq)]
struct Row {
    depth: usize,
    label: String,
    node: Node,
}

/// Lists the rows of the tree from top to bottom, without those in collapsed branches.
fn rows(entries: &[Entry], visible: &[usize], collapsed: &HashSet<Branch>) -> Vec<Row> {
    let mut rows = Vec::new();
    let mut previous: &[String] = &[];
    for &index in visible {
        let Some((label, parents)) = entries[index].segments.split_last() else {
            continue;
        };
        let shared = previous
            .iter()
            .zip(parents)
            .take_while(|(left, right)| left == right)
            .count();
        previous = parents;

        let hidden_below = (1..=parents.len()).find(|depth| collapsed.contains(&parents[..*depth]));
        let shown = hidden_below.unwrap_or(parents.len());
        for depth in shared..shown {
            rows.push(Row {
                depth,
                label: parents[depth].clone(),
                node: Node::Branch {
                    path: parents[..=depth].to_vec(),
                    is_open: hidden_below != Some(depth + 1),
                },
            });
        }
        if hidden_below.is_none() {
            rows.push(Row {
                depth: parents.len(),
                label: label.clone(),
                node: Node::Value(index),
            });
        }
    }
    rows
}

/// Lists every branch that holds one of the values.
fn branches(entries: &[Entry], visible: &[usize]) -> HashSet<Branch> {
    visible
        .iter()
        .flat_map(|index| {
            let segments = &entries[*index].segments;
            (1..segments.len()).map(|depth| segments[..depth].to_vec())
        })
        .collect()
}

impl App {
    /// Shows one button that collapses the whole tree, or expands it if a branch is collapsed.
    pub(super) fn tree_button(&mut self, ui: &mut Ui, entries: &[Entry], visible: &[usize]) {
        let branches = branches(entries, visible);
        let collapsed = self.tree.collapsed(!self.filter.is_empty());
        let is_collapsed = branches.iter().any(|branch| collapsed.contains(branch));
        let label = if is_collapsed {
            "Expand all"
        } else {
            "Collapse all"
        };
        if ui
            .add_enabled(!branches.is_empty(), Button::new(label))
            .clicked()
        {
            if is_collapsed {
                collapsed.clear();
            } else {
                *collapsed = branches;
            }
        }
    }

    pub(super) fn value_tree(&mut self, ui: &mut Ui, entries: &[Entry], visible: &[usize]) {
        let is_search = !self.filter.is_empty();
        let rows = rows(entries, visible, self.tree.collapsed(is_search));
        // Measures all rows, so the scroll range stays the same while the user scrolls down.
        let width = rows
            .iter()
            .map(|row| row_width(ui, row, entries))
            .fold(ui.available_width(), f32::max);
        let row_height = ui.spacing().interact_size.y;
        ScrollArea::both()
            .id_salt("value tree")
            .auto_shrink(false)
            .show_rows(ui, row_height, rows.len(), |ui, shown| {
                ui.style_mut().wrap_mode = Some(TextWrapMode::Extend);
                for row in &rows[shown] {
                    self.tree_row(ui, row, entries, width);
                }
            });
    }

    fn tree_row(&mut self, ui: &mut Ui, row: &Row, entries: &[Entry], width: f32) {
        let indent = row.depth as f32 * INDENT;
        let size = [width - indent, ui.spacing().interact_size.y];
        let response = ui
            .horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 0.0;
                ui.add_space(indent);
                ui.add_sized(size, |ui: &mut Ui| self.row_button(ui, row, entries))
            })
            .inner;
        if !response.clicked() {
            return;
        }
        match &row.node {
            Node::Branch { path, is_open } => {
                let collapsed = self.tree.collapsed(!self.filter.is_empty());
                if *is_open {
                    collapsed.insert(path.clone());
                } else {
                    collapsed.remove(path);
                }
            }
            Node::Value(index) => {
                self.select(*index);
                self.scroll_to_selected = true;
            }
        }
    }

    fn row_button(&self, ui: &mut Ui, row: &Row, entries: &[Entry]) -> Response {
        let arrow = IdSalt::new("arrow");
        let space = Atom::custom(arrow, Vec2::splat(ARROW_SIZE));
        let label = row.label.as_str();
        let button = match &row.node {
            Node::Branch { .. } => Button::selectable(false, (space, label)),
            // Behind the label, because the right edge can be out of view.
            Node::Value(index) => Button::selectable(
                self.selected == Some(*index),
                (space, label, encryption_marker(&entries[*index])),
            ),
        };
        let button = button.right_text("").gap(GAP).atom_ui(ui);
        let name = match &row.node {
            Node::Branch { .. } => label.to_owned(),
            Node::Value(index) => {
                let marker = encryption_marker(&entries[*index]);
                format!("{label} {}", marker.text()).trim_end().to_owned()
            }
        };
        name_field(ui, &button.response, &name);
        if let Node::Branch { is_open, .. } = &row.node {
            if let Some(rect) = button.rect(arrow) {
                let openness = if *is_open { 1.0 } else { 0.0 };
                paint_default_icon(ui, openness, &button.response.clone().with_new_rect(rect));
            }
            ui.ctx()
                .accesskit_node_builder(button.response.id, |node| node.set_expanded(*is_open));
        }
        button.response
    }
}

fn row_width(ui: &Ui, row: &Row, entries: &[Entry]) -> f32 {
    let text_width = |text: WidgetText| {
        text.into_galley(
            ui,
            Some(TextWrapMode::Extend),
            f32::INFINITY,
            TextStyle::Button,
        )
        .size()
        .x
    };
    let marker = match &row.node {
        Node::Branch { .. } => 0.0,
        Node::Value(index) => text_width(encryption_marker(&entries[*index]).into()),
    };
    row.depth as f32 * INDENT
        + 2.0 * ui.spacing().button_padding.x
        + ARROW_SIZE
        + 3.0 * GAP
        + text_width(row.label.as_str().into())
        + marker
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::yaml;

    const TEXT: &str = "a:\n  b:\n    c: 1\n    d: 2\n  e: 3\nf: 4\n";

    fn outline(visible: &[usize], collapsed: &[&[&str]]) -> Vec<String> {
        let collapsed = collapsed
            .iter()
            .map(|branch| branch.iter().map(|part| (*part).to_owned()).collect())
            .collect();
        rows(&yaml::entries(TEXT).unwrap(), visible, &collapsed)
            .into_iter()
            .map(|row| {
                let marker = match row.node {
                    Node::Branch { is_open: true, .. } => "-",
                    Node::Branch { is_open: false, .. } => "+",
                    Node::Value(_) => "",
                };
                format!("{}{marker}{}", " ".repeat(row.depth), row.label)
            })
            .collect()
    }

    #[test]
    fn nests_values_below_their_branches() {
        assert_eq!(
            outline(&[0, 1, 2, 3], &[]),
            ["-a", " -b", "  c", "  d", " e", "f"]
        );
    }

    #[test]
    fn hides_what_is_in_collapsed_branches() {
        assert_eq!(
            outline(&[0, 1, 2, 3], &[&["a", "b"]]),
            ["-a", " +b", " e", "f"]
        );
        assert_eq!(outline(&[0, 1, 2, 3], &[&["a"], &["a", "b"]]), ["+a", "f"]);
    }

    #[test]
    fn shows_only_branches_with_visible_values() {
        assert_eq!(outline(&[2, 3], &[]), ["-a", " e", "f"]);
    }

    #[test]
    fn reveals_a_value_in_collapsed_branches() {
        let branch = |parts: &[&str]| parts.iter().map(|part| (*part).to_owned()).collect();
        let mut tree = Tree {
            collapsed: HashSet::from([branch(&["a"]), branch(&["a", "b"]), branch(&["x"])]),
            ..Tree::default()
        };
        tree.reveal(&["a".to_owned(), "b".to_owned(), "c".to_owned()]);
        assert_eq!(tree.collapsed, HashSet::from([branch(&["x"])]));
    }
}
