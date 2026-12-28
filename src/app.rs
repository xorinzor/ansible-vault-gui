mod batch;
mod indentation;
mod passwords;
mod rekeying;
mod syntax;
mod tree;

use std::{
    collections::HashMap,
    ops::Range,
    path::{Path, PathBuf},
    sync::{
        Arc,
        mpsc::{Receiver, Sender, channel},
    },
    thread,
};

use eframe::egui::{
    self, Align, Button, CentralPanel, Color32, Context, FontId, Frame, Galley, Id, Key,
    KeyboardShortcut, Label, Modal, Modifiers, Panel, Rect, Response, RichText, ScrollArea,
    StrokeKind, TextBuffer, TextEdit, TextFormat, TextStyle, TextWrapMode, Ui, ViewportCommand,
    text::{CCursor, CCursorRange, LayoutJob},
    vec2,
};
use zeroize::Zeroizing;

use crate::{
    ansible,
    arguments::Arguments,
    files,
    keyring::{Identity, Keyring, Seal},
    rekey, vault,
    yaml::{self, Entry, Kind},
};
use batch::Batch;
use indentation::IndentedText;
use passwords::name_field;
use rekeying::RekeyForm;
use tree::Tree;

const WITH_SHIFT: Modifiers = Modifiers::COMMAND.plus(Modifiers::SHIFT);
const OPEN_SHORTCUT: KeyboardShortcut = KeyboardShortcut::new(Modifiers::COMMAND, Key::O);
const FILES_SHORTCUT: KeyboardShortcut = KeyboardShortcut::new(WITH_SHIFT, Key::O);
const SAVE_SHORTCUT: KeyboardShortcut = KeyboardShortcut::new(Modifiers::COMMAND, Key::S);
const SAVE_AS_SHORTCUT: KeyboardShortcut = KeyboardShortcut::new(WITH_SHIFT, Key::S);
const VALUE_SHORTCUT: KeyboardShortcut = KeyboardShortcut::new(Modifiers::COMMAND, Key::E);
const DOCUMENT_SHORTCUT: KeyboardShortcut = KeyboardShortcut::new(WITH_SHIFT, Key::E);
const REKEY_SHORTCUT: KeyboardShortcut = KeyboardShortcut::new(Modifiers::COMMAND, Key::R);
const PASSWORDS_SHORTCUT: KeyboardShortcut = KeyboardShortcut::new(Modifiers::COMMAND, Key::P);
const PICKING: &str = "Waiting for file selection…";
const EDITOR_ID: &str = "document";
/// Fits the key and the buttons, so they stay in place when the selection changes.
const SELECTED_VALUE_HEIGHT: f32 = 76.0;

struct OpenFile {
    path: PathBuf,
    saved_text: String,
}

struct RevealedValue {
    index: usize,
    value: String,
}

#[derive(Clone, Copy)]
enum Action {
    Encrypt,
    Decrypt,
}

enum Notice {
    Success(String),
    Failure(String),
}

#[derive(Clone, PartialEq)]
enum Confirmation {
    SaveUnencrypted(PathBuf),
    SaveBinary(Zeroizing<Vec<u8>>),
    DecryptFiles(usize),
    /// Opens the given file, or asks for one.
    DiscardAndOpen(Option<PathBuf>),
    DiscardAndQuit,
}

/// Names the document itself, or one of its values by path.
#[derive(Clone, PartialEq, Eq, Hash)]
enum Part {
    Document,
    Value(String),
}

struct Change {
    text: String,
    notice: String,
    /// How a decrypted part was encrypted.
    seal: Option<(Part, Seal)>,
}

enum Message {
    DocumentChanged(Result<Change, String>),
    BinaryDecrypted(Zeroizing<Vec<u8>>),
    BinaryPathPicked(Option<PathBuf>, Zeroizing<Vec<u8>>),
    ValueRevealed(usize, Result<String, String>),
    FilePicked(Option<PathBuf>),
    FileOpened(PathBuf, Result<Zeroizing<Vec<u8>>, String>),
    SavePathPicked(Option<PathBuf>),
    PasswordFilePicked(Option<PathBuf>),
    Rekeyed(Result<rekeying::Rekeyed, String>),
    Batch(batch::Message),
}

#[derive(Clone, Copy, PartialEq)]
enum ValuesView {
    List,
    Tree,
}

pub struct App {
    keyring: Keyring,
    show_passwords: bool,
    /// Vault settings that Ansible would use here. The user decides whether to load them.
    ansible_settings: Option<ansible::Settings>,
    text: String,
    is_encrypted: bool,
    vault_ids: Vec<String>,
    entries: Result<Vec<Entry>, String>,
    seals: HashMap<Part, Seal>,
    selected: Option<usize>,
    scroll_to_selected: bool,
    editor_cursor: Option<usize>,
    filter: String,
    show_plaintext: bool,
    show_encrypted: bool,
    values_view: ValuesView,
    tree: Tree,
    revealed: Option<RevealedValue>,
    file: Option<OpenFile>,
    notice: Option<Notice>,
    busy: Option<String>,
    passwords_open: bool,
    rekey_form: Option<RekeyForm>,
    batch: Option<Batch>,
    confirmation: Option<Confirmation>,
    quit_confirmed: bool,
    context: Context,
    sender: Sender<Message>,
    receiver: Receiver<Message>,
}

impl App {
    pub fn new(context: &Context) -> Self {
        context.all_styles_mut(|style| {
            style.spacing.item_spacing = egui::vec2(8.0, 8.0);
            style.spacing.button_padding = egui::vec2(10.0, 5.0);
            style.spacing.interact_size.y = 26.0;
            style.visuals.weak_text_alpha = 0.8;
            if style.visuals.dark_mode {
                style.visuals.error_fg_color = Color32::from_rgb(255, 130, 120);
            }
        });
        let (sender, receiver) = channel();
        Self {
            keyring: Keyring::default(),
            show_passwords: false,
            ansible_settings: None,
            text: String::new(),
            is_encrypted: false,
            vault_ids: Vec::new(),
            entries: Ok(Vec::new()),
            seals: HashMap::new(),
            selected: None,
            scroll_to_selected: false,
            editor_cursor: None,
            filter: String::new(),
            show_plaintext: true,
            show_encrypted: true,
            values_view: ValuesView::List,
            tree: Tree::default(),
            revealed: None,
            file: None,
            notice: None,
            busy: None,
            passwords_open: false,
            rekey_form: None,
            batch: None,
            confirmation: None,
            quit_confirmed: false,
            context: context.clone(),
            sender,
            receiver,
        }
    }

    /// Applies the command line.
    pub fn start_with(&mut self, arguments: Arguments) {
        self.keyring = arguments.keyring;
        match <[PathBuf; 1]>::try_from(arguments.files) {
            Ok([file]) => self.open(file),
            Err(files) => {
                self.look_for_ansible_settings(files.first().map(PathBuf::as_path));
                if !files.is_empty() {
                    self.add_to_batch(files);
                }
            }
        }
    }

    pub fn text(&self) -> &str {
        &self.text
    }

    pub fn is_ready(&self) -> bool {
        self.busy.is_none()
    }

    /// Replaces the document, as pasting or opening a file does.
    pub fn set_text(&mut self, text: String) {
        self.text = text;
        self.selected = None;
        self.tree = Tree::default();
        self.seals.clear();
        self.document_changed();
    }

    // --- Background work ---

    fn spawn(&self, work: impl FnOnce(&dyn Fn(Message)) + Send + 'static) {
        let sender = self.sender.clone();
        let context = self.context.clone();
        thread::spawn(move || {
            work(&|message| {
                // Sending fails only when the window has already closed.
                let _ = sender.send(message);
                context.request_repaint();
            });
        });
    }

    fn transform_document(&mut self, action: Action) {
        let keyring = self.keyring.clone();
        let text = self.text.clone();
        let previous = self.seals.get(&Part::Document).cloned();
        self.start(match action {
            Action::Encrypt => "Encrypting document…",
            Action::Decrypt => "Decrypting document…",
        });
        self.spawn(move |send| {
            send(match action {
                Action::Encrypt => Message::DocumentChanged(
                    keyring
                        .encrypt(text.as_bytes(), previous.as_ref())
                        .map(|envelope| Change {
                            notice: format!("Document encrypted{}.", with_vault_id(&envelope)),
                            text: envelope,
                            seal: None,
                        }),
                ),
                Action::Decrypt => {
                    match keyring.decrypt(&yaml::vault_envelope(&text).unwrap_or(text)) {
                        Err(error) => Message::DocumentChanged(Err(error)),
                        Ok(opened) => match str::from_utf8(&opened.plaintext) {
                            Err(_) => Message::BinaryDecrypted(opened.plaintext),
                            Ok(text) => Message::DocumentChanged(Ok(Change {
                                text: text.to_owned(),
                                notice: "Document decrypted.".to_owned(),
                                seal: Some((Part::Document, opened.seal)),
                            })),
                        },
                    }
                }
            });
        });
    }

    fn transform_value(&mut self, index: usize, entry: &Entry) {
        let keyring = self.keyring.clone();
        let text = self.text.clone();
        let value = entry.value.clone();
        let kind = entry.kind;
        let part = Part::Value(entry.path.clone());
        let previous = self.seals.get(&part).cloned();
        self.start(match kind {
            Kind::Plain => "Encrypting value…",
            Kind::Vault => "Decrypting value…",
        });
        self.spawn(move |send| {
            send(Message::DocumentChanged(match kind {
                Kind::Plain => keyring
                    .encrypt(value.as_bytes(), previous.as_ref())
                    .and_then(|envelope| {
                        Ok(Change {
                            text: yaml::insert_encrypted(&text, index, &envelope)?,
                            notice: format!("Value encrypted{}.", with_vault_id(&envelope)),
                            seal: None,
                        })
                    }),
                Kind::Vault => decrypt_value(&keyring, &value).and_then(|(plaintext, seal)| {
                    Ok(Change {
                        text: yaml::insert_decrypted(&text, index, &plaintext)?,
                        notice: "Value decrypted.".to_owned(),
                        seal: Some((part, seal)),
                    })
                }),
            }));
        });
    }

    fn reveal_value(&mut self, index: usize, entry: &Entry) {
        let keyring = self.keyring.clone();
        let value = entry.value.clone();
        self.start("Decrypting value…");
        self.spawn(move |send| {
            send(Message::ValueRevealed(
                index,
                decrypt_value(&keyring, &value).map(|(plaintext, _)| plaintext),
            ));
        });
    }

    fn start(&mut self, activity: &str) {
        self.notice = None;
        self.revealed = None;
        self.busy = Some(activity.to_owned());
    }

    fn pick_file_to_open(&mut self) {
        self.start(PICKING);
        self.spawn(|send| {
            let path = rfd::FileDialog::new().set_title("Open file").pick_file();
            send(Message::FilePicked(path));
        });
    }

    fn open(&mut self, path: PathBuf) {
        self.start("Opening file…");
        self.spawn(move |send| {
            let content = files::read(&path);
            send(Message::FileOpened(path, content));
        });
    }

    fn pick_binary_path(&mut self, content: Zeroizing<Vec<u8>>) {
        self.start(PICKING);
        self.spawn(move |send| {
            let path = rfd::FileDialog::new()
                .set_title("Save decrypted file")
                .save_file();
            send(Message::BinaryPathPicked(path, content));
        });
    }

    fn pick_save_path(&mut self) {
        let current = self.file.as_ref().map(|file| file.path.clone());
        self.start(PICKING);
        self.spawn(move |send| {
            let mut dialog = rfd::FileDialog::new().set_title("Save file");
            if let Some(path) = current {
                if let Some(directory) = path.parent() {
                    dialog = dialog.set_directory(directory);
                }
                if let Some(name) = path.file_name() {
                    dialog = dialog.set_file_name(name.to_string_lossy());
                }
            }
            send(Message::SavePathPicked(dialog.save_file()));
        });
    }

    fn receive_messages(&mut self) {
        while let Ok(message) = self.receiver.try_recv() {
            self.handle(message);
        }
    }

    fn handle(&mut self, message: Message) {
        self.busy = None;
        match message {
            Message::DocumentChanged(Ok(change)) => {
                self.replace_text(change.text);
                self.seals.extend(change.seal);
                self.succeed(change.notice);
            }
            Message::BinaryDecrypted(content) => {
                self.confirmation = Some(Confirmation::SaveBinary(content));
            }
            Message::BinaryPathPicked(Some(path), content) => {
                match files::write_atomically(&path, &content) {
                    Ok(()) => self.succeed(format!("Saved {}.", path.display())),
                    Err(error) => {
                        self.fail(format!("Cannot save {}: {error}.", path.display()));
                    }
                }
            }
            Message::ValueRevealed(index, Ok(value)) => {
                self.revealed = Some(RevealedValue { index, value });
            }
            Message::FilePicked(Some(path)) => self.open(path),
            Message::FileOpened(path, Ok(content)) => match str::from_utf8(&content) {
                Ok(text) => self.show_file(path, text.to_owned()),
                Err(_) => {
                    self.add_to_batch(vec![path]);
                    self.succeed("The file is not text. You can still encrypt it as a whole.");
                }
            },
            Message::SavePathPicked(Some(path)) => self.request_save(path),
            Message::PasswordFilePicked(Some(path)) => {
                let directory = path.parent().unwrap_or(Path::new("/")).to_owned();
                self.keyring.add([Identity::file("", path, directory)]);
            }
            Message::Rekeyed(Ok(rekeyed)) => self.finish_rekeying(rekeyed),
            Message::Batch(message) => self.handle_batch(message),
            Message::FilePicked(None)
            | Message::SavePathPicked(None)
            | Message::PasswordFilePicked(None)
            | Message::BinaryPathPicked(None, _) => {}
            Message::DocumentChanged(Err(error))
            | Message::ValueRevealed(_, Err(error))
            | Message::Rekeyed(Err(error))
            | Message::FileOpened(_, Err(error)) => self.fail(error),
        }
    }

    pub fn fail(&mut self, message: impl Into<String>) {
        self.notice = Some(Notice::Failure(message.into()));
    }

    fn succeed(&mut self, message: impl Into<String>) {
        self.notice = Some(Notice::Success(message.into()));
    }

    // --- Document state ---

    fn show_file(&mut self, path: PathBuf, text: String) {
        self.set_text(text.clone());
        self.forget_undo_history();
        self.look_for_ansible_settings(Some(&path));
        self.file = Some(OpenFile {
            path,
            saved_text: text,
        });
    }

    /// Shows the result of an action. Undo can bring back the text from before it.
    fn replace_text(&mut self, text: String) {
        self.text = text;
        self.document_changed();
        self.scroll_to_selected = self.selected.is_some();
    }

    fn document_changed(&mut self) {
        self.revealed = None;
        self.is_encrypted = yaml::vault_envelope(&self.text).is_some();
        self.entries = if self.is_encrypted {
            Ok(Vec::new())
        } else {
            yaml::entries(&self.text)
        };
        self.vault_ids = rekey::vault_ids(&self.text);
        let count = self.entries.as_ref().map_or(0, Vec::len);
        self.selected = self.selected.filter(|index| *index < count);
    }

    /// Without this, undo would bring back the content of the previous file.
    fn forget_undo_history(&self) {
        let id = Id::unique(EDITOR_ID);
        if let Some(mut state) = TextEdit::load_state(&self.context, id) {
            state.clear_undoer();
            state.store(&self.context, id);
        }
    }

    fn has_unsaved_changes(&self) -> bool {
        self.file
            .as_ref()
            .is_some_and(|file| file.saved_text != self.text)
    }

    /// Opens a file, or asks for one without a path.
    fn request_open(&mut self, path: Option<PathBuf>) {
        if self.has_unsaved_changes() {
            self.confirmation = Some(Confirmation::DiscardAndOpen(path));
        } else {
            self.open_or_pick(path);
        }
    }

    fn open_or_pick(&mut self, path: Option<PathBuf>) {
        match path {
            Some(path) => self.open(path),
            None => self.pick_file_to_open(),
        }
    }

    fn open_dropped_files(&mut self, ui: &Ui) {
        let mut paths: Vec<PathBuf> = ui.input(|input| {
            let dropped = input.raw.dropped_files.iter();
            dropped.map(|file| file.path().to_owned()).collect()
        });
        if paths.is_empty() || self.busy.is_some() {
            return;
        }
        if self.batch.is_some() || paths.len() > 1 {
            self.add_to_batch(paths);
        } else if !self.has_dialog() {
            self.request_open(paths.pop());
        }
    }

    fn request_save(&mut self, path: PathBuf) {
        let exposes_secrets = self
            .file
            .as_ref()
            .is_some_and(|file| removes_encryption(&file.saved_text, &self.text));
        if exposes_secrets {
            self.confirmation = Some(Confirmation::SaveUnencrypted(path));
        } else {
            self.save(path);
        }
    }

    fn save(&mut self, path: PathBuf) {
        match files::write_atomically(&path, self.text.as_bytes()) {
            Ok(()) => {
                self.succeed(format!("Saved {}.", path.display()));
                self.file = Some(OpenFile {
                    path,
                    saved_text: self.text.clone(),
                });
            }
            Err(error) => self.fail(format!("Cannot save {}: {error}.", path.display())),
        }
    }

    fn save_or_pick_path(&mut self) {
        match &self.file {
            Some(file) => self.request_save(file.path.clone()),
            None => self.pick_save_path(),
        }
    }

    /// Explains why vault actions are unavailable, or returns `None` when they are available.
    fn blocker(&self) -> Option<&'static str> {
        if self.keyring.is_blank() {
            Some("Enter the vault password first.")
        } else {
            None
        }
    }

    // --- User interface ---

    fn has_dialog(&self) -> bool {
        self.passwords_open
            || self.rekey_form.is_some()
            || self.batch.is_some()
            || self.confirmation.is_some()
    }

    fn handle_shortcuts(&mut self, ui: &Ui) {
        if self.busy.is_some() || self.has_dialog() {
            return;
        }
        let pressed = |shortcut| ui.input_mut(|input| input.consume_shortcut(shortcut));
        // Shortcuts with Shift also match without it, so they come first.
        if pressed(&FILES_SHORTCUT) {
            self.add_to_batch(Vec::new());
        } else if pressed(&OPEN_SHORTCUT) {
            self.request_open(None);
        } else if pressed(&SAVE_AS_SHORTCUT) {
            self.pick_save_path();
        } else if pressed(&SAVE_SHORTCUT) {
            self.save_or_pick_path();
        } else if pressed(&PASSWORDS_SHORTCUT) {
            self.passwords_open = true;
        } else if pressed(&DOCUMENT_SHORTCUT) {
            if let Some(reason) = self.blocker() {
                self.fail(reason);
            } else if self.is_encrypted {
                self.transform_document(Action::Decrypt);
            } else if !self.text.trim().is_empty() {
                self.transform_document(Action::Encrypt);
            }
        } else if pressed(&VALUE_SHORTCUT) {
            let entry = self
                .selected
                .and_then(|index| Some((index, self.entries.as_ref().ok()?.get(index)?.clone())));
            if let Some(reason) = self.blocker() {
                self.fail(reason);
            } else if let Some((index, entry)) = entry {
                self.transform_value(index, &entry);
            } else {
                self.fail("Select a value first.");
            }
        } else if pressed(&REKEY_SHORTCUT) {
            if let Some(reason) = self.blocker() {
                self.fail(reason);
            } else if self.vault_ids.is_empty() {
                self.fail("There is nothing encrypted to change.");
            } else {
                self.rekey_form = Some(RekeyForm::for_document(self.vault_ids.clone()));
            }
        }
    }

    fn handle_close_request(&mut self, ui: &Ui) {
        if ui.input(|input| input.viewport().close_requested())
            && self.has_unsaved_changes()
            && !self.quit_confirmed
        {
            ui.send_viewport_cmd(ViewportCommand::CancelClose);
            self.confirmation = Some(Confirmation::DiscardAndQuit);
        }
    }

    fn toolbar(&mut self, ui: &mut Ui) {
        let blocker = self.blocker();
        ui.horizontal_wrapped(|ui| {
            if ui
                .button("Open…")
                .on_hover_text(ui.ctx().format_shortcut(&OPEN_SHORTCUT))
                .clicked()
            {
                self.request_open(None);
            }
            if ui
                .button("Files…")
                .on_hover_text(format!(
                    "Encrypt or decrypt several files at once. {}",
                    ui.ctx().format_shortcut(&FILES_SHORTCUT)
                ))
                .clicked()
            {
                self.add_to_batch(Vec::new());
            }
            if ui
                .add_enabled(
                    self.file.is_none() || self.has_unsaved_changes(),
                    Button::new("Save"),
                )
                .on_hover_text(ui.ctx().format_shortcut(&SAVE_SHORTCUT))
                .clicked()
            {
                self.save_or_pick_path();
            }
            if ui
                .button("Save as…")
                .on_hover_text(ui.ctx().format_shortcut(&SAVE_AS_SHORTCUT))
                .clicked()
            {
                self.pick_save_path();
            }
            ui.separator();

            let has_text = !self.text.trim().is_empty();
            if vault_button(
                ui,
                "Encrypt document",
                blocker,
                has_text && !self.is_encrypted,
                DOCUMENT_SHORTCUT,
            ) {
                self.transform_document(Action::Encrypt);
            }
            if vault_button(
                ui,
                "Decrypt document",
                blocker,
                self.is_encrypted,
                DOCUMENT_SHORTCUT,
            ) {
                self.transform_document(Action::Decrypt);
            }
            let has_secrets = !self.vault_ids.is_empty();
            if vault_button(ui, "Change password…", blocker, has_secrets, REKEY_SHORTCUT) {
                self.rekey_form = Some(RekeyForm::for_document(self.vault_ids.clone()));
            }
            ui.separator();

            if ui.add_enabled(has_text, Button::new("Copy")).clicked() {
                ui.copy_text(self.text.clone());
                self.succeed("Document copied.");
            }
            if let Some(file) = &self.file {
                let marker = if self.has_unsaved_changes() {
                    "• "
                } else {
                    ""
                };
                let name = file.path.file_name().unwrap_or_default().to_string_lossy();
                ui.add(Label::new(format!("{marker}{name}")).truncate())
                    .on_hover_text(file.path.display().to_string());
            }
        });
    }

    fn status_bar(&self, ui: &mut Ui) {
        ui.horizontal(|ui| {
            if let Some(activity) = &self.busy {
                ui.spinner();
                ui.label(activity);
                return;
            }
            match &self.notice {
                Some(Notice::Success(message)) => ui.label(message),
                Some(Notice::Failure(message)) => ui.add(
                    Label::new(RichText::new(message).color(ui.visuals().error_fg_color)).wrap(),
                ),
                None if self.is_encrypted => ui.weak(format!(
                    "The document is encrypted{}.",
                    with_vault_id(&self.text)
                )),
                None => ui.weak("Ready."),
            };
        });
    }

    fn values_panel(&mut self, ui: &mut Ui) {
        ui.heading("YAML values");
        if self.is_encrypted {
            ui.weak("Decrypt the document to see its values.");
            return;
        }
        let entries = match &self.entries {
            Ok(entries) if entries.is_empty() => {
                ui.weak("Paste YAML or open a file, then select a value to encrypt or decrypt.");
                return;
            }
            Ok(entries) => entries.clone(),
            Err(error) => {
                ui.colored_label(ui.visuals().warn_fg_color, "The text is not valid YAML.");
                ui.weak(error);
                return;
            }
        };

        let selected = self
            .selected
            .and_then(|index| entries.get(index).map(|entry| (index, entry)));
        Panel::bottom("selected value")
            .resizable(false)
            .min_size(SELECTED_VALUE_HEIGHT)
            .frame(Frame::new().inner_margin(egui::Margin::symmetric(0, 8)))
            .show(ui, |ui| match selected {
                Some((index, entry)) => self.selected_value(ui, index, entry),
                None => {
                    ui.weak("Select a value above or click it in the text.");
                }
            });

        CentralPanel::no_frame().show(ui, |ui| {
            ui.horizontal(|ui| {
                values_view_toggle(ui, &mut self.values_view);
                if self.values_view == ValuesView::Tree {
                    let visible = self.visible_entries(&entries);
                    self.tree_button(ui, &entries, &visible);
                }
            });
            let filter_field = ui.add(
                TextEdit::singleline(&mut self.filter)
                    .hint_text("Filter by key")
                    .desired_width(f32::INFINITY),
            );
            if filter_field.changed() {
                self.tree.search_changed();
            }
            ui.horizontal(|ui| {
                ui.checkbox(&mut self.show_plaintext, "Plaintext");
                ui.checkbox(&mut self.show_encrypted, "Encrypted");
            });
            let visible = self.visible_entries(&entries);
            if self.values_view == ValuesView::Tree {
                self.value_tree(ui, &entries, &visible);
                return;
            }
            let row_height = ui.spacing().interact_size.y;
            ScrollArea::vertical().auto_shrink(false).show_rows(
                ui,
                row_height,
                visible.len(),
                |ui, rows| {
                    ui.style_mut().wrap_mode = Some(TextWrapMode::Truncate);
                    for index in &visible[rows] {
                        self.value_row(ui, *index, &entries[*index]);
                    }
                },
            );
        });
    }

    /// Returns the indexes of the values that pass the filters.
    fn visible_entries(&self, entries: &[Entry]) -> Vec<usize> {
        let filter = self.filter.to_lowercase();
        let passes = |entry: &Entry| {
            let is_kind_shown = match entry.kind {
                Kind::Plain => self.show_plaintext,
                Kind::Vault => self.show_encrypted,
            };
            is_kind_shown && entry.path.to_lowercase().contains(&filter)
        };
        (0..entries.len())
            .filter(|index| passes(&entries[*index]))
            .collect()
    }

    fn value_row(&mut self, ui: &mut Ui, index: usize, entry: &Entry) {
        let row = ui.add_sized(
            [ui.available_width(), ui.spacing().interact_size.y],
            Button::selectable(self.selected == Some(index), entry.path.as_str())
                .right_text(encryption_marker(entry)),
        );
        if row.clicked() {
            self.select(index);
            self.scroll_to_selected = true;
        }
    }

    fn select(&mut self, index: usize) {
        if self.selected != Some(index) {
            self.selected = Some(index);
            self.revealed = None;
        }
        if let Some(entry) = self.entries.as_ref().ok().and_then(|all| all.get(index)) {
            self.tree.reveal(&entry.segments);
        }
    }

    fn selected_value(&mut self, ui: &mut Ui, index: usize, entry: &Entry) {
        ui.add(Label::new(RichText::new(format!("key: {}", entry.path)).strong()).wrap());
        let blocker = self.blocker();
        let is_revealed = self
            .revealed
            .as_ref()
            .is_some_and(|value| value.index == index);
        ui.horizontal(|ui| match entry.kind {
            Kind::Plain => {
                if vault_button(ui, "Encrypt value", blocker, true, VALUE_SHORTCUT) {
                    self.transform_value(index, entry);
                }
            }
            Kind::Vault => {
                if vault_button(ui, "Decrypt value", blocker, true, VALUE_SHORTCUT) {
                    self.transform_value(index, entry);
                }
                if is_revealed {
                    if ui.button("Hide").clicked() {
                        self.revealed = None;
                    }
                    return;
                }
                let view = ui.add_enabled(blocker.is_none(), Button::new("View"));
                if view
                    .on_disabled_hover_text(blocker.unwrap_or_default())
                    .clicked()
                {
                    self.reveal_value(index, entry);
                }
            }
        });

        let Some(revealed) = self.revealed.as_ref().filter(|value| value.index == index) else {
            return;
        };
        if code_block(ui, &revealed.value) {
            ui.copy_text(revealed.value.clone());
            self.succeed("Value copied.");
        }
    }

    fn editor(&mut self, ui: &mut Ui) {
        let entries = self.entries.as_deref().unwrap_or_default();
        let selected = self.selected;
        let is_encrypted = self.is_encrypted;
        let mut layouter = |ui: &Ui, buffer: &dyn TextBuffer, _wrap_width: f32| {
            highlight(ui, buffer.as_str(), entries, selected, is_encrypted)
        };

        let mut changed = false;
        let mut cursor = None;
        let scroll_target = selected
            .filter(|_| self.scroll_to_selected)
            .and_then(|index| entries.get(index))
            .map(|entry| self.text[..entry.span.start].chars().count());

        let mut document = IndentedText(&mut self.text);
        ScrollArea::both().auto_shrink(false).show(ui, |ui| {
            let height = ui.available_height();
            let output = TextEdit::multiline(&mut document)
                .id(Id::unique(EDITOR_ID))
                .code_editor()
                .hint_text("Paste vault-encrypted content or YAML here, or open a file.")
                .desired_width(f32::INFINITY)
                .min_size(egui::vec2(0.0, height))
                .layouter(&mut layouter)
                .show(ui);
            changed = output.response.response.changed();
            cursor = output
                .cursor_range
                .map(|range: CCursorRange| range.primary.index.into());
            if let Some(target) = scroll_target {
                let position = output.galley.pos_from_cursor(CCursor::new(target));
                ui.scroll_to_rect(
                    position.translate(output.galley_pos.to_vec2()),
                    Some(Align::Center),
                );
            }
        });
        self.scroll_to_selected = false;

        if changed {
            self.document_changed();
            self.notice = None;
        }
        if cursor != self.editor_cursor {
            self.editor_cursor = cursor;
            if let Some(cursor) = cursor
                && let Ok(entries) = &self.entries
                && let Some(index) = entry_at(&self.text, entries, cursor)
            {
                self.select(index);
            }
        }
    }

    fn confirmation_dialog(&mut self, context: &Context) {
        let Some(confirmation) = self.confirmation.clone() else {
            return;
        };
        let (title, explanation, confirm) = match &confirmation {
            Confirmation::SaveUnencrypted(path) => (
                "Save decrypted secrets?",
                format!(
                    "This writes values that were encrypted as plain text to {}.",
                    path.display()
                ),
                "Save unencrypted",
            ),
            Confirmation::SaveBinary(_) => (
                "Save the decrypted file?",
                "The decrypted content is not text, so the editor cannot show it.".to_owned(),
                "Save as…",
            ),
            Confirmation::DecryptFiles(count) => (
                "Decrypt files in place?",
                format!(
                    "This writes the secrets of {} to disk as plain text.",
                    batch::files(*count)
                ),
                "Decrypt",
            ),
            Confirmation::DiscardAndOpen(_) | Confirmation::DiscardAndQuit => (
                "Discard unsaved changes?",
                "The open file has changes that you have not saved.".to_owned(),
                "Discard changes",
            ),
        };
        let mut confirmed = false;
        let modal = Modal::new(Id::unique("confirmation")).show(context, |ui| {
            ui.set_width(380.0);
            ui.heading(title);
            ui.label(explanation);
            ui.horizontal(|ui| {
                confirmed = ui.button(confirm).clicked();
                ui.button("Cancel").clicked()
            })
            .inner
        });
        if confirmed {
            self.confirmation = None;
            match confirmation {
                Confirmation::SaveUnencrypted(path) => self.save(path),
                Confirmation::SaveBinary(content) => self.pick_binary_path(content),
                Confirmation::DecryptFiles(_) => self.run_batch(batch::Job::Decrypt),
                Confirmation::DiscardAndOpen(path) => self.open_or_pick(path),
                Confirmation::DiscardAndQuit => {
                    self.quit_confirmed = true;
                    context.send_viewport_cmd(ViewportCommand::Close);
                }
            }
        } else if modal.inner || modal.should_close() {
            self.confirmation = None;
        }
    }
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut Ui, _frame: &mut eframe::Frame) {
        self.receive_messages();
        self.handle_close_request(ui);
        self.handle_shortcuts(ui);
        self.open_dropped_files(ui);

        let is_idle = self.busy.is_none();
        Panel::top("controls").show(ui, |ui| {
            ui.add_space(4.0);
            self.password_bar(ui);
            ui.add_enabled_ui(is_idle, |ui| self.toolbar(ui));
            ui.add_space(4.0);
        });
        Panel::bottom("status").show(ui, |ui| self.status_bar(ui));
        Panel::right("values")
            .default_size(340.0)
            .min_size(240.0)
            .show(ui, |ui| {
                ui.add_enabled_ui(is_idle, |ui| self.values_panel(ui));
            });
        CentralPanel::default().show(ui, |ui| {
            ui.add_enabled_ui(is_idle, |ui| self.editor(ui));
        });

        let context = ui.ctx().clone();
        self.batch_dialog(&context);
        self.rekey_dialog(&context);
        self.passwords_dialog(&context);
        self.confirmation_dialog(&context);
    }
}

/// Shows a button that explains on hover why it is disabled, or else its shortcut.
fn vault_button(
    ui: &mut Ui,
    label: &str,
    blocker: Option<&str>,
    applicable: bool,
    shortcut: KeyboardShortcut,
) -> bool {
    let button = ui
        .add_enabled(applicable && blocker.is_none(), Button::new(label))
        .on_hover_text(ui.ctx().format_shortcut(&shortcut));
    match blocker {
        Some(reason) if applicable => button.on_disabled_hover_text(reason).clicked(),
        _ => button.clicked(),
    }
}

fn encryption_marker(entry: &Entry) -> RichText {
    let marker = match (entry.kind, vault::vault_id(&entry.value)) {
        (Kind::Plain, _) => String::new(),
        (Kind::Vault, "") => "encrypted".to_owned(),
        (Kind::Vault, vault_id) => format!("encrypted, {vault_id}"),
    };
    RichText::new(marker).small().weak()
}

/// Shows both views in one pill, with the current one filled.
fn values_view_toggle(ui: &mut Ui, view: &mut ValuesView) {
    const ROUND: u8 = 13;
    Frame::new()
        .fill(ui.visuals().extreme_bg_color)
        .corner_radius(ROUND)
        .show(ui, |ui| {
            ui.spacing_mut().item_spacing.x = 0.0;
            ui.horizontal(|ui| {
                for (option, label) in [(ValuesView::List, "List"), (ValuesView::Tree, "Tree")] {
                    let button = Button::selectable(*view == option, label).corner_radius(ROUND);
                    if ui.add(button).clicked() {
                        *view = option;
                    }
                }
            });
        });
}

/// Shows read-only text with a copy icon behind it. Returns whether the user clicked the icon.
fn code_block(ui: &mut Ui, mut text: &str) -> bool {
    const ICON_SIZE: f32 = 24.0;
    Frame::new()
        .fill(ui.visuals().extreme_bg_color)
        .stroke(ui.visuals().widgets.noninteractive.bg_stroke)
        .corner_radius(4)
        .inner_margin(4)
        .show(ui, |ui| {
            ui.horizontal_top(|ui| {
                let text_width = ui.available_width() - ICON_SIZE - ui.spacing().item_spacing.x;
                ScrollArea::vertical()
                    .id_salt("code block")
                    .max_width(text_width)
                    .max_height(160.0)
                    .auto_shrink([false, true])
                    .show(ui, |ui| {
                        ui.add(
                            TextEdit::multiline(&mut text)
                                .code_editor()
                                .frame(Frame::new().inner_margin(4))
                                .desired_rows(1)
                                .desired_width(f32::INFINITY),
                        );
                    });
                let copy = ui.add_sized([ICON_SIZE; 2], Button::new("").frame_when_inactive(false));
                name_field(ui, &copy, "Copy value");
                paint_copy_icon(ui, &copy);
                copy.on_hover_text("Copy value").clicked()
            })
            .inner
        })
        .inner
}

/// Draws two overlapping sheets, because the bundled fonts have no copy icon.
fn paint_copy_icon(ui: &Ui, button: &Response) {
    let visuals = ui.style().interact(button);
    let sheet = Rect::from_center_size(button.rect.center(), vec2(8.0, 10.0));
    let offset = vec2(2.0, 2.0);
    for (rect, fill) in [
        (sheet.translate(-offset), Color32::TRANSPARENT),
        (sheet.translate(offset), ui.visuals().extreme_bg_color),
    ] {
        ui.painter()
            .rect(rect, 1.5, fill, visuals.fg_stroke, StrokeKind::Middle);
    }
}

/// Continues a sentence with the vault ID of an envelope, if it has one.
fn with_vault_id(envelope: &str) -> String {
    match vault::vault_id(envelope.trim_start()) {
        "" => String::new(),
        vault_id => format!(" with vault ID {vault_id}"),
    }
}

fn highlight(
    ui: &Ui,
    text: &str,
    entries: &[Entry],
    selected: Option<usize>,
    is_encrypted: bool,
) -> Arc<Galley> {
    let font: FontId = TextStyle::Monospace.resolve(ui.style());
    let normal = TextFormat::simple(font.clone(), ui.visuals().text_color());
    let muted = TextFormat::simple(font, ui.visuals().weak_text_color());
    let mut job = LayoutJob::default();
    job.wrap.max_width = f32::INFINITY;

    if is_encrypted {
        job.append(text, 0.0, muted);
        return ui.fonts_mut(|fonts| fonts.layout_job(job));
    }

    let tokens = syntax::tokens(text);
    let mut position = 0;
    for (index, entry) in entries.iter().enumerate() {
        let is_selected = selected == Some(index);
        if entry.kind == Kind::Plain && !is_selected {
            continue;
        }
        // While the user types, `entries` can briefly lag behind `text`.
        if entry.span.start < position || text.get(entry.span.clone()).is_none() {
            break;
        }
        append_colored(
            ui,
            &mut job,
            text,
            position..entry.span.start,
            &tokens,
            &normal,
        );
        let mut format = if is_selected { &normal } else { &muted }.clone();
        if is_selected {
            format.background = selection_background(ui);
        }
        match entry.kind {
            Kind::Plain => {
                append_colored(ui, &mut job, text, entry.span.clone(), &tokens, &format);
            }
            Kind::Vault => job.append(&text[entry.span.clone()], 0.0, format),
        }
        position = entry.span.end;
    }
    append_colored(ui, &mut job, text, position..text.len(), &tokens, &normal);
    ui.fonts_mut(|fonts| fonts.layout_job(job))
}

/// Appends a part of the text with the colors of its tokens.
fn append_colored(
    ui: &Ui,
    job: &mut LayoutJob,
    text: &str,
    range: Range<usize>,
    tokens: &[syntax::Token],
    format: &TextFormat,
) {
    let mut position = range.start;
    let first = tokens.partition_point(|token| token.span.end <= range.start);
    for token in &tokens[first..] {
        let start = token.span.start.max(range.start);
        let end = token.span.end.min(range.end);
        if start >= end {
            break;
        }
        job.append(&text[position..start], 0.0, format.clone());
        let mut colored = format.clone();
        colored.color = token.kind.color(ui.visuals());
        job.append(&text[start..end], 0.0, colored);
        position = end;
    }
    job.append(&text[position..range.end], 0.0, format.clone());
}

fn selection_background(ui: &Ui) -> Color32 {
    ui.visuals().selection.bg_fill.gamma_multiply(0.45)
}

/// Finds the value under the cursor, or else the one on the cursor's line.
fn entry_at(text: &str, entries: &[Entry], cursor: usize) -> Option<usize> {
    let offset = text
        .char_indices()
        .nth(cursor)
        .map_or(text.len(), |(offset, _)| offset);
    let line_start = text[..offset].rfind('\n').map_or(0, |newline| newline + 1);
    let line_end = text[offset..]
        .find('\n')
        .map_or(text.len(), |newline| offset + newline);
    entries
        .iter()
        .position(|entry| entry.span.start <= offset && offset <= entry.span.end)
        .or_else(|| {
            entries
                .iter()
                .position(|entry| (line_start..=line_end).contains(&entry.span.start))
        })
}

fn decrypt_value(keyring: &Keyring, value: &str) -> Result<(String, Seal), String> {
    let envelope =
        yaml::vault_envelope(value).ok_or("The value has a !vault tag but holds no vault data.")?;
    let opened = keyring.decrypt(&envelope)?;
    let plaintext = str::from_utf8(&opened.plaintext)
        .map_err(|_| "The decrypted value is binary, not text. Use the command line.")?;
    Ok((plaintext.to_owned(), opened.seal))
}

fn removes_encryption(saved: &str, current: &str) -> bool {
    let vault_values = |text: &str| {
        yaml::entries(text).map_or(0, |entries| {
            entries
                .iter()
                .filter(|entry| entry.kind == Kind::Vault)
                .count()
        })
    };
    if yaml::vault_envelope(current).is_some() {
        return false;
    }
    yaml::vault_envelope(saved).is_some() || vault_values(current) < vault_values(saved)
}

#[cfg(test)]
mod tests {
    use super::*;

    const VAULTED: &str = "a: !vault |\n  $ANSIBLE_VAULT;1.1;AES256\n  61\nb: 1\n";

    #[test]
    fn detects_when_saving_exposes_secrets() {
        let envelope = "$ANSIBLE_VAULT;1.1;AES256\n61\n";
        assert!(removes_encryption(envelope, "a: 1\n"));
        assert!(removes_encryption(VAULTED, "a: x\nb: 1\n"));
        assert!(!removes_encryption(VAULTED, envelope));
        assert!(!removes_encryption(VAULTED, VAULTED));
        assert!(!removes_encryption("a: 1\n", "a: 2\n"));
    }

    #[test]
    fn finds_the_value_for_a_cursor_position() {
        let entries = yaml::entries(VAULTED).unwrap();
        let at = |needle: &str| entry_at(VAULTED, &entries, VAULTED.find(needle).unwrap());
        assert_eq!(at("a:"), Some(0));
        assert_eq!(at("61"), Some(0));
        assert_eq!(at("b:"), Some(1));
    }
}
