//! The password bar and the dialog that manages several passwords.

use std::path::Path;

use eframe::egui::{
    Button, CollapsingHeader, ComboBox, Context, Grid, Id, Label, Modal, RichText, ScrollArea,
    TextEdit, Ui,
};

use super::{App, Message, PASSWORDS_SHORTCUT, PICKING};
use crate::{
    ansible,
    keyring::{Identity, Key, Keyring, Source},
};

const PASSWORD_WIDTH: f32 = 320.0;
const SMALLEST_PASSWORD_WIDTH: f32 = 160.0;
/// Room for the controls behind the password field, so they fit in a small window.
const PASSWORD_CONTROLS_WIDTH: f32 = 440.0;
const VAULT_ID_WIDTH: f32 = 110.0;

enum Edit {
    MoveUp(usize),
    Remove(Key),
}

impl App {
    pub(super) fn look_for_ansible_settings(&mut self, file: Option<&Path>) {
        self.ansible_settings = ansible::find(file);
    }

    fn use_ansible_settings(&mut self) {
        let path = self.file.as_ref().map(|file| file.path.clone());
        self.look_for_ansible_settings(path.as_deref());
        let Some(settings) = self.ansible_settings.take() else {
            self.fail("Neither ansible.cfg nor the environment has vault settings.");
            return;
        };
        let count = settings.identities.len();
        self.keyring.add(settings.identities);
        self.keyring.only_matching_ids = settings.only_matching_ids;
        if let Some(salt) = settings.fixed_salt {
            *self.keyring.fixed_salt = salt;
        }
        let passwords = match count {
            1 => "1 password".to_owned(),
            count => format!("{count} passwords"),
        };
        self.succeed(format!("Added {passwords} from {}.", settings.origin));
        if let Some(vault_id) = settings.encrypt_id {
            match self.keyring.find_id(&vault_id).map(|identity| identity.key) {
                Some(key) => self.keyring.encrypt_with = Some(key),
                None => self.fail(format!(
                    "Ansible encrypts with vault ID {vault_id} here, but has no password for it."
                )),
            }
        }
    }

    pub(super) fn password_bar(&mut self, ui: &mut Ui) {
        ui.horizontal_wrapped(|ui| {
            let count = self.keyring.identities.len();
            let first = &mut self.keyring.identities[0];
            let label = ui.label(match first.vault_id.as_str() {
                "" => "Vault password".to_owned(),
                vault_id => format!("Vault password ({vault_id})"),
            });
            match &mut first.source {
                Source::Typed(password) => {
                    // The panel can still have the width from before the window shrank.
                    let available = ui.ctx().content_rect().right() - ui.cursor().left();
                    let width = (available - PASSWORD_CONTROLS_WIDTH)
                        .clamp(SMALLEST_PASSWORD_WIDTH, PASSWORD_WIDTH);
                    ui.add(
                        TextEdit::singleline(&mut **password)
                            .password(!self.show_passwords)
                            .hint_text("Paste or type the password")
                            .desired_width(width),
                    )
                    .labelled_by(label.id);
                    ui.checkbox(&mut self.show_passwords, "Show");
                }
                Source::File(_) => source_label(ui, first),
            }
            let button = if count == 1 {
                "Passwords…".to_owned()
            } else {
                format!("Passwords ({count})…")
            };
            if ui
                .button(button)
                .on_hover_text(format!(
                    "Use vault IDs, password files, or several passwords. {}",
                    ui.ctx().format_shortcut(&PASSWORDS_SHORTCUT)
                ))
                .clicked()
            {
                self.passwords_open = true;
            }
            if count > 1 {
                encrypt_with(ui, &mut self.keyring);
            }
            if self.keyring.is_blank()
                && let Some(settings) = &self.ansible_settings
            {
                let explanation = format!("Use the vault settings from {}", settings.origin);
                if ui
                    .button("Use Ansible settings")
                    .on_hover_text(explanation)
                    .clicked()
                {
                    self.use_ansible_settings();
                }
            }
        });
    }

    pub(super) fn passwords_dialog(&mut self, context: &Context) {
        if !self.passwords_open {
            return;
        }
        let is_idle = self.busy.is_none();
        let modal = Modal::new(Id::unique("passwords")).show(context, |ui| {
            ui.set_width(620.0);
            ui.heading("Passwords");
            ui.weak(
                "Decryption tries the password with the same vault ID first, then the others in \
                 this order. The app forgets all passwords when it closes.",
            );
            ui.add_enabled_ui(is_idle, |ui| {
                self.password_list(ui);
                ui.horizontal(|ui| {
                    if ui.button("Add password").clicked() {
                        self.keyring.identities.push(Identity::typed("", ""));
                    }
                    if ui
                        .button("Add password file…")
                        .on_hover_text("A text file, or a script that prints the password")
                        .clicked()
                    {
                        self.pick_password_file();
                    }
                    if ui
                        .button("Add from Ansible settings")
                        .on_hover_text("Reads ansible.cfg and the ANSIBLE_VAULT_ variables")
                        .clicked()
                    {
                        self.use_ansible_settings();
                    }
                    ui.checkbox(&mut self.show_passwords, "Show");
                });
                CollapsingHeader::new("Advanced").show(ui, |ui| advanced(ui, &mut self.keyring));
            });
            ui.separator();
            ui.horizontal(|ui| {
                let is_done = ui.button("Done").clicked();
                self.notice_label(ui);
                is_done
            })
            .inner
        });
        if modal.inner || modal.should_close() {
            self.passwords_open = false;
        }
    }

    fn password_list(&mut self, ui: &mut Ui) {
        let mut edit = None;
        let is_only_blank = self.keyring.identities.len() == 1 && self.keyring.is_blank();
        ScrollArea::vertical()
            .max_height(list_height(ui))
            .show(ui, |ui| {
                Grid::new("password list").num_columns(5).show(ui, |ui| {
                    ui.label("");
                    ui.weak("Vault ID");
                    ui.weak("Password");
                    ui.end_row();
                    for (index, identity) in self.keyring.identities.iter_mut().enumerate() {
                        let number = index + 1;
                        ui.weak(format!("{number}."));
                        vault_id_field(ui, &mut identity.vault_id, &format!("Vault ID {number}"));
                        match &mut identity.source {
                            Source::Typed(password) => {
                                let name = format!("Password {number}");
                                // A grid would otherwise shrink the field.
                                let size = [270.0, ui.spacing().interact_size.y];
                                let field = ui.add_sized(
                                    size,
                                    TextEdit::singleline(&mut **password)
                                        .password(!self.show_passwords)
                                        .hint_text("Paste or type the password"),
                                );
                                name_field(ui, &field, &name);
                            }
                            Source::File(_) => source_label(ui, identity),
                        }
                        let key = identity.key;
                        if ui.add_enabled(index > 0, Button::new("Move up")).clicked() {
                            edit = Some(Edit::MoveUp(index));
                        }
                        if ui
                            .add_enabled(!is_only_blank, Button::new("Remove"))
                            .clicked()
                        {
                            edit = Some(Edit::Remove(key));
                        }
                        ui.end_row();
                    }
                });
            });
        match edit {
            Some(Edit::MoveUp(index)) => self.keyring.identities.swap(index, index - 1),
            Some(Edit::Remove(key)) => self.keyring.remove(key),
            None => {}
        }
    }

    fn pick_password_file(&mut self) {
        self.start(PICKING);
        self.spawn(|send| {
            let path = rfd::FileDialog::new()
                .set_title("Add password file")
                .pick_file();
            send(Message::PasswordFilePicked(path));
        });
    }
}

fn advanced(ui: &mut Ui, keyring: &mut Keyring) {
    ui.checkbox(
        &mut keyring.only_matching_ids,
        "Only try passwords with a matching vault ID",
    );
    ui.horizontal(|ui| {
        let label = ui.label("Fixed salt");
        ui.add(
            TextEdit::singleline(&mut *keyring.fixed_salt)
                .hint_text("Random (recommended)")
                .desired_width(220.0),
        )
        .labelled_by(label.id);
    });
    if !keyring.fixed_salt.is_empty() {
        ui.colored_label(
            ui.visuals().warn_fg_color,
            "A fixed salt is unsafe. Someone with two of your encrypted texts can work out parts \
             of both without the password.",
        );
    }
}

fn encrypt_with(ui: &mut Ui, keyring: &mut Keyring) {
    let names: Vec<(Key, String)> = numbered(keyring);
    let selected = names
        .iter()
        .find(|(key, _)| keyring.encrypt_with == Some(*key))
        .map_or("Automatic", |(_, name)| name);
    dropdown(ui, "Encrypt with", selected, |ui| {
        ui.selectable_value(&mut keyring.encrypt_with, None, "Automatic")
            .on_hover_text(
                "Uses the password and vault ID a text had before you decrypted it. New texts use \
                 the first password.",
            );
        for (key, name) in &names {
            ui.selectable_value(&mut keyring.encrypt_with, Some(*key), name);
        }
    });
}

/// Leaves room for the rest of a dialog, also in a small window.
pub(super) fn list_height(ui: &Ui) -> f32 {
    const DIALOG_HEIGHT: f32 = 320.0;
    (ui.ctx().content_rect().height() - DIALOG_HEIGHT).clamp(80.0, 320.0)
}

/// Shows a label and a dropdown behind it.
pub(super) fn dropdown(ui: &mut Ui, label: &str, selected: &str, content: impl FnOnce(&mut Ui)) {
    ui.horizontal(|ui| {
        ui.label(label);
        let dropdown = ComboBox::from_id_salt(label)
            .selected_text(selected)
            .show_ui(ui, content);
        name_field(ui, &dropdown.response, label);
    });
}

/// Names identities by their place in the list, because several can share a vault ID.
pub(super) fn numbered(keyring: &Keyring) -> Vec<(Key, String)> {
    keyring
        .identities
        .iter()
        .enumerate()
        .map(|(index, identity)| (identity.key, format!("{}. {}", index + 1, identity.name())))
        .collect()
}

fn source_label(ui: &mut Ui, identity: &Identity) {
    let Source::File(file) = &identity.source else {
        return;
    };
    let kind = if file.is_script { "Script" } else { "File" };
    let name = file.path.file_name().unwrap_or_default().to_string_lossy();
    let explanation = if file.is_script {
        format!(
            "Runs {} the first time the app needs this password",
            file.path.display()
        )
    } else {
        file.path.display().to_string()
    };
    ui.add(Label::new(RichText::new(format!("{kind}: {name}"))).truncate())
        .on_hover_text(explanation);
}

pub(super) fn vault_id_field(ui: &mut Ui, vault_id: &mut String, name: &str) {
    let field = ui.add_sized(
        [VAULT_ID_WIDTH, ui.spacing().interact_size.y],
        TextEdit::singleline(vault_id).hint_text("Optional"),
    );
    name_field(ui, &field, name);
    // Ansible cannot address vault IDs with other characters.
    vault_id.retain(|character| matches!(character, ' '..='~') && !matches!(character, ';' | '@'));
}

/// Names a field without a visible label for screen readers.
pub(super) fn name_field(ui: &Ui, field: &eframe::egui::Response, name: &str) {
    ui.ctx()
        .accesskit_node_builder(field.id, |node| node.set_label(name));
}
