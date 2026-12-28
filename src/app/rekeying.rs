//! The dialog that moves secrets to another password.

use eframe::egui::{Button, Context, Id, Modal, TextEdit, Ui};
use zeroize::Zeroizing;

use super::{
    App, Message,
    batch::Job,
    passwords::{dropdown, numbered, vault_id_field},
};
use crate::{
    files::Content,
    keyring::{Identity, Key, Keyring},
    rekey::Rekey,
};

pub struct RekeyForm {
    /// Whether to change the listed files instead of the document.
    for_files: bool,
    /// The vault IDs of the secrets that this can change.
    vault_ids: Vec<String>,
    /// An existing password, or `None` to type a new one.
    existing: Option<Key>,
    password: Zeroizing<String>,
    repeated: Zeroizing<String>,
    keep_vault_ids: bool,
    vault_id: String,
    only: Option<String>,
}

/// Which secrets move to which password.
#[derive(Clone)]
pub(super) struct Plan {
    pub identity: Identity,
    vault_id: Option<String>,
    only: Option<String>,
}

pub(super) struct Rekeyed {
    text: String,
    count: usize,
    plan: Plan,
}

impl Plan {
    pub fn affects(&self, content: &Content) -> bool {
        let vault_ids = content.vault_ids();
        match &self.only {
            Some(only) => vault_ids.contains(only),
            None => !vault_ids.is_empty(),
        }
    }

    /// Reads the new password, which can run a script.
    pub fn prepare(&self, keyring: &Keyring) -> Result<Rekey, String> {
        let password = if keyring.find(self.identity.key).is_some() {
            keyring.password(self.identity.key)?
        } else {
            let mut new = Keyring::default();
            new.add([self.identity.clone()]);
            new.password(self.identity.key)?
        };
        Ok(Rekey {
            password,
            vault_id: self.vault_id.clone(),
            only: self.only.clone(),
        })
    }
}

impl RekeyForm {
    pub fn for_document(vault_ids: Vec<String>) -> Self {
        Self::new(false, vault_ids)
    }

    pub fn for_files(vault_ids: Vec<String>) -> Self {
        Self::new(true, vault_ids)
    }

    fn new(for_files: bool, vault_ids: Vec<String>) -> Self {
        Self {
            for_files,
            vault_ids,
            existing: None,
            password: Zeroizing::default(),
            repeated: Zeroizing::default(),
            keep_vault_ids: true,
            vault_id: String::new(),
            only: None,
        }
    }

    fn problem(&self) -> Option<&'static str> {
        if self.existing.is_some() {
            None
        } else if self.password.trim().is_empty() {
            Some("Enter the new password.")
        } else if self.password != self.repeated {
            Some("The passwords do not match.")
        } else {
            None
        }
    }

    fn plan(&self, keyring: &Keyring) -> Option<Plan> {
        let vault_id = (!self.keep_vault_ids).then(|| self.vault_id.trim().to_owned());
        let identity = match self.existing {
            Some(key) => keyring.find(key)?.clone(),
            None => {
                let affected = match &self.only {
                    Some(only) => std::slice::from_ref(only),
                    None => &self.vault_ids,
                };
                // Secrets with several vault IDs have no single one to give the new password.
                let label = match (&vault_id, affected) {
                    (Some(vault_id), _) => vault_id,
                    (None, [vault_id]) => vault_id,
                    _ => "",
                };
                Identity::typed(label, &self.password)
            }
        };
        Some(Plan {
            identity,
            vault_id,
            only: self.only.clone(),
        })
    }

    fn fields(&mut self, ui: &mut Ui, keyring: &Keyring, show_passwords: &mut bool) {
        let names: Vec<(Key, String)> = numbered(keyring)
            .into_iter()
            .filter(|(key, _)| keyring.find(*key).is_some_and(|known| !known.is_blank()))
            .collect();
        let previous = self.existing;
        let selected = names
            .iter()
            .find(|(key, _)| self.existing == Some(*key))
            .map_or("A new password", |(_, name)| name);
        dropdown(ui, "Change to", selected, |ui| {
            ui.selectable_value(&mut self.existing, None, "A new password");
            for (key, name) in &names {
                ui.selectable_value(&mut self.existing, Some(*key), name);
            }
        });
        if self.existing != previous
            && let Some(identity) = self.existing.and_then(|key| keyring.find(key))
        {
            self.keep_vault_ids = identity.vault_id.is_empty();
            self.vault_id.clone_from(&identity.vault_id);
        }

        if self.existing.is_none() {
            for (password, name) in [
                (&mut self.password, "New password"),
                (&mut self.repeated, "Repeat new password"),
            ] {
                let label = ui.label(name);
                ui.add(
                    TextEdit::singleline(&mut **password)
                        .password(!*show_passwords)
                        .desired_width(320.0),
                )
                .labelled_by(label.id);
            }
            ui.checkbox(show_passwords, "Show");
        }

        if self.vault_ids.len() > 1 {
            let describe = |only: Option<&str>| match only {
                None => "Everything".to_owned(),
                Some("") => "Only without vault ID".to_owned(),
                Some(vault_id) => format!("Only vault ID {vault_id}"),
            };
            let selected = describe(self.only.as_deref());
            dropdown(ui, "What to change", &selected, |ui| {
                ui.selectable_value(&mut self.only, None, describe(None));
                for vault_id in &self.vault_ids {
                    ui.selectable_value(
                        &mut self.only,
                        Some(vault_id.clone()),
                        describe(Some(vault_id)),
                    );
                }
            });
        }

        ui.checkbox(&mut self.keep_vault_ids, "Keep vault IDs");
        if !self.keep_vault_ids {
            ui.horizontal(|ui| {
                ui.label("New vault ID");
                vault_id_field(ui, &mut self.vault_id, "New vault ID");
            });
        }
    }
}

impl App {
    pub(super) fn rekey_dialog(&mut self, context: &Context) {
        let Some(mut form) = self.rekey_form.take() else {
            return;
        };
        let modal = Modal::new(Id::unique("rekey")).show(context, |ui| {
            ui.set_width(420.0);
            ui.heading("Change password");
            ui.weak(if form.for_files {
                "Encrypts the listed files again, in place. The plain text never reaches the disk."
            } else if self.is_encrypted {
                "Encrypts the document again without showing it. Save the file afterwards."
            } else {
                "Encrypts the encrypted values again without showing them. Save the file afterwards."
            });
            form.fields(ui, &self.keyring, &mut self.show_passwords);
            ui.horizontal(|ui| {
                let problem = form.problem();
                let confirm = ui
                    .add_enabled(problem.is_none(), Button::new("Change"))
                    .on_disabled_hover_text(problem.unwrap_or_default())
                    .clicked();
                let cancel = ui.button("Cancel").clicked();
                if let Some(problem) = problem.filter(|_| !form.repeated.is_empty()) {
                    ui.weak(problem);
                }
                (confirm, cancel)
            })
            .inner
        });
        let (confirm, cancel) = modal.inner;
        if confirm {
            if let Some(plan) = form.plan(&self.keyring) {
                if form.for_files {
                    self.run_batch(Job::Rekey(plan));
                } else {
                    self.rekey_document(plan);
                }
            }
        } else if !cancel && !modal.should_close() {
            self.rekey_form = Some(form);
        }
    }

    fn rekey_document(&mut self, plan: Plan) {
        let keyring = self.keyring.clone();
        let text = self.text.clone();
        self.start("Changing password…");
        self.spawn(move |send| {
            send(Message::Rekeyed(
                plan.prepare(&keyring)
                    .and_then(|rekey| rekey.apply(&keyring, &text))
                    .map(|(text, count)| Rekeyed { text, count, plan }),
            ));
        });
    }

    pub(super) fn finish_rekeying(&mut self, rekeyed: Rekeyed) {
        self.replace_text(rekeyed.text);
        self.adopt(rekeyed.plan);
        self.succeed(match rekeyed.count {
            _ if self.is_encrypted => "Changed the password of the document.".to_owned(),
            1 => "Changed the password of 1 value.".to_owned(),
            count => format!("Changed the password of {count} values."),
        });
    }

    /// Uses the new password from now on. The old one stays, because other files can need it.
    pub(super) fn adopt(&mut self, plan: Plan) {
        self.seals.retain(|_, seal| {
            plan.only
                .as_ref()
                .is_some_and(|only| *only != seal.vault_id)
        });
        self.keyring.prefer(plan.identity);
    }
}
