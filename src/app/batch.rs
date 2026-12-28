//! The dialog that changes several files in place.

use std::path::{Path, PathBuf};

use eframe::egui::{Align, Button, Context, Id, Label, Layout, Modal, RichText, ScrollArea, Ui};

use super::{
    App, Confirmation, Notice, PICKING, Part, passwords::list_height, rekeying::Plan,
    rekeying::RekeyForm,
};
use crate::{
    files::{self, Content, Operation},
    keyring::Seal,
};

#[derive(Default)]
pub(super) struct Batch {
    items: Vec<Item>,
    changed: usize,
    failed: usize,
}

struct Item {
    path: PathBuf,
    /// `None` until the app has read the file.
    content: Option<Result<Content, String>>,
    problem: Option<String>,
    /// How the file was encrypted, so encrypting it again restores its vault ID.
    seal: Option<Seal>,
}

pub(super) enum Job {
    Encrypt,
    Decrypt,
    Rekey(Plan),
}

pub(super) enum Message {
    Picked(Vec<PathBuf>),
    Inspected(PathBuf, Result<Content, String>),
    InspectionFinished,
    Processed(PathBuf, Result<(Content, Option<Seal>), String>),
    Finished(Job),
    Failed(String),
}

pub(super) fn files(count: usize) -> String {
    match count {
        1 => "1 file".to_owned(),
        count => format!("{count} files"),
    }
}

impl Item {
    fn is(&self, matches: impl Fn(&Content) -> bool) -> bool {
        matches!(&self.content, Some(Ok(content)) if matches(content))
    }

    fn description(&self) -> Result<String, &str> {
        if let Some(problem) = &self.problem {
            return Err(problem);
        }
        Ok(match &self.content {
            None => "reading…".to_owned(),
            Some(Err(error)) => return Err(error),
            Some(Ok(Content::Plain)) => "not encrypted".to_owned(),
            Some(Ok(Content::Encrypted { vault_id })) if vault_id.is_empty() => {
                "encrypted".to_owned()
            }
            Some(Ok(Content::Encrypted { vault_id })) => format!("encrypted, {vault_id}"),
            Some(Ok(Content::Values { .. })) => "has encrypted values".to_owned(),
        })
    }
}

impl Batch {
    fn count(&self, matches: impl Fn(&Content) -> bool) -> usize {
        self.items.iter().filter(|item| item.is(&matches)).count()
    }

    fn item(&mut self, path: &Path) -> Option<&mut Item> {
        self.items.iter_mut().find(|item| item.path == path)
    }

    fn vault_ids(&self) -> Vec<String> {
        let mut ids: Vec<String> = self
            .items
            .iter()
            .filter_map(|item| item.content.as_ref()?.as_ref().ok())
            .flat_map(|content| content.vault_ids().iter().cloned())
            .collect();
        ids.sort();
        ids.dedup();
        ids
    }
}

impl App {
    /// Opens the file list and adds files to it.
    pub(super) fn add_to_batch(&mut self, paths: Vec<PathBuf>) {
        let batch = self.batch.get_or_insert_default();
        let mut added = Vec::new();
        for path in paths {
            // One file under two names would otherwise change twice.
            let path = path.canonicalize().unwrap_or(path);
            if batch.item(&path).is_none() {
                batch.items.push(Item {
                    path: path.clone(),
                    content: None,
                    problem: None,
                    seal: None,
                });
                added.push(path);
            }
        }
        if added.is_empty() {
            return;
        }
        self.start("Reading files…");
        self.spawn(move |send| {
            for path in added {
                let content = files::inspect(&path);
                send(super::Message::Batch(Message::Inspected(path, content)));
            }
            send(super::Message::Batch(Message::InspectionFinished));
        });
    }

    fn pick_files(&mut self) {
        self.start(PICKING);
        self.spawn(|send| {
            let paths = rfd::FileDialog::new().set_title("Add files").pick_files();
            send(super::Message::Batch(Message::Picked(
                paths.unwrap_or_default(),
            )));
        });
    }

    /// Changes every file the job applies to. One failure does not stop the others.
    pub(super) fn run_batch(&mut self, job: Job) {
        let unsaved = self
            .file
            .as_ref()
            .filter(|_| self.has_unsaved_changes())
            .map(|file| real_path(&file.path));
        let Some(batch) = &mut self.batch else {
            return;
        };
        (batch.changed, batch.failed) = (0, 0);
        let mut work = Vec::new();
        for item in &mut batch.items {
            item.problem = None;
            let applies = item.is(|content| match &job {
                Job::Encrypt => Operation::Encrypt.applies_to(content),
                Job::Decrypt => Operation::Decrypt.applies_to(content),
                Job::Rekey(plan) => plan.affects(content),
            });
            if !applies {
                continue;
            }
            if unsaved.as_ref() == Some(&item.path) {
                item.problem = Some("Has unsaved changes in the editor. Save it first.".to_owned());
                batch.failed += 1;
                continue;
            }
            work.push((item.path.clone(), item.seal.clone()));
        }

        let keyring = self.keyring.clone();
        self.start("Changing files…");
        self.spawn(move |send| {
            let send = |message| send(super::Message::Batch(message));
            let operation = match &job {
                Job::Encrypt => Operation::Encrypt,
                Job::Decrypt => Operation::Decrypt,
                Job::Rekey(plan) => match plan.prepare(&keyring) {
                    Ok(rekey) => Operation::Rekey(rekey),
                    Err(error) => return send(Message::Failed(error)),
                },
            };
            for (path, seal) in work {
                let result = operation.apply(&path, &keyring, seal.as_ref());
                send(Message::Processed(path, result));
            }
            send(Message::Finished(job));
        });
    }

    pub(super) fn handle_batch(&mut self, message: Message) {
        match message {
            Message::Picked(paths) => self.add_to_batch(paths),
            Message::Inspected(path, content) => {
                self.busy = Some("Reading files…".to_owned());
                if let Some(item) = self.batch.as_mut().and_then(|batch| batch.item(&path)) {
                    item.content = Some(content);
                }
            }
            Message::InspectionFinished => {}
            Message::Processed(path, result) => {
                self.busy = Some("Changing files…".to_owned());
                if let Ok((_, seal)) = &result {
                    self.reload_if_open(&path, seal.clone());
                }
                let Some(batch) = &mut self.batch else {
                    return;
                };
                if result.is_ok() {
                    batch.changed += 1;
                } else {
                    batch.failed += 1;
                }
                if let Some(item) = batch.item(&path) {
                    match result {
                        Ok((content, seal)) => {
                            item.content = Some(Ok(content));
                            item.seal = seal;
                        }
                        Err(error) => item.problem = Some(error),
                    }
                }
            }
            Message::Finished(job) => {
                let (changed, failed) = self
                    .batch
                    .as_ref()
                    .map_or((0, 0), |batch| (batch.changed, batch.failed));
                let summary = match &job {
                    Job::Encrypt => format!("Encrypted {}.", files(changed)),
                    Job::Decrypt => format!("Decrypted {}.", files(changed)),
                    Job::Rekey(_) => format!("Changed the password of {}.", files(changed)),
                };
                if let Job::Rekey(plan) = job
                    && changed > 0
                {
                    self.adopt(plan);
                }
                if failed == 0 {
                    self.succeed(summary);
                } else {
                    self.fail(format!("{summary} {} failed.", files(failed)));
                }
            }
            Message::Failed(error) => self.fail(error),
        }
    }

    /// Keeps the editor in step with a file that just changed on disk.
    fn reload_if_open(&mut self, changed: &Path, seal: Option<Seal>) {
        let Some(path) = self
            .file
            .as_ref()
            .map(|file| file.path.clone())
            .filter(|path| real_path(path) == changed)
        else {
            return;
        };
        let content = files::read(&path);
        if let Some(text) = content
            .ok()
            .and_then(|content| str::from_utf8(&content).map(str::to_owned).ok())
        {
            self.show_file(path, text);
            self.seals.extend(seal.map(|seal| (Part::Document, seal)));
        }
    }

    pub(super) fn batch_dialog(&mut self, context: &Context) {
        if self.batch.is_none() {
            return;
        }
        let is_idle = self.busy.is_none();
        let modal = Modal::new(Id::unique("files")).show(context, |ui| {
            ui.set_width(640.0);
            ui.heading("Files");
            ui.weak("Encrypts, decrypts, or changes the password of whole files in place.");
            ui.add_enabled_ui(is_idle, |ui| {
                ui.horizontal(|ui| {
                    if ui.button("Add files…").clicked() {
                        self.pick_files();
                    }
                    if ui.button("Clear list").clicked() {
                        self.batch = Some(Batch::default());
                    }
                });
                self.file_list(ui);
                self.batch_actions(ui);
            });
            ui.separator();
            ui.horizontal(|ui| {
                let close = ui.add_enabled(is_idle, Button::new("Close")).clicked();
                self.notice_label(ui);
                close
            })
            .inner
        });
        // Closing now would hide which files changed.
        if (modal.inner || modal.should_close()) && is_idle && self.busy.is_none() {
            self.batch = None;
        }
    }

    fn file_list(&mut self, ui: &mut Ui) {
        let Some(batch) = &mut self.batch else {
            return;
        };
        if batch.items.is_empty() {
            ui.weak("Add files or drop them on the window.");
            return;
        }
        let mut removed = None;
        ScrollArea::vertical()
            .max_height(list_height(ui))
            .show(ui, |ui| {
                for (index, item) in batch.items.iter().enumerate() {
                    ui.horizontal(|ui| {
                        let name = item.path.file_name().unwrap_or_default().to_string_lossy();
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if ui.button("Remove").clicked() {
                                removed = Some(index);
                            }
                            if let Ok(state) = item.description() {
                                ui.weak(state);
                            }
                            ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                                ui.add(Label::new(name).truncate())
                                    .on_hover_text(item.path.display().to_string());
                            });
                        });
                    });
                    if let Err(problem) = item.description() {
                        let problem = RichText::new(problem).color(ui.visuals().error_fg_color);
                        ui.add(Label::new(problem).wrap());
                    }
                }
            });
        if let Some(index) = removed {
            batch.items.remove(index);
        }
    }

    fn batch_actions(&mut self, ui: &mut Ui) {
        let Some(batch) = &self.batch else {
            return;
        };
        let to_encrypt = batch.count(|content| Operation::Encrypt.applies_to(content));
        let to_decrypt = batch.count(|content| Operation::Decrypt.applies_to(content));
        let to_rekey = batch.count(|content| *content != Content::Plain);
        let vault_ids = batch.vault_ids();
        let blocker = self.blocker();
        let button = |ui: &mut Ui, label: String, count: usize| {
            ui.add_enabled(count > 0 && blocker.is_none(), Button::new(label))
                .on_disabled_hover_text(blocker.unwrap_or("No file in the list needs this."))
                .clicked()
        };
        ui.horizontal(|ui| {
            if button(ui, format!("Encrypt {}", files(to_encrypt)), to_encrypt) {
                self.run_batch(Job::Encrypt);
            }
            if button(ui, format!("Decrypt {}", files(to_decrypt)), to_decrypt) {
                self.confirmation = Some(Confirmation::DecryptFiles(to_decrypt));
            }
            if button(
                ui,
                format!("Change password of {}…", files(to_rekey)),
                to_rekey,
            ) {
                self.rekey_form = Some(RekeyForm::for_files(vault_ids));
            }
        });
    }

    /// Repeats the status bar inside a dialog, which covers the real one.
    pub(super) fn notice_label(&self, ui: &mut Ui) {
        if let Some(activity) = &self.busy {
            ui.spinner();
            ui.label(activity);
            return;
        }
        match &self.notice {
            Some(Notice::Success(message)) => {
                ui.add(Label::new(message).wrap());
            }
            Some(Notice::Failure(message)) => {
                let message = RichText::new(message).color(ui.visuals().error_fg_color);
                ui.add(Label::new(message).wrap());
            }
            None => {}
        }
    }
}

fn real_path(path: &Path) -> PathBuf {
    path.canonicalize().unwrap_or_else(|_| path.to_owned())
}
