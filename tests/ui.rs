//! Drives the window without a display.
//!
//! Set `SCREENSHOT_DIR` to save an image of the key states.

use std::{
    env,
    ffi::OsString,
    fs,
    path::Path,
    thread::sleep,
    time::{Duration, Instant},
};

use ansible_vault_gui::{
    app::App,
    arguments::{self, Request},
    files::{self, Content},
    keyring::{Identity, Keyring},
    vault, yaml,
};
use eframe::egui::{Key, Modifiers, accesskit::Role};
use egui_kittest::{
    Harness,
    kittest::{NodeT, Queryable},
};

const PASSWORD: &str = "correct horse";
const VARS: &str = "# Database\ndb:\n  user: admin\n  password: hunter2 # rotate yearly\n  port: 5432\nservers:\n  - name: web\n    token: \"a: b\"\n";

fn wait_until(harness: &mut Harness<'_, App>, condition: impl Fn(&Harness<'_, App>) -> bool) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while !condition(harness) {
        assert!(
            Instant::now() < deadline,
            "the window did not reach the expected state"
        );
        sleep(Duration::from_millis(20));
        harness.step();
    }
    harness.run_steps(3);
}

fn ready_app(password: &str) -> Harness<'static, App> {
    let mut harness = Harness::builder()
        .with_size([1100.0, 720.0])
        .build_eframe(|context| App::new(&context.egui_ctx));
    harness.get_by_label("Vault password").focus();
    harness.run_steps(2);
    harness.event(eframe::egui::Event::Paste(password.to_owned()));
    harness.run_steps(2);
    harness
}

fn paste_document(harness: &mut Harness<'_, App>, text: &str) {
    harness.get_by_role(Role::MultilineTextInput).focus();
    harness.run_steps(2);
    harness.event(eframe::egui::Event::Paste(text.to_owned()));
    harness.run_steps(3);
}

fn click(harness: &mut Harness<'_, App>, label: &str) {
    harness.get_by_label(label).click();
    harness.run_steps(2);
}

fn click_value(harness: &mut Harness<'_, App>, path: &str) {
    harness.get_by_label_contains(path).click();
    harness.run_steps(5);
}

fn click_and_wait(harness: &mut Harness<'_, App>, label: &str) {
    click(harness, label);
    wait_until(harness, |harness| harness.state().is_ready());
}

/// Focuses a text field by its label and replaces its content.
fn fill(harness: &mut Harness<'_, App>, label: &str, text: &str) {
    harness
        .get_all_by_label(label)
        .find(|node| node.accesskit_node().is_text_input())
        .unwrap()
        .focus();
    harness.run_steps(2);
    harness.key_press_modifiers(Modifiers::COMMAND, Key::A);
    harness.event(eframe::egui::Event::Paste(text.to_owned()));
    harness.run_steps(2);
}

fn sealed(password: &str, vault_id: &str, plaintext: &[u8]) -> String {
    let mut keyring = Keyring::default();
    keyring.add([Identity::typed(vault_id, password)]);
    keyring.encrypt(plaintext, None).unwrap()
}

/// Starts the app the way the command line does.
fn started_app(arguments: &[OsString]) -> Harness<'static, App> {
    let Ok(Request::Start(arguments)) = arguments::parse(arguments.to_vec()) else {
        panic!("expected valid arguments");
    };
    let mut harness = Harness::builder()
        .with_size([1100.0, 720.0])
        .build_eframe(|context| {
            let mut app = App::new(&context.egui_ctx);
            app.start_with(arguments);
            app
        });
    wait_until(&mut harness, |harness| harness.state().is_ready());
    harness
}

fn vault_id_argument(directory: &Path, vault_id: &str, password: &str) -> [OsString; 2] {
    let path = directory.join(format!("{vault_id}.pass"));
    fs::write(&path, password).unwrap();
    let mut value = OsString::from(format!("{vault_id}@"));
    value.push(path);
    ["--vault-id".into(), value]
}

fn screenshot(harness: &mut Harness<'_, App>, name: &str) {
    if let Some(directory) = env::var_os("SCREENSHOT_DIR") {
        let image = harness.render().unwrap();
        image
            .save(Path::new(&directory).join(format!("{name}.png")))
            .unwrap();
    }
}

#[test]
fn encrypts_views_and_decrypts_a_single_value() {
    let mut harness = ready_app(PASSWORD);
    paste_document(&mut harness, VARS);
    assert_eq!(harness.state().text(), VARS);

    click_value(&mut harness, "db.password");
    screenshot(&mut harness, "plain-value");
    click_and_wait(&mut harness, "Encrypt value");
    let encrypted = harness.state().text().to_owned();
    assert!(
        encrypted.contains("  password: !vault | # rotate yearly\n    $ANSIBLE_VAULT;1.1;AES256\n")
    );
    assert!(encrypted.contains("  user: admin\n") && encrypted.contains("  port: 5432\n"));

    click_and_wait(&mut harness, "View");
    harness.run_steps(5);
    harness.get_by_label("key: db.password");
    harness.get_by_label("Copy value");
    assert!(harness.query_by_label("View").is_none());
    assert_eq!(harness.state().text(), encrypted);
    screenshot(&mut harness, "viewed-value");

    click(&mut harness, "Copy value");
    harness.get_by_label("Value copied.");
    click(&mut harness, "Hide");
    harness.get_by_label("View");
    assert!(harness.query_by_label("Copy value").is_none());

    click_and_wait(&mut harness, "Decrypt value");
    assert_eq!(harness.state().text(), VARS);
}

#[test]
fn shows_values_as_a_tree() {
    let mut harness = ready_app(PASSWORD);
    let long_key = "a_key_that_is_much_longer_than_the_panel_is_wide";
    paste_document(
        &mut harness,
        &format!("{VARS}{long_key}:\n  {long_key}: 1\n"),
    );
    assert!(harness.query_by_label("Collapse all").is_none());
    click(&mut harness, "Tree");
    click(&mut harness, "password");
    harness.get_by_label("key: db.password");
    click_and_wait(&mut harness, "Encrypt value");
    harness.run_steps(5);
    screenshot(&mut harness, "tree");

    let position = |harness: &Harness<'_, App>| harness.get_by_label("user").rect().left();
    let before = position(&harness);
    harness.hover_at(harness.get_by_label("user").rect().left_center());
    harness.event(eframe::egui::Event::MouseWheel {
        unit: eframe::egui::MouseWheelUnit::Point,
        delta: eframe::egui::vec2(-1000.0, 0.0),
        phase: eframe::egui::TouchPhase::Move,
        source: eframe::egui::MouseWheelSource::Unknown,
        modifiers: Modifiers::NONE,
    });
    harness.run_steps(60);
    assert!(position(&harness) < before);
    screenshot(&mut harness, "scrolled-tree");

    click(&mut harness, "db");
    assert!(harness.query_by_label("port").is_none());
    harness.get_by_label("token");
    click(&mut harness, "Expand all");
    harness.get_by_label("port");
    click(&mut harness, "Collapse all");
    assert!(harness.query_by_label("port").is_none());
    assert!(harness.query_by_label("token").is_none());
    screenshot(&mut harness, "collapsed-tree");

    // A search looks into collapsed branches too.
    harness.get_by_role(Role::TextInput).focus();
    harness.run_steps(2);
    harness.event(eframe::egui::Event::Paste("token".to_owned()));
    harness.run_steps(3);
    harness.get_by_label("token");
    assert!(harness.query_by_label("db").is_none());

    click(&mut harness, "List");
    harness.get_by_label_contains("servers[0].token");
}

#[test]
fn hides_plaintext_or_encrypted_values() {
    let mut harness = ready_app(PASSWORD);
    paste_document(&mut harness, VARS);
    click_value(&mut harness, "db.password");
    click_and_wait(&mut harness, "Encrypt value");
    // The selected value keeps its own label below the list.
    let rows = |harness: &Harness<'_, App>, name: &str| {
        harness
            .query_all_by_label_contains(name)
            .filter(|node| node.accesskit_node().role() == Role::Button)
            .count()
    };
    assert_eq!(
        (rows(&harness, "db.user"), rows(&harness, "db.password")),
        (1, 1)
    );

    click(&mut harness, "Plaintext");
    assert_eq!(
        (rows(&harness, "db.user"), rows(&harness, "db.password")),
        (0, 1)
    );
    screenshot(&mut harness, "only-encrypted");
    click(&mut harness, "Tree");
    harness.get_by_label("password encrypted");
    assert!(harness.query_by_label("servers").is_none());
    click(&mut harness, "List");

    click(&mut harness, "Plaintext");
    click(&mut harness, "Encrypted");
    assert_eq!(
        (rows(&harness, "db.user"), rows(&harness, "db.password")),
        (1, 0)
    );
}

#[test]
fn encrypts_and_decrypts_a_whole_document() {
    let mut harness = ready_app(PASSWORD);
    paste_document(&mut harness, VARS);
    click_and_wait(&mut harness, "Encrypt document");
    assert!(yaml::vault_envelope(harness.state().text()).is_some());
    screenshot(&mut harness, "encrypted-document");
    click_and_wait(&mut harness, "Decrypt document");
    assert_eq!(harness.state().text(), VARS);
}

#[test]
fn tab_indents_with_spaces() {
    for (text, spaces) in [("a:\n  b: 1\n", "  "), ("a:\n    b: 1\n", "    ")] {
        let mut harness = ready_app(PASSWORD);
        paste_document(&mut harness, text);
        harness.key_press(Key::Tab);
        harness.run_steps(3);
        assert_eq!(harness.state().text(), format!("{text}{spaces}"));
        harness.event(eframe::egui::Event::Text("c: 2".to_owned()));
        harness.run_steps(3);
        harness.get_by_label("key: a.c");
        harness.key_press_modifiers(Modifiers::SHIFT, Key::Tab);
        harness.run_steps(3);
        assert_eq!(harness.state().text(), format!("{text}c: 2"));
    }
}

#[test]
fn undo_restores_the_text_from_before_an_action() {
    let mut harness = ready_app(PASSWORD);
    paste_document(&mut harness, VARS);
    click_and_wait(&mut harness, "Encrypt document");
    harness.run_steps(120);
    harness.get_by_role(Role::MultilineTextInput).focus();
    harness.run_steps(2);
    harness.key_press_modifiers(Modifiers::COMMAND, Key::Z);
    harness.run_steps(3);
    assert_eq!(harness.state().text(), VARS);
}

#[test]
fn wrong_password_leaves_the_document_alone() {
    let envelope = sealed("other", "", b"secret");
    let mut harness = ready_app(PASSWORD);
    paste_document(&mut harness, &envelope);
    click_and_wait(&mut harness, "Decrypt document");
    harness.get_by_label("Decryption failed. Check the vault password.");
    assert_eq!(harness.state().text(), envelope);
}

#[test]
fn needs_a_password_before_it_encrypts() {
    let mut harness = ready_app("");
    paste_document(&mut harness, VARS);
    click(&mut harness, "Encrypt document");
    assert_eq!(harness.state().text(), VARS);
}

#[test]
fn keeps_the_vault_id_of_a_document() {
    let mut harness = ready_app(PASSWORD);
    paste_document(&mut harness, &sealed(PASSWORD, "prod", VARS.as_bytes()));
    click_and_wait(&mut harness, "Decrypt document");
    assert_eq!(harness.state().text(), VARS);
    click_and_wait(&mut harness, "Encrypt document");
    harness.get_by_label("Document encrypted with vault ID prod.");
    assert_eq!(vault::vault_id(harness.state().text()), "prod");
}

#[test]
fn manages_several_passwords() {
    let mut harness = ready_app(PASSWORD);
    click(&mut harness, "Passwords…");
    fill(&mut harness, "Vault ID 1", "dev;");
    click(&mut harness, "Add password");
    fill(&mut harness, "Vault ID 2", "prod");
    fill(&mut harness, "Password 2", "second");
    harness.get_by_label("Advanced").click();
    harness.run_steps(30);
    screenshot(&mut harness, "passwords");
    click(&mut harness, "Done");
    harness.run_steps(3);

    paste_document(&mut harness, &sealed("second", "prod", b"a: 1\n"));
    click_and_wait(&mut harness, "Decrypt document");
    assert_eq!(harness.state().text(), "a: 1\n");
    harness
        .get_by_role_and_label(Role::ComboBox, "Encrypt with")
        .click();
    harness.run_steps(5);
    click(&mut harness, "1. dev");
    click_and_wait(&mut harness, "Encrypt document");
    assert_eq!(vault::vault_id(harness.state().text()), "dev");
    harness.set_size(eframe::egui::vec2(760.0, 440.0));
    harness.run_steps(5);
    screenshot(&mut harness, "several-passwords");
    click(&mut harness, "Passwords (2)…");
    harness.run_steps(5);
    screenshot(&mut harness, "small-window");
}

#[test]
fn changes_the_password_of_every_value() {
    let mut harness = ready_app(PASSWORD);
    paste_document(&mut harness, VARS);
    for path in ["db.password", "servers[0].token"] {
        click_value(&mut harness, path);
        harness.key_press_modifiers(Modifiers::COMMAND, Key::E);
        harness.run_steps(2);
        wait_until(&mut harness, |harness| harness.state().is_ready());
    }
    let before = harness.state().text().to_owned();

    click(&mut harness, "Change password…");
    fill(&mut harness, "New password", "new");
    fill(&mut harness, "Repeat new password", "typo");
    harness.get_by_label("The passwords do not match.");
    click(&mut harness, "Change");
    assert_eq!(harness.state().text(), before);
    screenshot(&mut harness, "change-password");
    fill(&mut harness, "Repeat new password", "new");
    click_and_wait(&mut harness, "Change");
    harness.get_by_label("Changed the password of 2 values.");

    let mut keyring = Keyring::default();
    keyring.add([Identity::typed("", "new")]);
    let values: Vec<_> = yaml::entries(harness.state().text())
        .unwrap()
        .into_iter()
        .filter(|entry| entry.kind == yaml::Kind::Vault)
        .map(|entry| keyring.decrypt(&entry.value).unwrap().plaintext.to_vec())
        .collect();
    assert_eq!(values, [b"hunter2".to_vec(), b"a: b".to_vec()]);
}

#[test]
fn changes_several_files_in_place() {
    let directory = tempfile::tempdir().unwrap();
    let [plain, binary, other] =
        ["plain.yml", "key.p12", "other.yml"].map(|name| directory.path().join(name));
    fs::write(&plain, "a: 1\n").unwrap();
    fs::write(&binary, [0, 159, 146]).unwrap();
    fs::write(&other, sealed("unknown", "", b"x")).unwrap();
    let mut arguments = vault_id_argument(directory.path(), "prod", "secret").to_vec();
    arguments.extend([&plain, &binary, &other].map(|path| path.clone().into_os_string()));

    let mut harness = started_app(&arguments);
    let encrypted = Content::Encrypted {
        vault_id: "prod".to_owned(),
    };
    click_and_wait(&mut harness, "Encrypt 2 files");
    for path in [&plain, &binary] {
        assert_eq!(files::inspect(path).unwrap(), encrypted);
    }

    click(&mut harness, "Decrypt 3 files");
    click_and_wait(&mut harness, "Decrypt");
    harness.run_steps(3);
    // The dialog repeats the status bar behind it.
    let summary = "Decrypted 2 files. 1 file failed.";
    assert_eq!(harness.get_all_by_label(summary).count(), 2);
    screenshot(&mut harness, "files");
    assert_eq!(fs::read(&plain).unwrap(), b"a: 1\n");
    assert_eq!(fs::read(&binary).unwrap(), [0, 159, 146]);
}

#[test]
fn changes_the_password_of_files() {
    let directory = tempfile::tempdir().unwrap();
    let files = ["a.yml", "b.yml"].map(|name| directory.path().join(name));
    for file in &files {
        fs::write(file, sealed("one", "dev", b"x: 1\n")).unwrap();
    }
    let mut arguments = vault_id_argument(directory.path(), "dev", "one").to_vec();
    arguments.extend(vault_id_argument(directory.path(), "prod", "two"));
    arguments.extend(files.clone().map(OsString::from));

    let mut harness = started_app(&arguments);
    click(&mut harness, "Change password of 2 files…");
    harness
        .get_by_role_and_label(Role::ComboBox, "Change to")
        .click();
    harness.run_steps(5);
    // The password bar behind the dialog lists the same names.
    harness
        .get_by_role_and_label(Role::Button, "2. prod")
        .click();
    harness.run_steps(3);
    click_and_wait(&mut harness, "Change");
    for file in &files {
        let text = fs::read_to_string(file).unwrap();
        assert_eq!(vault::vault_id(&text), "prod");
        let mut keyring = Keyring::default();
        keyring.add([Identity::typed("", "two")]);
        assert_eq!(&**keyring.decrypt(&text).unwrap().plaintext, b"x: 1\n");
    }
}

#[test]
fn skips_files_with_other_vault_ids() {
    let directory = tempfile::tempdir().unwrap();
    let [dev, prod] = ["dev", "prod"].map(|vault_id| {
        let path = directory.path().join(vault_id);
        fs::write(&path, sealed("old", vault_id, b"x")).unwrap();
        path
    });
    let untouched = fs::read(&prod).unwrap();
    let mut arguments = vault_id_argument(directory.path(), "dev", "old").to_vec();
    arguments.extend([dev.clone(), prod.clone()].map(OsString::from));

    let mut harness = started_app(&arguments);
    click(&mut harness, "Change password of 2 files…");
    fill(&mut harness, "New password", "new");
    fill(&mut harness, "Repeat new password", "new");
    harness
        .get_by_role_and_label(Role::ComboBox, "What to change")
        .click();
    harness.run_steps(5);
    click(&mut harness, "Only vault ID dev");
    click_and_wait(&mut harness, "Change");
    let summary = "Changed the password of 1 file.";
    assert!(harness.query_all_by_label(summary).count() > 0);
    assert_eq!(fs::read(&prod).unwrap(), untouched);
    let mut keyring = Keyring::default();
    keyring.add([Identity::typed("", "new")]);
    assert!(keyring.decrypt(&fs::read_to_string(&dev).unwrap()).is_ok());
}

#[test]
fn offers_the_settings_of_ansible() {
    let directory = tempfile::tempdir().unwrap();
    fs::write(directory.path().join("pass"), "from file").unwrap();
    let config = "[defaults]\nvault_password_file = pass\n";
    fs::write(directory.path().join("ansible.cfg"), config).unwrap();
    let file = directory.path().join("vars.yml");
    fs::write(&file, sealed("from file", "", b"a: 1\n")).unwrap();

    let mut harness = started_app(&[file.into()]);
    screenshot(&mut harness, "ansible-settings");
    click(&mut harness, "Use Ansible settings");
    click_and_wait(&mut harness, "Decrypt document");
    assert_eq!(harness.state().text(), "a: 1\n");
    screenshot(&mut harness, "password-file");
}

#[test]
fn offers_to_save_decrypted_binary_content() {
    let mut harness = ready_app(PASSWORD);
    let envelope = sealed(PASSWORD, "", &[0, 159, 146]);
    paste_document(&mut harness, &envelope);
    click_and_wait(&mut harness, "Decrypt document");
    harness.run_steps(3);
    harness.get_by_label("Save the decrypted file?");
    click(&mut harness, "Cancel");
    assert_eq!(harness.state().text(), envelope);
}
