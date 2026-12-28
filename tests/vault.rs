//! Compares this app with a real `ansible-vault`. Run with `cargo test -- --ignored`.
//!
//! Set `ANSIBLE_VAULT_BIN` to test against a binary outside `PATH`.

use std::{env, fs, path::Path, process::Command};

use ansible_vault_gui::{
    keyring::{Identity, Keyring},
    rekey::Rekey,
    vault::{self, Password},
    yaml,
};

const PASSWORDS: [&str; 3] = ["p@ss 'word'", " spaces around \t", "\u{a0}é\u{a0}"];

fn plaintexts() -> [Vec<u8>; 5] {
    [
        b"hello".to_vec(),
        b"exactly 16 bytes".to_vec(),
        "a: é\r\n\n".into(),
        b"long line\n".repeat(50_000),
        (0..=255).collect(),
    ]
}

/// Runs a command in a folder and returns its output.
fn run(directory: &Path, arguments: &[&str]) -> Vec<u8> {
    let config = directory.join("ansible.cfg");
    fs::write(&config, "").unwrap();
    let binary = env::var_os("ANSIBLE_VAULT_BIN").unwrap_or_else(|| "ansible-vault".into());
    let output = Command::new(binary)
        .current_dir(directory)
        .env("ANSIBLE_CONFIG", config)
        .args(arguments)
        .output()
        .expect("install ansible-vault or set ANSIBLE_VAULT_BIN");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    output.stdout
}

/// Runs an action on `input` with a password for the vault ID `prod`.
fn ansible_vault(action: &str, password: &str, input: &[u8]) -> Vec<u8> {
    let directory = tempfile::tempdir().unwrap();
    fs::write(directory.path().join("password"), password).unwrap();
    fs::write(directory.path().join("input"), input).unwrap();
    let arguments = [
        action,
        "--vault-id",
        "prod@password",
        "--output",
        "-",
        "input",
    ];
    run(directory.path(), &arguments)
}

fn keyring(password: &str) -> Keyring {
    let mut keyring = Keyring::default();
    keyring.add([Identity::typed("prod", password)]);
    keyring
}

#[test]
#[ignore = "needs ansible-vault"]
fn ansible_decrypts_what_the_app_encrypts() {
    for password in PASSWORDS {
        for plaintext in plaintexts() {
            let envelope = keyring(password).encrypt(&plaintext, None).unwrap();
            assert_eq!(vault::vault_id(&envelope), "prod");
            assert!(ansible_vault("decrypt", password, envelope.as_bytes()) == plaintext);
        }
    }
}

#[test]
#[ignore = "needs ansible-vault"]
fn the_app_decrypts_what_ansible_encrypts() {
    for password in PASSWORDS {
        for plaintext in plaintexts() {
            let envelope =
                String::from_utf8(ansible_vault("encrypt", password, &plaintext)).unwrap();
            assert_eq!(vault::vault_id(&envelope), "prod");
            let opened = keyring(password).decrypt(&envelope).unwrap();
            assert!(*opened.plaintext == plaintext);
        }
    }
}

#[test]
#[ignore = "needs ansible-vault"]
fn ansible_reads_values_with_a_new_password() {
    let directory = tempfile::tempdir().unwrap();
    fs::write(directory.path().join("old"), "old").unwrap();
    let encrypt = [
        "encrypt_string",
        "--vault-id",
        "dev@old",
        "--name",
        "a",
        "secret",
    ];
    let text = String::from_utf8(run(directory.path(), &encrypt)).unwrap();

    let rekey = Rekey {
        password: Password::new(b"new").unwrap(),
        vault_id: Some("prod".to_owned()),
        only: None,
    };
    let (text, _) = rekey.apply(&keyring("old"), &text).unwrap();
    let envelope = yaml::vault_envelope(&yaml::entries(&text).unwrap()[0].value).unwrap();
    assert_eq!(vault::vault_id(&envelope), "prod");
    assert_eq!(
        ansible_vault("decrypt", "new", envelope.as_bytes()),
        b"secret"
    );
}
