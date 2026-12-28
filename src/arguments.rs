//! Reads the command line, with the option names of `ansible-vault`.

use std::{ffi::OsString, path::PathBuf};

use crate::{
    ansible,
    keyring::{Identity, Keyring},
    vault::DEFAULT_VAULT_ID,
};

pub const HELP: &str = "\
Encrypt and decrypt Ansible Vault files and single YAML values.

Usage: ansible-vault-gui [OPTIONS] [FILE]...

One file opens in the editor. Several files open in the file list.

Options:
      --vault-id ID@SOURCE          Add a password. SOURCE is a file, a script, or `prompt`
      --vault-password-file FILE    Add a password file or script [alias: --vault-pass-file]
      --encrypt-vault-id ID         Encrypt with the password of this vault ID
  -J, --ask-vault-password          Add a password to type [alias: --ask-vault-pass]
  -h, --help                        Show this help
  -V, --version                     Show the version
";

#[derive(Default)]
pub struct Arguments {
    pub keyring: Keyring,
    pub files: Vec<PathBuf>,
}

pub enum Request {
    Start(Arguments),
    Help,
    Version,
}

pub fn parse(arguments: impl IntoIterator<Item = OsString>) -> Result<Request, String> {
    let mut arguments = arguments.into_iter();
    let mut identities = Vec::new();
    let mut encrypt_id = None;
    let mut files = Vec::new();
    let mut only_files = false;

    while let Some(argument) = arguments.next() {
        let text = argument.to_string_lossy().into_owned();
        if only_files || !text.starts_with('-') || text == "-" {
            files.push(std::path::absolute(&argument).unwrap_or(argument.into()));
            continue;
        }
        let (name, inline_value) = match text.split_once('=') {
            Some((name, value)) => (name, Some(value.to_owned())),
            None => (text.as_str(), None),
        };
        let mut value = || {
            inline_value
                .clone()
                .or_else(|| Some(arguments.next()?.to_string_lossy().into_owned()))
                .filter(|value| !value.is_empty())
                .ok_or_else(|| format!("The option {name} needs a value."))
        };
        match name {
            "--" => only_files = true,
            "-h" | "--help" => return Ok(Request::Help),
            "-V" | "--version" => return Ok(Request::Version),
            "-J" | "--ask-vault-password" | "--ask-vault-pass" => {
                identities.push(Identity::typed(DEFAULT_VAULT_ID, ""));
            }
            "--vault-id" => identities.push(ansible::vault_id_argument(&value()?)),
            "--vault-password-file" | "--vault-pass-file" => {
                identities.push(ansible::password_file_argument(&value()?));
            }
            "--encrypt-vault-id" => encrypt_id = Some(value()?),
            _ => return Err(format!("Unknown option {name}. See --help.")),
        }
    }

    let mut keyring = Keyring::default();
    keyring.add(identities);
    if let Some(vault_id) = encrypt_id {
        let identity = keyring.find_id(&vault_id).filter(|_| !vault_id.is_empty());
        keyring.encrypt_with = Some(
            identity
                .ok_or_else(|| format!("No --vault-id provides the vault ID {vault_id}."))?
                .key,
        );
    }
    Ok(Request::Start(Arguments { keyring, files }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn start(arguments: &[&str]) -> Result<Arguments, String> {
        match parse(arguments.iter().map(OsString::from))? {
            Request::Start(arguments) => Ok(arguments),
            _ => panic!("expected to start"),
        }
    }

    #[test]
    fn reads_options_and_files() {
        let arguments = start(&[
            "--vault-id",
            "dev@prompt",
            "a.yml",
            "--vault-password-file=/pass",
            "--encrypt-vault-id",
            "dev",
            "--",
            "--b.yml",
        ])
        .unwrap();
        let keyring = &arguments.keyring;
        assert_eq!(keyring.identities.len(), 2);
        assert_eq!(keyring.encrypt_with, Some(keyring.identities[0].key));
        assert_eq!(arguments.files.len(), 2);
        assert!(arguments.files[1].ends_with("--b.yml"));
    }

    #[test]
    fn starts_without_options() {
        let arguments = start(&[]).unwrap();
        assert!(arguments.keyring.is_blank() && arguments.files.is_empty());
    }

    #[test]
    fn explains_mistakes() {
        for (arguments, expected) in [
            (vec!["--wrong"], "Unknown option --wrong"),
            (vec!["--vault-id"], "needs a value"),
            (vec!["--encrypt-vault-id", "x"], "vault ID x"),
        ] {
            let error = start(&arguments).err().unwrap();
            assert!(error.contains(expected), "{error}");
        }
    }
}
