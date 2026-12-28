//! Reads files, writes them safely, and changes whole vault files in place.

use std::{
    fs,
    io::{self, Write},
    os::unix::fs::PermissionsExt,
    path::Path,
};

use zeroize::Zeroizing;

use crate::{
    keyring::{Keyring, Seal},
    rekey::{self, Rekey},
    yaml,
};

/// What a file holds, as far as vaults are concerned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Content {
    Plain,
    /// The whole file is encrypted.
    Encrypted {
        vault_id: String,
    },
    /// The file is YAML with some encrypted values.
    Values {
        vault_ids: Vec<String>,
    },
}

pub enum Operation {
    Encrypt,
    Decrypt,
    Rekey(Rekey),
}

impl Content {
    fn of(bytes: &[u8]) -> Self {
        let Ok(text) = str::from_utf8(bytes) else {
            return Self::Plain;
        };
        let mut vault_ids = rekey::vault_ids(text);
        if yaml::vault_envelope(text).is_some() {
            Self::Encrypted {
                vault_id: vault_ids.pop().unwrap_or_default(),
            }
        } else if vault_ids.is_empty() {
            Self::Plain
        } else {
            Self::Values { vault_ids }
        }
    }

    pub fn vault_ids(&self) -> &[String] {
        match self {
            Self::Plain => &[],
            Self::Encrypted { vault_id } => std::slice::from_ref(vault_id),
            Self::Values { vault_ids } => vault_ids,
        }
    }
}

impl Operation {
    /// Whether the operation makes sense for a file.
    pub fn applies_to(&self, content: &Content) -> bool {
        match self {
            Self::Encrypt => *content == Content::Plain,
            Self::Decrypt => matches!(content, Content::Encrypted { .. }),
            Self::Rekey(_) => *content != Content::Plain,
        }
    }

    /// Changes a file in place. Returns its new content and, once decrypted, how it was sealed.
    pub fn apply(
        &self,
        path: &Path,
        keyring: &Keyring,
        previous: Option<&Seal>,
    ) -> Result<(Content, Option<Seal>), String> {
        let before = read(path)?;
        let mut seal = None;
        let after = match self {
            Self::Encrypt => Zeroizing::new(keyring.encrypt(&before, previous)?.into_bytes()),
            Self::Decrypt => {
                let envelope = str::from_utf8(&before)
                    .ok()
                    .and_then(yaml::vault_envelope)
                    .ok_or("The file is not encrypted as a whole.")?;
                let opened = keyring.decrypt(&envelope)?;
                seal = Some(opened.seal);
                opened.plaintext
            }
            Self::Rekey(rekey) => {
                let text = str::from_utf8(&before).map_err(|_| "The file is not encrypted.")?;
                Zeroizing::new(rekey.apply(keyring, text)?.0.into_bytes())
            }
        };
        write_atomically(path, &after)
            .map_err(|error| format!("Cannot save the file: {error}."))?;
        Ok((Content::of(&after), seal))
    }
}

pub fn inspect(path: &Path) -> Result<Content, String> {
    read(path).map(|bytes| Content::of(&bytes))
}

pub fn read(path: &Path) -> Result<Zeroizing<Vec<u8>>, String> {
    fs::read(path)
        .map(Zeroizing::new)
        .map_err(|error| format!("Cannot open {}: {error}.", path.display()))
}

/// Keeps the original intact if writing fails, and keeps its permissions.
pub fn write_atomically(path: &Path, content: &[u8]) -> io::Result<()> {
    // Resolving links first makes the rename replace the target, not the link.
    let path = path.canonicalize().unwrap_or_else(|_| path.to_owned());
    let directory = path.parent().unwrap_or(Path::new("/"));
    let mut file = tempfile::NamedTempFile::new_in(directory)?;
    file.write_all(content)?;
    let mode = fs::metadata(&path).map_or(0o600, |metadata| metadata.permissions().mode());
    file.as_file()
        .set_permissions(fs::Permissions::from_mode(mode))?;
    file.as_file().sync_all()?;
    file.persist(path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{keyring::Identity, vault::Password};

    fn keyring() -> Keyring {
        let mut keyring = Keyring::default();
        keyring.add([Identity::typed("prod", "old")]);
        keyring
    }

    #[test]
    fn changes_binary_files_in_place() {
        let directory = tempfile::tempdir().unwrap();
        let file = directory.path().join("key.p12");
        let original = [0, 159, 146, 150, 10];
        fs::write(&file, original).unwrap();
        let mut keyring = keyring();
        assert_eq!(inspect(&file), Ok(Content::Plain));

        let encrypted = Content::Encrypted {
            vault_id: "prod".to_owned(),
        };
        let apply = |operation: &Operation, keyring: &Keyring, seal: Option<&Seal>| {
            operation.apply(&file, keyring, seal).unwrap()
        };
        assert_eq!(apply(&Operation::Encrypt, &keyring, None).0, encrypted);
        assert!(
            Operation::Encrypt
                .apply(&file, &keyring, None)
                .unwrap_err()
                .contains("already encrypted")
        );

        let rekey = Operation::Rekey(Rekey {
            password: Password::new(b"new").unwrap(),
            vault_id: None,
            only: None,
        });
        assert_eq!(apply(&rekey, &keyring, None).0, encrypted);
        assert!(Operation::Decrypt.apply(&file, &keyring, None).is_err());

        keyring.prefer(Identity::typed("", "new"));
        let (content, seal) = apply(&Operation::Decrypt, &keyring, None);
        assert_eq!(content, Content::Plain);
        assert_eq!(fs::read(&file).unwrap(), original);
        assert_eq!(
            apply(&Operation::Encrypt, &keyring, seal.as_ref()).0,
            encrypted
        );
    }

    #[test]
    fn recognises_encrypted_values() {
        let text = "a: !vault |\n  $ANSIBLE_VAULT;1.2;AES256;dev\n  61\nb: 1\n";
        let values = Content::Values {
            vault_ids: vec!["dev".to_owned()],
        };
        assert_eq!(Content::of(text.as_bytes()), values);
        assert!(!Operation::Encrypt.applies_to(&values));
        assert!(!Operation::Decrypt.applies_to(&values));
    }

    #[test]
    fn saving_creates_and_replaces_files() {
        let directory = tempfile::tempdir().unwrap();
        let file = directory.path().join("vars.yml");

        for content in ["first", "second"] {
            write_atomically(&file, content.as_bytes()).unwrap();
            assert_eq!(fs::read_to_string(&file).unwrap(), content);
        }
    }

    #[test]
    fn saving_keeps_permissions_and_links() {
        let directory = tempfile::tempdir().unwrap();
        let file = directory.path().join("vars.yml");
        let link = directory.path().join("link.yml");
        fs::write(&file, "old").unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o640)).unwrap();
        std::os::unix::fs::symlink(&file, &link).unwrap();

        write_atomically(&link, b"new").unwrap();

        assert_eq!(fs::read_to_string(&file).unwrap(), "new");
        assert!(link.is_symlink());
        let mode = fs::metadata(&file).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o640);
    }
}
