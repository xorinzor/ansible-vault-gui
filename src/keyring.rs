//! Holds the vault passwords of a session and picks the right one, like `ansible-vault` does.

use std::{
    collections::HashMap,
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicU64, Ordering},
    },
};

use zeroize::Zeroizing;

use crate::{
    vault::{self, ENVELOPE_HEADER, Error, Password, normalized_vault_id},
    yaml,
};

/// Identifies an identity while the user edits, moves, or removes others.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Key(u64);

impl Key {
    fn next() -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        Self(COUNTER.fetch_add(1, Ordering::Relaxed))
    }
}

/// A password and the vault ID that belongs to it.
#[derive(Clone)]
pub struct Identity {
    pub key: Key,
    pub vault_id: String,
    pub source: Source,
}

#[derive(Clone)]
pub enum Source {
    Typed(Zeroizing<String>),
    File(PasswordFile),
}

#[derive(Clone)]
pub struct PasswordFile {
    pub path: PathBuf,
    /// Decided once, so a file cannot turn into a program after the user saw what it is.
    pub is_script: bool,
    /// Where a script runs.
    directory: PathBuf,
    /// Scripts can ask for input, so each runs only once per vault ID.
    outputs: Arc<Mutex<HashMap<String, Password>>>,
}

/// How a text was encrypted, so that encrypting it again gives the same result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Seal {
    pub identity: Key,
    pub vault_id: String,
}

pub struct Opened {
    pub plaintext: Zeroizing<Vec<u8>>,
    pub seal: Seal,
}

#[derive(Clone)]
pub struct Keyring {
    /// Never empty. The first one encrypts, unless something else decides.
    pub identities: Vec<Identity>,
    pub encrypt_with: Option<Key>,
    pub only_matching_ids: bool,
    /// Empty to use a random salt.
    pub fixed_salt: Zeroizing<String>,
}

impl Identity {
    pub fn typed(vault_id: &str, password: &str) -> Self {
        Self::new(vault_id, Source::Typed(Zeroizing::new(password.to_owned())))
    }

    pub fn file(vault_id: &str, path: PathBuf, directory: PathBuf) -> Self {
        let is_script = is_executable(&path);
        Self::new(
            vault_id,
            Source::File(PasswordFile {
                path,
                is_script,
                directory,
                outputs: Arc::default(),
            }),
        )
    }

    fn new(vault_id: &str, source: Source) -> Self {
        Self {
            key: Key::next(),
            vault_id: vault_id.trim().to_owned(),
            source,
        }
    }

    pub fn is_blank(&self) -> bool {
        matches!(&self.source, Source::Typed(password) if password.trim().is_empty())
    }

    pub fn name(&self) -> String {
        match &self.source {
            _ if !self.vault_id.is_empty() => self.vault_id.clone(),
            Source::File(file) => file
                .path
                .file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .into_owned(),
            Source::Typed(_) => "no vault ID".to_owned(),
        }
    }
}

impl PasswordFile {
    fn run(&self, vault_id: &str) -> Result<Password, String> {
        let mut outputs = self.outputs.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(password) = outputs.get(vault_id) {
            return Ok(password.clone());
        }
        let path = self.path.display();
        let mut command = Command::new(&self.path);
        // Ansible recognizes scripts that serve several vault IDs by their name.
        let is_client = self
            .path
            .file_stem()
            .is_some_and(|stem| stem.to_string_lossy().ends_with("-client"));
        if is_client && !vault_id.is_empty() {
            command.args(["--vault-id", vault_id]);
        }
        let output = command
            .current_dir(&self.directory)
            .stdin(Stdio::null())
            .output()
            .map_err(|error| format!("Cannot run the password script {path}: {error}."))?;
        let stdout = Zeroizing::new(output.stdout);
        if !output.status.success() {
            let details = String::from_utf8_lossy(&output.stderr);
            return Err(format!(
                "The password script {path} failed ({}). {}",
                output.status,
                details.trim()
            ));
        }
        let password = Password::from_script(&stdout)
            .ok_or_else(|| format!("The password script {path} returned no password."))?;
        outputs.insert(vault_id.to_owned(), password.clone());
        Ok(password)
    }
}

impl Default for Keyring {
    fn default() -> Self {
        Self {
            identities: vec![Identity::typed("", "")],
            encrypt_with: None,
            only_matching_ids: false,
            fixed_salt: Zeroizing::default(),
        }
    }
}

impl Keyring {
    pub fn is_blank(&self) -> bool {
        self.identities.iter().all(Identity::is_blank)
    }

    pub fn find(&self, key: Key) -> Option<&Identity> {
        self.identities.iter().find(|identity| identity.key == key)
    }

    pub fn find_id(&self, vault_id: &str) -> Option<&Identity> {
        self.identities.iter().find(|identity| {
            normalized_vault_id(&identity.vault_id) == normalized_vault_id(vault_id)
        })
    }

    /// Adds identities behind the existing ones, or replaces a keyring that is still blank.
    pub fn add(&mut self, identities: impl IntoIterator<Item = Identity>) {
        let mut added = identities.into_iter().peekable();
        if added.peek().is_some() && self.is_blank() {
            self.identities.clear();
        }
        self.identities.extend(added);
    }

    pub fn remove(&mut self, key: Key) {
        self.identities.retain(|identity| identity.key != key);
        if self.identities.is_empty() {
            self.identities.push(Identity::typed("", ""));
        }
        self.encrypt_with = self.encrypt_with.filter(|selected| *selected != key);
    }

    /// Makes an identity the one that encrypts by default.
    pub fn prefer(&mut self, identity: Identity) {
        if self.find(identity.key).is_none() {
            self.identities.retain(|existing| !existing.is_blank());
            self.identities.insert(0, identity.clone());
        }
        if self.encrypt_with.is_some() {
            self.encrypt_with = Some(identity.key);
        }
    }

    /// Decides how to encrypt. An explicit choice wins from how the text was encrypted before.
    pub fn seal(&self, previous: Option<&Seal>) -> Option<Seal> {
        if let Some(identity) = self.encrypt_with.and_then(|key| self.find(key)) {
            return Some(Seal {
                identity: identity.key,
                vault_id: identity.vault_id.clone(),
            });
        }
        previous
            .filter(|seal| self.find(seal.identity).is_some())
            .cloned()
            .or_else(|| {
                let identity = self
                    .identities
                    .iter()
                    .find(|identity| !identity.is_blank())?;
                Some(Seal {
                    identity: identity.key,
                    vault_id: identity.vault_id.clone(),
                })
            })
    }

    pub fn encrypt(&self, plaintext: &[u8], previous: Option<&Seal>) -> Result<String, String> {
        let seal = self.seal(previous).ok_or("Enter the vault password.")?;
        let password = self.password(seal.identity)?;
        self.encrypt_with_password(&password, plaintext, &seal.vault_id)
    }

    pub fn encrypt_with_password(
        &self,
        password: &Password,
        plaintext: &[u8],
        vault_id: &str,
    ) -> Result<String, String> {
        let salt = Some(self.fixed_salt.as_bytes()).filter(|salt| !salt.is_empty());
        vault::encrypt(password, plaintext, vault_id, salt)
    }

    pub fn decrypt(&self, envelope: &str) -> Result<Opened, String> {
        self.decrypt_with_first(self.identities.len(), envelope)
    }

    /// Tries identities with the same vault ID first and then the others, in order.
    fn decrypt_with_first(&self, count: usize, envelope: &str) -> Result<Opened, String> {
        let vault_id = vault::vault_id(envelope);
        let (matching, others): (Vec<usize>, Vec<usize>) = (0..count)
            .filter(|index| !self.identities[*index].is_blank())
            .partition(|index| normalized_vault_id(&self.identities[*index].vault_id) == vault_id);
        let has_match = !matching.is_empty();
        let others = if self.only_matching_ids {
            Vec::new()
        } else {
            others
        };

        let mut problems = Vec::new();
        for index in matching.into_iter().chain(others) {
            let password = match self.load(index) {
                Ok(password) => password,
                Err(problem) => {
                    problems.push(problem);
                    continue;
                }
            };
            match vault::decrypt(&password, envelope) {
                Ok(plaintext) => {
                    return Ok(Opened {
                        plaintext,
                        seal: Seal {
                            identity: self.identities[index].key,
                            vault_id: vault_id.to_owned(),
                        },
                    });
                }
                Err(Error::NotAuthentic) => {}
                Err(error) => return Err(error.to_string()),
            }
        }
        if !problems.is_empty() {
            return Err(format!("Decryption failed. {}", problems.join(" ")));
        }
        if !has_match && !vault_id.is_empty() {
            return Err(format!(
                "Decryption failed. Add the password for vault ID {vault_id}."
            ));
        }
        Err(Error::NotAuthentic.to_string())
    }

    pub fn password(&self, key: Key) -> Result<Password, String> {
        let index = self
            .identities
            .iter()
            .position(|identity| identity.key == key)
            .ok_or("The password no longer exists. Select another one.")?;
        self.load(index)
    }

    fn load(&self, index: usize) -> Result<Password, String> {
        let identity = &self.identities[index];
        let file = match &identity.source {
            Source::Typed(password) => {
                return Password::new(password.as_bytes())
                    .ok_or_else(|| format!("Enter the password for {}.", identity.name()));
            }
            Source::File(file) if file.is_script => return file.run(&identity.vault_id),
            Source::File(file) => file,
        };
        let path = file.path.display();
        let content = fs::read(&file.path)
            .map(Zeroizing::new)
            .map_err(|error| format!("Cannot read the password file {path}: {error}."))?;
        let password = if content.trim_ascii().starts_with(ENVELOPE_HEADER.as_bytes()) {
            // Ansible also lets an earlier password protect a password file.
            let envelope = str::from_utf8(&content)
                .ok()
                .and_then(yaml::vault_envelope)
                .ok_or_else(|| format!("The password file {path} is damaged."))?;
            let opened = self
                .decrypt_with_first(index, &envelope)
                .map_err(|error| format!("Cannot open the password file {path}: {error}"))?;
            Password::from_script(&opened.plaintext)
        } else {
            Password::new(&content)
        };
        password.ok_or_else(|| format!("The password file {path} is empty."))
    }
}

fn is_executable(path: &Path) -> bool {
    fs::metadata(path)
        .is_ok_and(|metadata| metadata.is_file() && metadata.permissions().mode() & 0o111 != 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keyring(identities: impl IntoIterator<Item = Identity>) -> Keyring {
        let mut keyring = Keyring::default();
        keyring.add(identities);
        keyring
    }

    fn sealed(password: &str, vault_id: &str) -> String {
        keyring([Identity::typed(vault_id, password)])
            .encrypt(b"secret", None)
            .unwrap()
    }

    #[test]
    fn tries_every_password() {
        let keyring = keyring([
            Identity::typed("dev", "one"),
            Identity::typed("", ""),
            Identity::typed("prod", "two"),
        ]);
        for vault_id in ["", "prod", "dev", "unknown"] {
            let opened = keyring.decrypt(&sealed("two", vault_id)).unwrap();
            assert_eq!(&**opened.plaintext, b"secret");
            assert_eq!(opened.seal.identity, keyring.identities[2].key);
            assert_eq!(opened.seal.vault_id, vault_id);
        }
    }

    #[test]
    fn can_insist_on_the_matching_vault_id() {
        let mut keyring = keyring([
            Identity::typed("dev", "one"),
            Identity::typed("default", "two"),
        ]);
        keyring.only_matching_ids = true;
        assert!(keyring.decrypt(&sealed("two", "")).is_ok());
        assert!(keyring.decrypt(&sealed("one", "dev")).is_ok());
        assert!(
            keyring
                .decrypt(&sealed("two", "prod"))
                .err()
                .unwrap()
                .contains("vault ID prod")
        );
    }

    #[test]
    fn encrypts_the_way_the_text_was_encrypted_before() {
        let mut keyring = keyring([Identity::typed("dev", "one"), Identity::typed("", "two")]);
        let id = |keyring: &Keyring, previous: Option<&Seal>| {
            vault::vault_id(&keyring.encrypt(b"a", previous).unwrap()).to_owned()
        };
        let previous = keyring.decrypt(&sealed("two", "prod")).unwrap().seal;
        assert_eq!(id(&keyring, None), "dev");
        assert_eq!(id(&keyring, Some(&previous)), "prod");

        keyring.encrypt_with = Some(keyring.identities[0].key);
        assert_eq!(id(&keyring, Some(&previous)), "dev");

        keyring.remove(keyring.identities[0].key);
        assert_eq!(id(&keyring, None), "");
        keyring.remove(keyring.identities[0].key);
        assert!(keyring.is_blank());
        assert!(keyring.encrypt(b"a", Some(&previous)).is_err());
    }

    #[test]
    fn a_fixed_salt_makes_the_output_repeatable() {
        let mut keyring = keyring([Identity::typed("", "one")]);
        assert_ne!(keyring.encrypt(b"a", None), keyring.encrypt(b"a", None));
        *keyring.fixed_salt = "salt".to_owned();
        assert_eq!(keyring.encrypt(b"a", None), keyring.encrypt(b"a", None));
        assert!(
            keyring
                .decrypt(&keyring.encrypt(b"a", None).unwrap())
                .is_ok()
        );
    }

    #[test]
    fn reads_password_files() {
        let directory = tempfile::tempdir().unwrap();
        let file = |name: &str, content: &str| {
            let path = directory.path().join(name);
            fs::write(&path, content).unwrap();
            Identity::file("", path, directory.path().to_owned())
        };
        let plain = keyring([file("plain", " two \n")]);
        assert!(plain.decrypt(&sealed("two", "")).is_ok());

        // An earlier password opens the encrypted password file.
        let encrypted = file("encrypted", &sealed("one", ""));
        assert!(
            keyring([Identity::typed("", "one"), encrypted.clone()])
                .decrypt(&sealed("secret", ""))
                .is_ok()
        );
        assert!(keyring([encrypted]).decrypt(&sealed("secret", "")).is_err());

        let missing = Identity::file("", directory.path().join("none"), PathBuf::new());
        let error = keyring([missing])
            .decrypt(&sealed("two", ""))
            .err()
            .unwrap();
        assert!(error.contains("Cannot read the password file"));
    }

    mod scripts {
        use std::sync::MutexGuard;

        use super::*;

        /// Lets one test at a time write and run scripts.
        ///
        /// A process that another test starts briefly inherits every open file. If that includes
        /// a script that is still being written, running the script fails with "Text file busy".
        fn run_alone() -> MutexGuard<'static, ()> {
            static LOCK: Mutex<()> = Mutex::new(());
            LOCK.lock().unwrap_or_else(PoisonError::into_inner)
        }

        fn script(directory: &Path, name: &str, vault_id: &str, body: &str) -> Identity {
            let path = directory.join(name);
            fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
            Identity::file(vault_id, path, directory.to_owned())
        }

        #[test]
        fn run_once_in_their_directory() {
            let _guard = run_alone();
            let directory = tempfile::tempdir().unwrap();
            let body = "echo run >> runs; echo two";
            let keyring = keyring([script(directory.path(), "pass.sh", "", body)]);
            for _ in 0..2 {
                assert!(keyring.decrypt(&sealed("two", "")).is_ok());
            }
            let runs = fs::read_to_string(directory.path().join("runs")).unwrap();
            assert_eq!(runs, "run\n");
        }

        #[test]
        fn receive_the_vault_id_only_as_client() {
            let _guard = run_alone();
            let directory = tempfile::tempdir().unwrap();
            let body = "echo \"password$*\"";
            let client = script(directory.path(), "pass-client.sh", "prod", body);
            let expected = sealed("password--vault-id prod", "prod");
            assert!(keyring([client]).decrypt(&expected).is_ok());
            let other = script(directory.path(), "pass.sh", "prod", body);
            assert!(keyring([other]).decrypt(&sealed("password", "")).is_ok());
        }

        #[test]
        fn report_why_they_failed() {
            let _guard = run_alone();
            let directory = tempfile::tempdir().unwrap();
            let failing = script(directory.path(), "a.sh", "", "echo locked >&2; exit 3");
            let error = keyring([failing]).encrypt(b"a", None).unwrap_err();
            assert!(error.contains("locked"), "{error}");
            let silent = script(directory.path(), "b.sh", "", "true");
            let error = keyring([silent]).encrypt(b"a", None).unwrap_err();
            assert!(error.contains("no password"), "{error}");
        }
    }
}
