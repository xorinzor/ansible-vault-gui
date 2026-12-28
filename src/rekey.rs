//! Moves encrypted text to another password without showing the secrets.

use crate::{
    keyring::Keyring,
    vault::{self, Password},
    yaml::{self, Kind},
};

pub struct Rekey {
    pub password: Password,
    /// `None` keeps the vault ID of each secret.
    pub vault_id: Option<String>,
    /// Limits the change to secrets with this vault ID. Empty means secrets without one.
    pub only: Option<String>,
}

/// Lists the vault IDs in a text once each. Secrets without one appear as an empty string.
pub fn vault_ids(text: &str) -> Vec<String> {
    let mut ids: Vec<String> = match yaml::vault_envelope(text) {
        Some(envelope) => vec![vault::vault_id(&envelope).to_owned()],
        None => yaml::entries(text)
            .unwrap_or_default()
            .iter()
            .filter(|entry| entry.kind == Kind::Vault)
            .filter_map(|entry| yaml::vault_envelope(&entry.value))
            .map(|envelope| vault::vault_id(&envelope).to_owned())
            .collect(),
    };
    ids.sort();
    ids.dedup();
    ids
}

impl Rekey {
    /// Changes a whole vault file, or every encrypted value in a YAML file.
    ///
    /// Returns the new text and the number of changed secrets. Changes all of them or none.
    pub fn apply(&self, keyring: &Keyring, text: &str) -> Result<(String, usize), String> {
        if let Some(envelope) = yaml::vault_envelope(text) {
            return match self.convert(keyring, &envelope)? {
                Some(envelope) => Ok((envelope, 1)),
                None => Err(self.nothing_to_change()),
            };
        }
        let entries =
            yaml::entries(text).map_err(|error| format!("The text is not valid YAML: {error}"))?;
        let mut changed = text.to_owned();
        let mut count = 0;
        for (index, entry) in entries.iter().enumerate() {
            if entry.kind != Kind::Vault {
                continue;
            }
            let explain = |error: String| format!("{}: {error}", entry.path);
            let envelope = yaml::vault_envelope(&entry.value)
                .ok_or_else(|| explain("The value holds no vault data.".to_owned()))?;
            if let Some(envelope) = self.convert(keyring, &envelope).map_err(explain)? {
                changed = yaml::insert_encrypted(&changed, index, &envelope)?;
                count += 1;
            }
        }
        if count == 0 {
            return Err(self.nothing_to_change());
        }
        Ok((changed, count))
    }

    fn convert(&self, keyring: &Keyring, envelope: &str) -> Result<Option<String>, String> {
        let current_id = vault::vault_id(envelope);
        if self.only.as_deref().is_some_and(|only| only != current_id) {
            return Ok(None);
        }
        let plaintext = keyring.decrypt(envelope)?.plaintext;
        let vault_id = self.vault_id.as_deref().unwrap_or(current_id);
        keyring
            .encrypt_with_password(&self.password, &plaintext, vault_id)
            .map(Some)
    }

    fn nothing_to_change(&self) -> String {
        match self.only.as_deref() {
            None => "There is nothing encrypted to change.".to_owned(),
            Some("") => "Nothing here lacks a vault ID.".to_owned(),
            Some(vault_id) => format!("Nothing here has vault ID {vault_id}."),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keyring::Identity;

    const PLAIN: &str = "# top\na: one # why\nb: [two, three]\nc: four\n";

    fn keyring(password: &str) -> Keyring {
        let mut keyring = Keyring::default();
        keyring.add([Identity::typed("", password)]);
        keyring
    }

    fn rekey(vault_id: Option<&str>, only: Option<&str>) -> Rekey {
        Rekey {
            password: Password::new(b"new").unwrap(),
            vault_id: vault_id.map(str::to_owned),
            only: only.map(str::to_owned),
        }
    }

    /// Encrypts the first three values. The first has no vault ID and the others do.
    fn encrypted(password: &str) -> String {
        let password = Password::new(password.as_bytes()).unwrap();
        ["", "dev", "prod"]
            .iter()
            .enumerate()
            .fold(PLAIN.to_owned(), |text, (index, vault_id)| {
                let value = &yaml::entries(&text).unwrap()[index].value;
                let envelope = vault::encrypt(&password, value.as_bytes(), vault_id, None).unwrap();
                yaml::insert_encrypted(&text, index, &envelope).unwrap()
            })
    }

    fn values(keyring: &Keyring, text: &str) -> Vec<Option<String>> {
        yaml::entries(text)
            .unwrap()
            .iter()
            .filter(|entry| entry.kind == Kind::Vault)
            .map(|entry| {
                let plaintext = keyring.decrypt(&entry.value).ok()?.plaintext;
                Some(String::from_utf8(plaintext.to_vec()).unwrap())
            })
            .collect()
    }

    #[test]
    fn changes_every_value_and_keeps_vault_ids() {
        let before = encrypted("old");
        let (after, count) = rekey(None, None).apply(&keyring("old"), &before).unwrap();
        assert_eq!(count, 3);
        let expected = ["one", "two", "three"].map(|value| Some(value.to_owned()));
        assert_eq!(values(&keyring("new"), &after), expected);
        assert_eq!(values(&keyring("old"), &after), [None, None, None]);
        assert_eq!(vault_ids(&after), ["", "dev", "prod"]);
        assert!(after.starts_with("# top\na: !vault | # why\n"));
        assert!(after.ends_with("\nc: four\n"));
    }

    #[test]
    fn can_change_one_vault_id_only() {
        let before = encrypted("old");
        let (after, count) = rekey(Some("test"), Some("dev"))
            .apply(&keyring("old"), &before)
            .unwrap();
        assert_eq!(count, 1);
        assert_eq!(vault_ids(&after), ["", "prod", "test"]);
        assert_eq!(
            values(&keyring("new"), &after),
            [None, Some("two".to_owned()), None]
        );
    }

    #[test]
    fn changes_whole_documents_and_binary_content() {
        let old = keyring("old");
        let envelope = old.encrypt(&[0, 159, 146], None).unwrap();
        let (after, _) = rekey(Some("prod"), None).apply(&old, &envelope).unwrap();
        assert_eq!(vault::vault_id(&after), "prod");
        let opened = keyring("new").decrypt(&after).unwrap();
        assert_eq!(*opened.plaintext, [0, 159, 146]);
    }

    #[test]
    fn names_the_value_that_fails() {
        let error = rekey(None, None)
            .apply(&keyring("wrong"), &encrypted("old"))
            .unwrap_err();
        assert!(error.starts_with("a: Decryption failed"), "{error}");
        assert!(rekey(None, None).apply(&keyring("old"), PLAIN).is_err());
    }
}
