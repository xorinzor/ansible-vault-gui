//! Encrypts and decrypts the Ansible Vault format, byte-compatible with `ansible-vault`.
//!
//! The format derives an AES key, an HMAC key and a counter block from the password and a
//! random salt. It encrypts with AES-256-CTR and authenticates the ciphertext with
//! HMAC-SHA256. The formally verified `envelope` module implements everything except the
//! cryptographic primitives.

mod envelope;
mod primitives;

use std::fmt;

use zeroize::Zeroizing;

pub use envelope::Error;

pub const ENVELOPE_HEADER: &str = "$ANSIBLE_VAULT;";

/// Ansible treats data without a vault ID as if it had this one.
pub const DEFAULT_VAULT_ID: &str = "default";

const SALT_LENGTH: usize = 32;

/// A password that is never empty, trimmed the way Ansible trims it.
#[derive(Clone)]
pub struct Password(Zeroizing<Vec<u8>>);

impl Password {
    /// Takes typed text or the content of a password file.
    pub fn new(content: &[u8]) -> Option<Self> {
        // `str::trim` would also strip Unicode spaces.
        Self::trimmed(content, |byte| matches!(byte, b' ' | b'\t'..=b'\r'))
    }

    /// Takes the output of a password script, in which Ansible keeps outer spaces.
    pub fn from_script(output: &[u8]) -> Option<Self> {
        Self::trimmed(output, |byte| matches!(byte, b'\r' | b'\n'))
    }

    fn trimmed(content: &[u8], is_trimmed: impl Fn(u8) -> bool) -> Option<Self> {
        let start = content.iter().position(|byte| !is_trimmed(*byte))?;
        let end = content.iter().rposition(|byte| !is_trimmed(*byte))?;
        Some(Self(Zeroizing::new(content[start..=end].to_vec())))
    }
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::NotVaultData => "The text is not vault data.",
            Self::UnsupportedCipher => {
                "The vault data uses an unsupported cipher. Use the command line."
            }
            Self::Damaged => "The vault data is damaged or incomplete. Copy it again.",
            Self::NotAuthentic => "Decryption failed. Check the vault password.",
            Self::InvalidPadding => "The decrypted content has invalid padding. Encrypt it again.",
            Self::InvalidVaultId => {
                "The vault ID contains unsupported characters. Use ASCII without semicolons."
            }
        })
    }
}

/// Encrypts with a random salt, unless `salt` fixes one.
pub fn encrypt(
    password: &Password,
    plaintext: &[u8],
    vault_id: &str,
    salt: Option<&[u8]>,
) -> Result<String, String> {
    if plaintext.starts_with(ENVELOPE_HEADER.as_bytes()) {
        return Err("The content is already encrypted.".to_owned());
    }
    let mut random_salt = [0; SALT_LENGTH];
    let salt = match salt {
        Some(salt) => salt,
        None => {
            getrandom::fill(&mut random_salt)
                .map_err(|error| format!("Cannot generate a salt: {error}."))?;
            &random_salt
        }
    };
    let vault_id = normalized_vault_id(vault_id);
    let envelope = envelope::encrypt(&password.0, plaintext, salt, vault_id.as_bytes())
        .map_err(|error| error.to_string())?;
    Ok(String::from_utf8(envelope).expect("envelopes contain only ASCII"))
}

/// Decrypts an envelope of any vault ID, because the ID is only a label.
pub fn decrypt(password: &Password, envelope: &str) -> Result<Zeroizing<Vec<u8>>, Error> {
    envelope::decrypt(&password.0, envelope.as_bytes()).map(Zeroizing::new)
}

/// Returns the vault ID of an envelope, or an empty string if it has none.
pub fn vault_id(envelope: &str) -> &str {
    let vault_id = envelope::vault_id(envelope.as_bytes());
    normalized_vault_id(str::from_utf8(vault_id).unwrap_or_default())
}

pub fn normalized_vault_id(vault_id: &str) -> &str {
    match vault_id.trim() {
        DEFAULT_VAULT_ID => "",
        vault_id => vault_id,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // `ansible-vault` 2.22.1 produced both envelopes from this password and plaintext.
    const PASSWORD: &str = "p@ss é";
    const PLAINTEXT: &str = "key: café\n";
    const SALT: &[u8] = b"0123456789abcdef0123456789abcdef";
    const ENVELOPE: &str = "$ANSIBLE_VAULT;1.1;AES256
33303331333233333334333533363337333833393631363236333634363536363330333133323333
3334333533363337333833393631363236333634363536360a616266313364636563363963636331
34376130323063326665386238306263633763343537396361363962356464393861623463386236
3665306261636261340a363830623234306231656630643266636231316439323863366366383561
3134
";
    const LABELED_ENVELOPE: &str = "$ANSIBLE_VAULT;1.2;AES256;prod
61316561623133633266303639386535376664313536646662636638393266363338663462663633
3837313333343561656239383263366562306139333230320a653435393265323439313130393635
64346461656633633665646664386230666439333065383734323336663038393137396432653538
3561643361613532320a663064356562663238383435306364376232333065643037386166353137
3664
";

    fn password(text: &str) -> Password {
        Password::new(text.as_bytes()).unwrap()
    }

    fn open(text: &str, envelope: &str) -> Result<String, Error> {
        decrypt(&password(text), envelope)
            .map(|plaintext| String::from_utf8(plaintext.to_vec()).unwrap())
    }

    fn seal(plaintext: &[u8], vault_id: &str) -> Result<String, String> {
        encrypt(&password(PASSWORD), plaintext, vault_id, None)
    }

    #[test]
    fn matches_the_output_of_ansible() {
        let seal = |vault_id| {
            encrypt(
                &password(PASSWORD),
                PLAINTEXT.as_bytes(),
                vault_id,
                Some(SALT),
            )
        };
        assert_eq!(seal("").unwrap(), ENVELOPE);
        assert_eq!(seal(DEFAULT_VAULT_ID).unwrap(), ENVELOPE);
        assert_eq!(
            seal("prod").unwrap(),
            ENVELOPE.replace("1.1;AES256", "1.2;AES256;prod")
        );
    }

    #[test]
    fn decrypts_the_output_of_ansible() {
        for envelope in [ENVELOPE, LABELED_ENVELOPE] {
            assert_eq!(open(PASSWORD, envelope).unwrap(), PLAINTEXT);
        }
    }

    #[test]
    fn round_trips_every_padding_length() {
        for length in 0..=33 {
            let plaintext = vec![0xff; length];
            let envelope = seal(&plaintext, "").unwrap();
            assert_eq!(*decrypt(&password(PASSWORD), &envelope).unwrap(), plaintext);
        }
    }

    #[test]
    fn uses_a_new_salt_each_time() {
        assert_ne!(seal(b"a", "").unwrap(), seal(b"a", "").unwrap());
    }

    #[test]
    fn reads_vault_ids() {
        assert_eq!(vault_id(ENVELOPE), "");
        assert_eq!(vault_id(LABELED_ENVELOPE), "prod");
        assert_eq!(vault_id("$ANSIBLE_VAULT;1.2;AES256; a b \n61\n"), "a b");
        assert_eq!(vault_id("$ANSIBLE_VAULT;1.2;AES256;default\n61\n"), "");
        assert_eq!(vault_id("plain;a;b;c\n"), "");
    }

    #[test]
    fn rejects_vault_ids_that_break_the_header() {
        for vault_id in ["a;b", "a\nb", "é"] {
            assert!(seal(b"a", vault_id).unwrap_err().contains("vault ID"));
        }
    }

    #[test]
    fn trims_passwords_like_ansible() {
        let envelope =
            |password: Option<Password>| encrypt(&password.unwrap(), b"a", "", Some(SALT)).unwrap();
        let trimmed = envelope(Password::new(b"a b"));
        assert_eq!(envelope(Password::new(b" \t\x0ba b\r\n\x0c")), trimmed);
        assert_eq!(envelope(Password::from_script(b"a b\r\n")), trimmed);
        assert_ne!(envelope(Password::from_script(b"a b \n")), trimmed);
        assert_ne!(envelope(Password::new("\u{a0}a b".as_bytes())), trimmed);
        assert!(Password::new(b" \n").is_none());
        assert!(Password::from_script(b"\n").is_none());
    }

    #[test]
    fn rejects_wrong_passwords_and_tampered_data() {
        assert_eq!(open("wrong", ENVELOPE).unwrap_err(), Error::NotAuthentic);
        let tampered = ENVELOPE.replace("\n3134\n", "\n3135\n");
        assert_ne!(tampered, ENVELOPE);
        assert_eq!(open(PASSWORD, &tampered).unwrap_err(), Error::NotAuthentic);
    }

    #[test]
    fn explains_unusable_input() {
        let error = |envelope: &str| open(PASSWORD, envelope).unwrap_err();
        assert_eq!(error("plain text"), Error::NotVaultData);
        assert_eq!(
            error("$ANSIBLE_VAULT;1.0;AES\n61\n"),
            Error::UnsupportedCipher
        );
        for body in ["", "6", "zz", "6162", "61\n0a", "é"] {
            let envelope = format!("$ANSIBLE_VAULT;1.1;AES256\n{body}\n");
            assert_eq!(error(&envelope), Error::Damaged, "{body}");
        }
        assert!(
            seal(ENVELOPE.as_bytes(), "")
                .unwrap_err()
                .contains("already encrypted")
        );
    }
}
