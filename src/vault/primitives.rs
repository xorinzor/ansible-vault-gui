//! Connects the verified envelope to the RustCrypto implementations.
//!
//! The proofs cannot see this file. They trust that it follows the contracts in the
//! `assumed` module of `envelope.rs`, so keep both in step.

use aes::Aes256;
use ctr::{
    Ctr128BE,
    cipher::{KeyIvInit, StreamCipher},
};
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

const ITERATIONS: u32 = 10_000;
const KEY_LENGTH: usize = 32;
const COUNTER_LENGTH: usize = 16;

/// An AES key, an HMAC key and the first counter block, in that order.
pub struct Keys(Zeroizing<[u8; 2 * KEY_LENGTH + COUNTER_LENGTH]>);

impl Keys {
    pub fn derive(password: &[u8], salt: &[u8]) -> Self {
        let mut keys = Self(Zeroizing::new([0; _]));
        pbkdf2::pbkdf2_hmac::<Sha256>(password, salt, ITERATIONS, &mut *keys.0);
        keys
    }

    /// Encrypts or decrypts, because counter mode uses the same operation for both.
    pub fn apply_cipher(&self, content: &mut [u8]) {
        let (key, counter) = (&self.0[..KEY_LENGTH], &self.0[2 * KEY_LENGTH..]);
        Ctr128BE::<Aes256>::new_from_slices(key, counter)
            .expect("the key and counter lengths match the cipher")
            .apply_keystream(content);
    }

    pub fn authenticate(&self, ciphertext: &[u8]) -> [u8; 32] {
        self.authenticator(ciphertext)
            .finalize()
            .into_bytes()
            .into()
    }

    /// Compares in constant time.
    pub fn is_authentic(&self, ciphertext: &[u8], expected: &[u8]) -> bool {
        self.authenticator(ciphertext)
            .verify_slice(expected)
            .is_ok()
    }

    fn authenticator(&self, ciphertext: &[u8]) -> Hmac<Sha256> {
        Hmac::new_from_slice(&self.0[KEY_LENGTH..2 * KEY_LENGTH])
            .expect("HMAC accepts keys of any length")
            .chain_update(ciphertext)
    }
}
