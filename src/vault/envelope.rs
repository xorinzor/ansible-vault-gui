//! The Ansible Vault envelope, formally verified with [Verus](https://github.com/verus-lang/verus).
//!
//! `verification/verify.sh` proves for every input that:
//! - decrypting an encrypted text with the same password returns the original text;
//! - `decrypt` returns text only after the authentication code matched;
//! - `vault_id` returns the vault ID that `encrypt` received;
//! - no function here panics, overflows, or reads out of bounds.
//!
//! The proofs trust the contracts in the `assumed` module, which describe `primitives.rs`.
//! Normal builds skip every `verus_only` item, so the app does not depend on Verus.
#![cfg_attr(verus_only, feature(proc_macro_hygiene))]
#![expect(
    clippy::byte_char_slices,
    reason = "Verus cannot look inside byte strings"
)]

#[cfg(verus_only)]
use {assumed::*, vstd::prelude::*};

#[cfg(not(verus_only))]
use super::primitives::Keys;

#[cfg_attr(verus_only, verus_verify)]
const HEADER: [u8; 15] = [
    b'$', b'A', b'N', b'S', b'I', b'B', b'L', b'E', b'_', b'V', b'A', b'U', b'L', b'T', b';',
];
#[cfg_attr(verus_only, verus_verify)]
const VERSION: [u8; 4] = [b'1', b'.', b'1', b';'];
/// Ansible uses this version only for envelopes with a vault ID.
#[cfg_attr(verus_only, verus_verify)]
const LABELED_VERSION: [u8; 4] = [b'1', b'.', b'2', b';'];
#[cfg_attr(verus_only, verus_verify)]
const CIPHER: [u8; 6] = [b'A', b'E', b'S', b'2', b'5', b'6'];
#[cfg_attr(verus_only, verus_verify)]
const BLOCK_LENGTH: usize = 16;
#[cfg_attr(verus_only, verus_verify)]
const CODE_LENGTH: usize = 32;
#[cfg_attr(verus_only, verus_verify)]
const LINE_LENGTH: usize = 80;

#[cfg_attr(verus_only, verus_verify)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    NotVaultData,
    UnsupportedCipher,
    Damaged,
    /// A wrong password and tampered data look the same.
    NotAuthentic,
    InvalidPadding,
    InvalidVaultId,
}

#[cfg_attr(verus_only, verus_verify)]
struct Sealed {
    salt: Vec<u8>,
    code: Vec<u8>,
    ciphertext: Vec<u8>,
}

/// An empty vault ID leaves the envelope without one.
#[cfg_attr(verus_only, verus_spec(result =>
    ensures
        result matches Ok(envelope) ==> can_label(vault_id@)
            && envelope@ == sealed(password@, plaintext@, salt@, vault_id@),
        result is Err ==> !can_label(vault_id@),
))]
pub fn encrypt(
    password: &[u8],
    plaintext: &[u8],
    salt: &[u8],
    vault_id: &[u8],
) -> Result<Vec<u8>, Error> {
    if !is_vault_id(vault_id) {
        return Err(Error::InvalidVaultId);
    }
    let keys = Keys::derive(password, salt);
    let mut ciphertext = pad(plaintext);
    keys.apply_cipher(&mut ciphertext);
    let code = keys.authenticate(&ciphertext);

    let mut body = to_hex(salt);
    body.push(b'\n');
    append(&mut body, &to_hex(&code));
    body.push(b'\n');
    append(&mut body, &to_hex(&ciphertext));

    #[cfg(verus_only)]
    proof! { assert(body@ =~= self::body(salt@, code@, ciphertext@)); }

    let mut envelope = Vec::new();
    append(&mut envelope, &HEADER);
    if vault_id.is_empty() {
        append(&mut envelope, &VERSION);
        append(&mut envelope, &CIPHER);
    } else {
        append(&mut envelope, &LABELED_VERSION);
        append(&mut envelope, &CIPHER);
        envelope.push(b';');
        append(&mut envelope, vault_id);
    }
    envelope.push(b'\n');
    // The format encodes the body twice.
    #[cfg(verus_only)]
    proof! { assert(envelope@ =~= header(vault_id@) + seq![10u8]); }
    append_lines(&mut envelope, &to_hex(&body));
    Ok(envelope)
}

/// Reads the vault ID, which is empty for envelopes without one.
#[cfg_attr(verus_only, verus_spec(result =>
    ensures result@ == label(envelope@),
))]
pub fn vault_id(envelope: &[u8]) -> &[u8] {
    let (header, _) = split_once(envelope, b'\n');
    if !starts_with(header, &HEADER) {
        return header.split_at(0).0;
    }
    let (_, fields) = split_once(header.split_at(HEADER.len()).1, b';');
    let (_, rest) = split_once(fields, b';');
    split_once(rest, b';').0
}

/// Ansible reads only ASCII headers and separates their fields with semicolons.
#[cfg_attr(verus_only, verus_spec(result =>
    ensures result == can_label(vault_id@),
))]
fn is_vault_id(vault_id: &[u8]) -> bool {
    let mut index = 0;
    #[cfg_attr(verus_only, verus_spec(
        invariant
            index <= vault_id.len(),
            forall|i: int| 0 <= i < index ==> is_label_byte(#[trigger] vault_id@[i]),
        decreases vault_id.len() - index,
    ))]
    while index < vault_id.len() {
        if !matches!(vault_id[index], b' '..=b'~') || vault_id[index] == b';' {
            #[cfg(verus_only)]
            proof! { assert(!is_label_byte(vault_id@[index as int])); }
            return false;
        }
        index += 1;
    }
    true
}

#[cfg_attr(verus_only, verus_spec(result =>
    ensures
        result matches Ok(plaintext) ==> opened(password@, envelope@) == Some(plaintext@),
        result is Err ==> opened(password@, envelope@) is None,
))]
pub fn decrypt(password: &[u8], envelope: &[u8]) -> Result<Vec<u8>, Error> {
    let sealed = parse(envelope)?;
    let keys = Keys::derive(password, &sealed.salt);
    if !keys.is_authentic(&sealed.ciphertext, &sealed.code) {
        return Err(Error::NotAuthentic);
    }
    let mut plaintext = sealed.ciphertext;
    keys.apply_cipher(&mut plaintext);
    if remove_padding(&mut plaintext) {
        Ok(plaintext)
    } else {
        Err(Error::InvalidPadding)
    }
}

#[cfg_attr(verus_only, verus_spec(result =>
    ensures
        result matches Ok(parts) ==> parsed(envelope@)
            == Some((parts.salt@, parts.code@, parts.ciphertext@)),
        result is Err ==> parsed(envelope@) is None,
))]
fn parse(envelope: &[u8]) -> Result<Sealed, Error> {
    let (header, digits) = split_once(envelope, b'\n');
    if !starts_with(header, &HEADER) {
        return Err(Error::NotVaultData);
    }
    // A version comes first, and newer envelopes end with a vault ID.
    let (_, fields) = split_once(header.split_at(HEADER.len()).1, b';');
    let (cipher, _) = split_once(fields, b';');
    let cipher = without_whitespace(cipher);
    #[cfg(verus_only)]
    proof! { assert(cipher@.take(cipher@.len() as int) =~= cipher@); }
    if cipher.len() != CIPHER.len() || !starts_with(&cipher, &CIPHER) {
        return Err(Error::UnsupportedCipher);
    }

    let Some(body) = from_hex(&without_whitespace(digits)) else {
        return Err(Error::Damaged);
    };
    let (salt, rest) = split_once(&body, b'\n');
    let (code, ciphertext) = split_once(rest, b'\n');
    match (from_hex(salt), from_hex(code), from_hex(ciphertext)) {
        (Some(salt), Some(code), Some(ciphertext)) if code.len() == CODE_LENGTH => Ok(Sealed {
            salt,
            code,
            ciphertext,
        }),
        _ => Err(Error::Damaged),
    }
}

/// Applies PKCS #7 padding, which always adds at least one byte.
#[cfg_attr(verus_only, verus_spec(result =>
    ensures result@ == padded(plaintext@),
))]
fn pad(plaintext: &[u8]) -> Vec<u8> {
    let count = BLOCK_LENGTH - plaintext.len() % BLOCK_LENGTH;
    let mut result = Vec::new();
    append(&mut result, plaintext);
    let mut added = 0;
    #[cfg_attr(verus_only, verus_spec(
        invariant
            added <= count <= BLOCK_LENGTH,
            result@ =~= plaintext@ + Seq::new(added as nat, |i: int| count as u8),
        decreases count - added,
    ))]
    while added < count {
        result.push(count as u8);
        added += 1;
    }
    result
}

/// Returns `false` and keeps the content if the padding is invalid.
#[cfg_attr(verus_only, verus_spec(is_valid =>
    ensures
        is_valid ==> unpadded(old(content)@) == Some(final(content)@),
        !is_valid ==> unpadded(old(content)@) is None,
))]
fn remove_padding(content: &mut Vec<u8>) -> bool {
    let length = content.len();
    if length == 0 || !length.is_multiple_of(BLOCK_LENGTH) {
        return false;
    }
    let last = content[length - 1];
    let count = last as usize;
    if count == 0 || count > BLOCK_LENGTH {
        return false;
    }
    let mut index = length - count;
    #[cfg_attr(verus_only, verus_spec(
        invariant
            length == content.len(),
            content@ == old(content)@,
            count == last,
            last == content@.last(),
            0 < count <= length,
            length - count <= index <= length,
            forall|i: int| length - count <= i < index ==> content@[i] == last,
        decreases length - index,
    ))]
    while index < length {
        if content[index] != last {
            #[cfg(verus_only)]
            proof! { assert(old(content)@[index as int] != old(content)@.last()); }
            return false;
        }
        index += 1;
    }
    content.truncate(length - count);
    true
}

#[cfg_attr(verus_only, verus_spec(digits =>
    ensures digits@ == hex(bytes@),
))]
fn to_hex(bytes: &[u8]) -> Vec<u8> {
    let mut digits = Vec::new();
    let mut index = 0;
    #[cfg_attr(verus_only, verus_spec(
        invariant index <= bytes.len(), digits@ =~= hex(bytes@.take(index as int)),
        decreases bytes.len() - index,
    ))]
    while index < bytes.len() {
        digits.push(to_digit(bytes[index] / 16));
        digits.push(to_digit(bytes[index] % 16));
        index += 1;
    }
    #[cfg(verus_only)]
    proof! { assert(bytes@.take(index as int) =~= bytes@); }
    digits
}

#[cfg_attr(verus_only, verus_spec(digit =>
    requires value < 16,
    ensures digit == hex_digit(value as int),
))]
fn to_digit(value: u8) -> u8 {
    if value < 10 {
        b'0' + value
    } else {
        b'a' + (value - 10)
    }
}

#[cfg_attr(verus_only, verus_spec(result =>
    ensures
        result matches Some(bytes) ==> unhex(digits@) == Some(bytes@),
        result is None ==> unhex(digits@) is None,
))]
fn from_hex(digits: &[u8]) -> Option<Vec<u8>> {
    if !digits.len().is_multiple_of(2) {
        return None;
    }
    let mut bytes = Vec::new();
    let mut index = 0;
    #[cfg_attr(verus_only, verus_spec(
        invariant
            index <= digits.len(),
            index % 2 == 0,
            digits.len() % 2 == 0,
            bytes.len() == index / 2,
            forall|i: int| 0 <= i < index ==> #[trigger] digit_value(digits@[i]) is Some,
            forall|i: int| 0 <= i < index / 2 ==> #[trigger] bytes@[i] == unhex_byte(digits@, i),
        decreases digits.len() - index,
    ))]
    while index < digits.len() {
        let (Some(high), Some(low)) = (from_digit(digits[index]), from_digit(digits[index + 1]))
        else {
            return None;
        };
        bytes.push(high * 16 + low);
        index += 2;
    }
    #[cfg(verus_only)]
    proof! { assert(bytes@ =~= unhex(digits@).unwrap()); }
    Some(bytes)
}

#[cfg_attr(verus_only, verus_spec(value =>
    ensures
        value matches Some(value) ==> value < 16 && digit_value(digit) == Some(value as int),
        value is None ==> digit_value(digit) is None,
))]
fn from_digit(digit: u8) -> Option<u8> {
    match digit {
        b'0'..=b'9' => Some(digit - b'0'),
        b'a'..=b'f' => Some(digit - b'a' + 10),
        b'A'..=b'F' => Some(digit - b'A' + 10),
        _ => None,
    }
}

/// Splits around the first separator. Without one, the second part is empty.
#[cfg_attr(verus_only, verus_spec(parts =>
    ensures
        parts.0@ == before(content@, separator),
        parts.1@ == after(content@, separator),
))]
fn split_once(content: &[u8], separator: u8) -> (&[u8], &[u8]) {
    let mut index = 0;
    #[cfg_attr(verus_only, verus_spec(
        invariant
            index <= content.len(),
            forall|i: int| 0 <= i < index ==> content@[i] != separator,
        decreases content.len() - index,
    ))]
    while index < content.len() {
        if content[index] == separator {
            #[cfg(verus_only)]
            proof! { position_is_unique(content@, separator, index as int); }
            let (before, rest) = content.split_at(index);
            return (before, rest.split_at(1).1);
        }
        index += 1;
    }
    #[cfg(verus_only)]
    proof! { position_is_unique(content@, separator, index as int); }
    content.split_at(index)
}

#[cfg_attr(verus_only, verus_spec(result =>
    ensures result == (prefix@.len() <= content@.len()
        && content@.take(prefix@.len() as int) == prefix@),
))]
fn starts_with(content: &[u8], prefix: &[u8]) -> bool {
    if content.len() < prefix.len() {
        return false;
    }
    let mut index = 0;
    #[cfg_attr(verus_only, verus_spec(
        invariant
            index <= prefix.len() <= content.len(),
            forall|i: int| 0 <= i < index ==> content@[i] == prefix@[i],
        decreases prefix.len() - index,
    ))]
    while index < prefix.len() {
        if content[index] != prefix[index] {
            #[cfg(verus_only)]
            proof! { assert(content@.take(prefix@.len() as int)[index as int] != prefix@[index as int]); }
            return false;
        }
        index += 1;
    }
    #[cfg(verus_only)]
    proof! { assert(content@.take(prefix@.len() as int) =~= prefix@); }
    true
}

#[cfg_attr(verus_only, verus_spec(result =>
    ensures result@ == visible(content@),
))]
fn without_whitespace(content: &[u8]) -> Vec<u8> {
    let mut result = Vec::new();
    let mut index = 0;
    #[cfg_attr(verus_only, verus_spec(
        invariant index <= content.len(), result@ == visible(content@.take(index as int)),
        decreases content.len() - index,
    ))]
    while index < content.len() {
        let byte = content[index];
        #[cfg(verus_only)]
        proof! {
            assert(content@.take(index + 1).drop_last() =~= content@.take(index as int));
            reveal(Seq::filter);
        }
        if !matches!(byte, b' ' | b'\t'..=b'\r') {
            result.push(byte);
        }
        index += 1;
    }
    #[cfg(verus_only)]
    proof! { assert(content@.take(index as int) =~= content@); }
    result
}

#[cfg_attr(verus_only, verus_spec(
    ensures final(target)@ == old(target)@ + source@,
))]
fn append(target: &mut Vec<u8>, source: &[u8]) {
    target.extend_from_slice(source);
}

#[cfg_attr(verus_only, verus_spec(
    ensures final(target)@ == old(target)@ + wrapped(digits@),
))]
fn append_lines(target: &mut Vec<u8>, digits: &[u8]) {
    let mut rest = digits;
    #[cfg_attr(verus_only, verus_spec(
        invariant target@ + wrapped(rest@) =~= old(target)@ + wrapped(digits@),
        decreases rest.len(),
    ))]
    while rest.len() > LINE_LENGTH {
        let (line, remainder) = rest.split_at(LINE_LENGTH);
        append(target, line);
        target.push(b'\n');
        rest = remainder;
    }
    append(target, rest);
    target.push(b'\n');
}

/// What the proofs trust about `primitives.rs`.
#[cfg(verus_only)]
mod assumed {
    use vstd::prelude::*;

    verus! {

    #[verifier::external_body]
    pub struct Keys {
        _private: (),
    }

    pub uninterp spec fn derived(password: Seq<u8>, salt: Seq<u8>) -> Keys;

    pub uninterp spec fn keystream(keys: Keys, index: int) -> u8;

    pub uninterp spec fn code(keys: Keys, ciphertext: Seq<u8>) -> Seq<u8>;

    /// Counter mode combines each byte with a key stream that depends only on the keys.
    pub open spec fn ciphered(keys: Keys, content: Seq<u8>) -> Seq<u8> {
        Seq::new(content.len(), |i: int| content[i] ^ keystream(keys, i))
    }

    pub axiom fn code_has_fixed_length(keys: Keys, ciphertext: Seq<u8>)
        ensures code(keys, ciphertext).len() == 32;

    impl Keys {
        #[verifier::external_body]
        pub fn derive(password: &[u8], salt: &[u8]) -> (keys: Self)
            ensures keys == derived(password@, salt@),
        {
            unimplemented!()
        }

        #[verifier::external_body]
        pub fn apply_cipher(&self, content: &mut Vec<u8>)
            ensures final(content)@ == ciphered(*self, old(content)@),
        {
            unimplemented!()
        }

        #[verifier::external_body]
        pub fn authenticate(&self, ciphertext: &[u8]) -> (result: [u8; 32])
            ensures result@ == code(*self, ciphertext@),
        {
            unimplemented!()
        }

        #[verifier::external_body]
        pub fn is_authentic(&self, ciphertext: &[u8], expected: &[u8]) -> (result: bool)
            ensures result == (expected@ == code(*self, ciphertext@)),
        {
            unimplemented!()
        }
    }

    }
}

#[cfg(verus_only)]
verus! {

// --- The format ---

/// The envelope that `encrypt` returns.
pub closed spec fn sealed(
    password: Seq<u8>,
    plaintext: Seq<u8>,
    salt: Seq<u8>,
    vault_id: Seq<u8>,
) -> Seq<u8> {
    let keys = derived(password, salt);
    let ciphertext = ciphered(keys, padded(plaintext));
    header(vault_id) + seq![10u8] + wrapped(hex(body(salt, code(keys, ciphertext), ciphertext)))
}

/// The text that `decrypt` returns, or `None` if it returns an error.
pub closed spec fn opened(password: Seq<u8>, envelope: Seq<u8>) -> Option<Seq<u8>> {
    match parsed(envelope) {
        None => None,
        Some((salt, expected, ciphertext)) => {
            let keys = derived(password, salt);
            if expected == code(keys, ciphertext) {
                unpadded(ciphered(keys, ciphertext))
            } else {
                None
            }
        },
    }
}

/// The vault ID that `vault_id` returns.
pub closed spec fn label(envelope: Seq<u8>) -> Seq<u8> {
    let line = before(envelope, 10);
    if HEADER@.len() <= line.len() && line.take(HEADER@.len() as int) == HEADER@ {
        before(after(after(line.skip(HEADER@.len() as int), 59), 59), 59)
    } else {
        Seq::empty()
    }
}

/// Whether `encrypt` accepts a vault ID.
pub closed spec fn can_label(vault_id: Seq<u8>) -> bool {
    forall|i: int| 0 <= i < vault_id.len() ==> is_label_byte(#[trigger] vault_id[i])
}

spec fn is_label_byte(byte: u8) -> bool {
    32 <= byte <= 126 && byte != 59
}

spec fn header(vault_id: Seq<u8>) -> Seq<u8> {
    if vault_id.len() == 0 {
        HEADER@ + VERSION@ + CIPHER@
    } else {
        HEADER@ + LABELED_VERSION@ + CIPHER@ + seq![59u8] + vault_id
    }
}

spec fn body(salt: Seq<u8>, code: Seq<u8>, ciphertext: Seq<u8>) -> Seq<u8> {
    hex(salt) + seq![10u8] + hex(code) + seq![10u8] + hex(ciphertext)
}

/// The salt, the authentication code and the ciphertext.
spec fn parsed(envelope: Seq<u8>) -> Option<(Seq<u8>, Seq<u8>, Seq<u8>)> {
    let line = before(envelope, 10);
    let fields = after(line.skip(HEADER@.len() as int), 59);
    if HEADER@.len() <= line.len() && line.take(HEADER@.len() as int) == HEADER@
        && visible(before(fields, 59)) == CIPHER@ {
        match unhex(visible(after(envelope, 10))) {
            None => None,
            Some(body) => parsed_body(body),
        }
    } else {
        None
    }
}

spec fn parsed_body(body: Seq<u8>) -> Option<(Seq<u8>, Seq<u8>, Seq<u8>)> {
    let rest = after(body, 10);
    match (unhex(before(body, 10)), unhex(before(rest, 10)), unhex(after(rest, 10))) {
        (Some(salt), Some(code), Some(ciphertext)) if code.len() == CODE_LENGTH => Some(
            (salt, code, ciphertext),
        ),
        _ => None,
    }
}

spec fn padded(plaintext: Seq<u8>) -> Seq<u8> {
    let count = BLOCK_LENGTH - plaintext.len() % BLOCK_LENGTH as nat;
    plaintext + Seq::new(count as nat, |i: int| count as u8)
}

spec fn unpadded(content: Seq<u8>) -> Option<Seq<u8>> {
    let count = content.last() as int;
    let length = content.len() - count;
    if content.len() > 0 && content.len() % BLOCK_LENGTH as nat == 0 && 0 < count <= BLOCK_LENGTH
        && forall|i: int| length <= i < content.len() ==> content[i] == content.last() {
        Some(content.take(length))
    } else {
        None
    }
}

spec fn hex(bytes: Seq<u8>) -> Seq<u8> {
    Seq::new(
        2 * bytes.len(),
        |i: int| hex_digit(if i % 2 == 0 { bytes[i / 2] / 16 } else { bytes[i / 2] % 16 } as int),
    )
}

spec fn hex_digit(value: int) -> u8 {
    (if value < 10 { 48 + value } else { 87 + value }) as u8
}

spec fn unhex(digits: Seq<u8>) -> Option<Seq<u8>> {
    if digits.len() % 2 == 0 && forall|i: int|
        0 <= i < digits.len() ==> #[trigger] digit_value(digits[i]) is Some {
        Some(Seq::new(digits.len() / 2, |i: int| unhex_byte(digits, i)))
    } else {
        None
    }
}

spec fn unhex_byte(digits: Seq<u8>, index: int) -> u8 {
    (16 * digit_value(digits[2 * index]).unwrap() + digit_value(
        digits[2 * index + 1],
    ).unwrap()) as u8
}

spec fn digit_value(digit: u8) -> Option<int> {
    if 48 <= digit <= 57 {
        Some(digit - 48)
    } else if 97 <= digit <= 102 {
        Some(digit - 87)
    } else if 65 <= digit <= 70 {
        Some(digit - 55)
    } else {
        None
    }
}

spec fn wrapped(digits: Seq<u8>) -> Seq<u8>
    decreases digits.len(),
{
    if digits.len() <= LINE_LENGTH {
        digits + seq![10u8]
    } else {
        digits.take(LINE_LENGTH as int) + seq![10u8] + wrapped(digits.skip(LINE_LENGTH as int))
    }
}

spec fn visible(content: Seq<u8>) -> Seq<u8> {
    content.filter(|byte: u8| !is_whitespace(byte))
}

spec fn is_whitespace(byte: u8) -> bool {
    byte == 32 || 9 <= byte <= 13
}

/// The index of the first separator, or the length without one.
spec fn position(content: Seq<u8>, separator: u8) -> int
    decreases content.len(),
{
    if content.len() == 0 || content[0] == separator {
        0
    } else {
        1 + position(content.skip(1), separator)
    }
}

spec fn before(content: Seq<u8>, separator: u8) -> Seq<u8> {
    content.take(position(content, separator))
}

spec fn after(content: Seq<u8>, separator: u8) -> Seq<u8> {
    let index = position(content, separator);
    if index < content.len() {
        content.skip(index + 1)
    } else {
        Seq::empty()
    }
}

// --- The guarantees ---

proof fn decrypting_returns_the_original_text(
    password: Seq<u8>,
    plaintext: Seq<u8>,
    salt: Seq<u8>,
    vault_id: Seq<u8>,
)
    requires
        can_label(vault_id),
    ensures
        opened(password, sealed(password, plaintext, salt, vault_id)) == Some(plaintext),
{
    let keys = derived(password, salt);
    let content = padded(plaintext);
    let ciphertext = ciphered(keys, content);
    code_has_fixed_length(keys, ciphertext);
    parsing_returns_the_sealed_parts(salt, code(keys, ciphertext), ciphertext, vault_id);
    assert forall|i: int| 0 <= i < content.len() implies ciphered(keys, ciphertext)[i]
        == content[i] by {
        let (byte, mask) = (content[i], keystream(keys, i));
        assert((byte ^ mask) ^ mask == byte) by (bit_vector);
    }
    assert(ciphered(keys, ciphertext) =~= content);
    assert(content.take(plaintext.len() as int) =~= plaintext);
}

proof fn decrypted_text_is_authentic(password: Seq<u8>, envelope: Seq<u8>)
    requires
        opened(password, envelope) is Some,
    ensures
        parsed(envelope) matches Some((salt, expected, ciphertext)) && expected == code(
            derived(password, salt),
            ciphertext,
        ),
{
}

proof fn the_vault_id_survives(
    password: Seq<u8>,
    plaintext: Seq<u8>,
    salt: Seq<u8>,
    vault_id: Seq<u8>,
)
    requires
        can_label(vault_id),
    ensures
        label(sealed(password, plaintext, salt, vault_id)) == vault_id,
{
    let keys = derived(password, salt);
    let ciphertext = ciphered(keys, padded(plaintext));
    let lines = wrapped(hex(body(salt, code(keys, ciphertext), ciphertext)));
    header_names_the_cipher_and_vault_id(vault_id);
    splits_at(header(vault_id), lines, 10);
}

// --- Supporting proofs ---

proof fn parsing_returns_the_sealed_parts(
    salt: Seq<u8>,
    code: Seq<u8>,
    ciphertext: Seq<u8>,
    vault_id: Seq<u8>,
)
    requires
        code.len() == CODE_LENGTH,
        can_label(vault_id),
    ensures
        parsed(header(vault_id) + seq![10u8] + wrapped(hex(body(salt, code, ciphertext)))) == Some(
            (salt, code, ciphertext),
        ),
{
    let content = body(salt, code, ciphertext);
    let lines = wrapped(hex(content));
    header_names_the_cipher_and_vault_id(vault_id);
    splits_at(header(vault_id), lines, 10);
    hex_has_only_digits(content);
    wrapping_only_adds_whitespace(hex(content));
    unhex_reverses_hex(content);

    let rest = hex(code) + seq![10u8] + hex(ciphertext);
    hex_has_only_digits(salt);
    hex_has_only_digits(code);
    assert(content =~= hex(salt) + seq![10u8] + rest);
    splits_at(hex(salt), rest, 10);
    splits_at(hex(code), hex(ciphertext), 10);
    unhex_reverses_hex(salt);
    unhex_reverses_hex(code);
    unhex_reverses_hex(ciphertext);
}

proof fn header_names_the_cipher_and_vault_id(vault_id: Seq<u8>)
    requires
        can_label(vault_id),
    ensures
        forall|i: int| 0 <= i < header(vault_id).len() ==> header(vault_id)[i] != 10,
        header(vault_id).take(HEADER@.len() as int) == HEADER@,
        ({
            let fields = after(header(vault_id).skip(HEADER@.len() as int), 59);
            visible(before(fields, 59)) == CIPHER@ && before(after(fields, 59), 59) == vault_id
        }),
{
    let line = header(vault_id);
    let version = if vault_id.len() == 0 {
        seq![49u8, 46u8, 49u8]
    } else {
        seq![49u8, 46u8, 50u8]
    };
    let fields = if vault_id.len() == 0 {
        CIPHER@
    } else {
        CIPHER@ + seq![59u8] + vault_id
    };
    assert(line.take(HEADER@.len() as int) =~= HEADER@);
    assert(line.skip(HEADER@.len() as int) =~= version + seq![59u8] + fields);
    splits_at(version, fields, 59);
    visible_content_stays(CIPHER@);
    if vault_id.len() == 0 {
        position_is_unique(CIPHER@, 59, CIPHER@.len() as int);
        assert(CIPHER@.take(CIPHER@.len() as int) =~= CIPHER@);
        assert(before(Seq::<u8>::empty(), 59) =~= vault_id);
    } else {
        splits_at(CIPHER@, vault_id, 59);
        position_is_unique(vault_id, 59, vault_id.len() as int);
        assert(vault_id.take(vault_id.len() as int) =~= vault_id);
    }
}

proof fn position_is_unique(content: Seq<u8>, separator: u8, index: int)
    requires
        0 <= index <= content.len(),
        forall|i: int| 0 <= i < index ==> content[i] != separator,
        index < content.len() ==> content[index] == separator,
    ensures
        position(content, separator) == index,
    decreases content.len(),
{
    if index > 0 {
        position_is_unique(content.skip(1), separator, index - 1);
    }
}

proof fn splits_at(first: Seq<u8>, second: Seq<u8>, separator: u8)
    requires
        forall|i: int| 0 <= i < first.len() ==> first[i] != separator,
    ensures
        before(first + seq![separator] + second, separator) == first,
        after(first + seq![separator] + second, separator) == second,
{
    let content = first + seq![separator] + second;
    position_is_unique(content, separator, first.len() as int);
    assert(content.take(first.len() as int) =~= first);
    assert(content.skip(first.len() as int + 1) =~= second);
}

proof fn hex_has_only_digits(bytes: Seq<u8>)
    ensures
        forall|i: int|
            0 <= i < hex(bytes).len() ==> hex(bytes)[i] != 10 && !is_whitespace(hex(bytes)[i]),
{
}

proof fn unhex_reverses_hex(bytes: Seq<u8>)
    ensures
        unhex(hex(bytes)) == Some(bytes),
{
    let digits = hex(bytes);
    assert forall|i: int| 0 <= i < bytes.len() implies unhex_byte(digits, i) == bytes[i] by {
        assert((2 * i) / 2 == i && (2 * i + 1) / 2 == i);
    }
    assert(unhex(digits).unwrap() =~= bytes);
}

proof fn visible_content_stays(content: Seq<u8>)
    requires
        forall|i: int| 0 <= i < content.len() ==> !is_whitespace(content[i]),
    ensures
        visible(content) == content,
    decreases content.len(),
{
    reveal(Seq::filter);
    if content.len() > 0 {
        visible_content_stays(content.drop_last());
        assert(content.drop_last().push(content.last()) =~= content);
    }
}

proof fn wrapping_only_adds_whitespace(digits: Seq<u8>)
    requires
        forall|i: int| 0 <= i < digits.len() ==> !is_whitespace(digits[i]),
    ensures
        visible(wrapped(digits)) == digits,
    decreases digits.len(),
{
    let filter = |byte: u8| !is_whitespace(byte);
    assert(visible(seq![10u8]) =~= Seq::<u8>::empty()) by {
        reveal(Seq::filter);
        assert(seq![10u8].drop_last() =~= Seq::<u8>::empty());
    }
    if digits.len() <= LINE_LENGTH {
        visible_content_stays(digits);
        Seq::filter_distributes_over_add(digits, seq![10u8], filter);
        assert(digits + Seq::<u8>::empty() =~= digits);
    } else {
        let line = digits.take(LINE_LENGTH as int);
        let rest = digits.skip(LINE_LENGTH as int);
        assert(line + rest =~= digits);
        visible_content_stays(line);
        wrapping_only_adds_whitespace(rest);
        Seq::filter_distributes_over_add(line, seq![10u8], filter);
        Seq::filter_distributes_over_add(line + seq![10u8], wrapped(rest), filter);
        assert(line + Seq::<u8>::empty() =~= line);
    }
}

} // verus!
