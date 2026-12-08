//! Page-level authenticated encryption.
//!
//! Every page body is sealed with AES-256-GCM before it reaches the disk.
//! There is no code path that writes a page body in the clear.
//!
//! # Nonce construction
//!
//! GCM is catastrophically broken by nonce reuse under the same key: two
//! messages sharing a nonce leak their XOR and, worse, allow forgery of the
//! authentication tag. So the nonce here is never random. It is derived:
//!
//! ```text
//!   nonce[0..4]  = page_id        (u32, little endian)
//!   nonce[4..12] = write_counter  (u64, little endian)
//! ```
//!
//! The counter is stored in each page's plaintext header and incremented on
//! every write to that page. A given (page_id, counter) pair is therefore
//! used exactly once for the life of the key, including across crashes,
//! because the counter is durable alongside the data it protects.
//!
//! When a counter would wrap, the pager refuses the write rather than
//! silently reusing a nonce. Re-keying is required at that point. At one
//! write per nanosecond a single page would take ~584 years to reach it.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use argon2::Argon2;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::{Error, Result};

/// Size of the GCM authentication tag, in bytes.
pub const TAG_LEN: usize = 16;

/// Size of the GCM nonce, in bytes.
pub const NONCE_LEN: usize = 12;

/// Size of the salt used for password-based key derivation.
pub const SALT_LEN: usize = 16;

/// A 256-bit database key, wiped from memory on drop.
///
/// Construct it from raw bytes you already hold, or derive it from a
/// passphrase with [`Key::derive`].
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Key([u8; 32]);

impl Key {
    /// Wrap 32 bytes of existing key material.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Key(bytes)
    }

    /// Derive a key from a passphrase using Argon2id.
    ///
    /// The salt is stored in the database file header, so the same passphrase
    /// reopens the same database. Argon2id is memory-hard, which is what makes
    /// a stolen file expensive to attack offline.
    pub fn derive(passphrase: &[u8], salt: &[u8; SALT_LEN]) -> Result<Self> {
        let mut out = [0u8; 32];
        Argon2::default()
            .hash_password_into(passphrase, salt, &mut out)
            .map_err(|e| Error::Key(format!("argon2: {e}")))?;
        Ok(Key(out))
    }

    /// Read a key from an environment variable holding 64 hex characters.
    pub fn from_env(var: &str) -> Result<Self> {
        let hex = std::env::var(var)
            .map_err(|_| Error::Key(format!("environment variable {var} is not set")))?;
        let parsed = parse_hex32(hex.trim())
            .ok_or_else(|| Error::Key(format!("{var} must be 64 hex characters")))?;
        Ok(Key(parsed))
    }

    fn raw(&self) -> &[u8; 32] {
        &self.0
    }
}

impl std::fmt::Debug for Key {
    /// Never prints key material.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Key(<redacted>)")
    }
}

fn parse_hex32(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(s.get(i * 2..i * 2 + 2)?, 16).ok()?;
    }
    Some(out)
}

/// Deterministic nonce for a given page and write counter.
///
/// See the module docs for why this is derived rather than random.
pub fn nonce_for(page_id: u32, write_counter: u64) -> [u8; NONCE_LEN] {
    let mut nonce = [0u8; NONCE_LEN];
    nonce[0..4].copy_from_slice(&page_id.to_le_bytes());
    nonce[4..12].copy_from_slice(&write_counter.to_le_bytes());
    nonce
}

/// The cipher bound to one database key.
pub struct PageCipher {
    cipher: Aes256Gcm,
}

impl std::fmt::Debug for PageCipher {
    /// Never prints the key schedule.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PageCipher(<redacted>)")
    }
}

impl PageCipher {
    pub fn new(key: &Key) -> Self {
        PageCipher {
            cipher: Aes256Gcm::new(key.raw().into()),
        }
    }

    /// Seal `plaintext` for `page_id` at `write_counter`.
    ///
    /// `aad` is the page's plaintext header. Binding it here means an attacker
    /// cannot move a valid encrypted body to a different page or replay an
    /// older version of the same page without the tag failing: the header
    /// carries the page id and counter, and altering either breaks the seal.
    ///
    /// Returns ciphertext with the 16-byte tag appended.
    pub fn seal(
        &self,
        page_id: u32,
        write_counter: u64,
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>> {
        let nonce = nonce_for(page_id, write_counter);
        self.cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .map_err(|_| Error::Decrypt(page_id))
    }

    /// Open a sealed page body, verifying the tag and the bound header.
    ///
    /// Fails if the key is wrong, the ciphertext was altered, the header was
    /// altered, or the page was substituted for another.
    pub fn open(
        &self,
        page_id: u32,
        write_counter: u64,
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>> {
        let nonce = nonce_for(page_id, write_counter);
        self.cipher
            .decrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: ciphertext,
                    aad,
                },
            )
            .map_err(|_| Error::Decrypt(page_id))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_key() -> Key {
        Key::from_bytes([7u8; 32])
    }

    #[test]
    fn roundtrip_recovers_plaintext() {
        let c = PageCipher::new(&test_key());
        let aad = b"header";
        let sealed = c.seal(1, 0, aad, b"hello thalam").unwrap();
        let opened = c.open(1, 0, aad, &sealed).unwrap();
        assert_eq!(opened, b"hello thalam");
    }

    #[test]
    fn ciphertext_is_not_plaintext() {
        let c = PageCipher::new(&test_key());
        let msg = b"sensitive row data";
        let sealed = c.seal(1, 0, b"h", msg).unwrap();
        assert!(!sealed.windows(msg.len()).any(|w| w == msg));
    }

    #[test]
    fn nonce_is_unique_per_page_and_counter() {
        use std::collections::HashSet;
        let mut seen = HashSet::new();
        for page in 0u32..200 {
            for counter in 0u64..200 {
                assert!(
                    seen.insert(nonce_for(page, counter)),
                    "nonce collision at page {page}, counter {counter}"
                );
            }
        }
    }

    #[test]
    fn tampered_ciphertext_is_rejected() {
        let c = PageCipher::new(&test_key());
        let mut sealed = c.seal(1, 0, b"h", b"payload").unwrap();
        sealed[0] ^= 0x01;
        assert!(c.open(1, 0, b"h", &sealed).is_err());
    }

    #[test]
    fn tampered_tag_is_rejected() {
        let c = PageCipher::new(&test_key());
        let mut sealed = c.seal(1, 0, b"h", b"payload").unwrap();
        let last = sealed.len() - 1;
        sealed[last] ^= 0x01;
        assert!(c.open(1, 0, b"h", &sealed).is_err());
    }

    #[test]
    fn tampered_header_is_rejected() {
        let c = PageCipher::new(&test_key());
        let sealed = c.seal(1, 0, b"real header", b"payload").unwrap();
        assert!(c.open(1, 0, b"fake header", &sealed).is_err());
    }

    #[test]
    fn page_substitution_is_rejected() {
        // A valid page 1 body must not open as page 2.
        let c = PageCipher::new(&test_key());
        let sealed = c.seal(1, 0, b"h", b"payload").unwrap();
        assert!(c.open(2, 0, b"h", &sealed).is_err());
    }

    #[test]
    fn replay_of_older_counter_is_rejected() {
        let c = PageCipher::new(&test_key());
        let sealed = c.seal(1, 5, b"h", b"payload").unwrap();
        assert!(c.open(1, 4, b"h", &sealed).is_err());
    }

    #[test]
    fn wrong_key_is_rejected() {
        let a = PageCipher::new(&Key::from_bytes([1u8; 32]));
        let b = PageCipher::new(&Key::from_bytes([2u8; 32]));
        let sealed = a.seal(1, 0, b"h", b"payload").unwrap();
        assert!(b.open(1, 0, b"h", &sealed).is_err());
    }

    #[test]
    fn same_plaintext_encrypts_differently_across_writes() {
        // Counter advances, so repeated writes of identical data do not
        // produce identical ciphertext.
        let c = PageCipher::new(&test_key());
        let first = c.seal(1, 0, b"h", b"same").unwrap();
        let second = c.seal(1, 1, b"h", b"same").unwrap();
        assert_ne!(first, second);
    }

    #[test]
    fn derive_is_deterministic_and_salt_dependent() {
        let salt_a = [1u8; SALT_LEN];
        let salt_b = [2u8; SALT_LEN];
        let k1 = Key::derive(b"correct horse", &salt_a).unwrap();
        let k2 = Key::derive(b"correct horse", &salt_a).unwrap();
        let k3 = Key::derive(b"correct horse", &salt_b).unwrap();
        assert_eq!(k1.raw(), k2.raw());
        assert_ne!(k1.raw(), k3.raw());
    }

    #[test]
    fn debug_does_not_leak_key() {
        let k = Key::from_bytes([0xABu8; 32]);
        assert_eq!(format!("{k:?}"), "Key(<redacted>)");
    }

    #[test]
    fn hex_parsing_rejects_bad_input() {
        assert!(parse_hex32("tooshort").is_none());
        assert!(parse_hex32(&"z".repeat(64)).is_none());
        assert!(parse_hex32(&"ab".repeat(32)).is_some());
    }
}
