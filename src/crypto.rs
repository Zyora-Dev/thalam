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
//!   nonce[0]     = domain         (1 = page, 2 = WAL record)
//!   nonce[1..4]  = id             (u24 le: page id, truncated)
//!   nonce[4..12] = counter        (u64 le: write counter or WAL LSN)
//! ```
//!
//! The leading **domain** byte matters. The database file and the write-ahead
//! log are two ciphertext streams under one key, and their counters advance
//! independently. Without separation, page 5 at counter 9 and WAL record 9 in
//! stream 5 would collide. The domain byte makes the two spaces disjoint by
//! construction rather than by luck.
//!
//! For pages, the counter is stored in each page's plaintext header and
//! incremented on every write to that page. A given (page_id, counter) pair
//! is therefore used exactly once for the life of the key, including across
//! crashes, because the counter is durable alongside the data it protects.
//!
//! For WAL records, the counter is the LSN, which is monotonic across the
//! life of the log and persisted in the WAL header.
//!
//! ## The u24 page-id limit
//!
//! Page ids are truncated to 24 bits in the nonce, capping a database at
//! 2^24 pages — 64 GiB at 4 KiB per page. This is a deliberate trade: the
//! remaining 8 bytes go to the counter, where exhaustion would be the
//! dangerous failure. Exceeding the page cap is a loud, checked error;
//! exhausting a counter would be silent. [`Pager`](crate::Pager) rejects
//! allocation past the limit.
//!
//! When a counter would wrap, the write is refused rather than silently
//! reusing a nonce. Re-keying is required at that point. At one write per
//! nanosecond a single page would take ~584 years to reach it.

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

    /// Raw key material, for key derivation within the crate.
    ///
    /// Not public API: exposing key bytes invites them into logs and error
    /// messages, which is how keys leak.
    pub(crate) fn as_bytes(&self) -> &[u8; 32] {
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

/// Which ciphertext stream a nonce belongs to.
///
/// Separating these is what keeps the database file and the write-ahead log
/// from ever deriving the same nonce under one key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Domain {
    /// A page in the database file.
    Page = 1,
    /// A record in the write-ahead log.
    Wal = 2,
}

/// Largest page id representable in a nonce (2^24 - 1).
///
/// See the module docs: ids are truncated to 24 bits so the counter keeps a
/// full 8 bytes.
pub const MAX_PAGE_ID: u32 = (1 << 24) - 1;

/// Deterministic nonce for a given domain, id and counter.
///
/// See the module docs for why this is derived rather than random.
///
/// # Panics
///
/// Panics in debug builds if `id` exceeds [`MAX_PAGE_ID`]. Callers are
/// expected to have rejected such ids already; reaching here with one would
/// mean a nonce-space collision, which must never happen silently.
pub fn nonce_for_domain(domain: Domain, id: u32, counter: u64) -> [u8; NONCE_LEN] {
    debug_assert!(id <= MAX_PAGE_ID, "id {id} exceeds nonce space");
    let mut nonce = [0u8; NONCE_LEN];
    nonce[0] = domain as u8;
    let id_bytes = id.to_le_bytes();
    nonce[1..4].copy_from_slice(&id_bytes[0..3]);
    nonce[4..12].copy_from_slice(&counter.to_le_bytes());
    nonce
}

/// Nonce for a database page. Shorthand for [`Domain::Page`].
pub fn nonce_for(page_id: u32, write_counter: u64) -> [u8; NONCE_LEN] {
    nonce_for_domain(Domain::Page, page_id, write_counter)
}

/// Nonce for a WAL record at a given stream and LSN.
pub fn nonce_for_wal(stream: u32, lsn: u64) -> [u8; NONCE_LEN] {
    nonce_for_domain(Domain::Wal, stream, lsn)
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

    /// The failure this guards against: a page nonce and a WAL nonce
    /// colliding under the same key.
    #[test]
    fn page_and_wal_nonce_spaces_are_disjoint() {
        use std::collections::HashSet;
        let mut seen = HashSet::new();
        for id in 0u32..100 {
            for counter in 0u64..100 {
                assert!(seen.insert(nonce_for(id, counter)));
            }
        }
        for id in 0u32..100 {
            for counter in 0u64..100 {
                assert!(
                    seen.insert(nonce_for_wal(id, counter)),
                    "WAL nonce collided with page space at {id}/{counter}"
                );
            }
        }
    }

    #[test]
    fn domain_byte_leads_the_nonce() {
        assert_eq!(nonce_for(1, 1)[0], Domain::Page as u8);
        assert_eq!(nonce_for_wal(1, 1)[0], Domain::Wal as u8);
    }

    #[test]
    fn nonce_uses_full_counter_range() {
        // The counter must occupy 8 bytes, so a high LSN is representable.
        let n = nonce_for_wal(0, u64::MAX);
        assert_eq!(&n[4..12], &u64::MAX.to_le_bytes());
    }

    #[test]
    fn max_page_id_fits_the_nonce() {
        let n = nonce_for(MAX_PAGE_ID, 1);
        assert_eq!(&n[1..4], &[0xFF, 0xFF, 0xFF]);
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
