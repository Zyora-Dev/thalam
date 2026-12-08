//! Independent scope keys.
//!
//! The weakness this removes: when every scope key is *derived* from one
//! master key, that master opens the whole database. One leaked credential —
//! from a config file, an environment variable, a core dump — exposes every
//! tenant at once.
//!
//! Here each scope instead gets a **randomly generated key of its own**,
//! stored only in wrapped form:
//!
//! ```text
//!   scope "tenant_a"  →  random DEK_a  →  wrapped under tenant A's secret
//!   scope "tenant_b"  →  random DEK_b  →  wrapped under tenant B's secret
//! ```
//!
//! `DEK_b` is not computable from `DEK_a`, from tenant A's secret, or from
//! anything else in the file. Compromising tenant A yields tenant A's data
//! and nothing else — not because access was denied, but because the key
//! never existed anywhere the attacker could reach.
//!
//! This is envelope encryption, the pattern cloud platforms use with a KMS,
//! implemented inside the engine so an embedded database can hold many
//! independently-keyed tenants in one file.
//!
//! # What is stored
//!
//! A keyring entry holds the scope id, a per-entry salt, and the DEK sealed
//! under a key derived from that scope's own secret. There is no plaintext
//! key anywhere on disk, and no entry can unwrap another.
//!
//! ```text
//!   offset  size  field
//!        0     8  scope_id         which scope this entry is for
//!        8    16  kdf_salt         Argon2id salt for this scope's secret
//!       24    12  nonce            random, for the wrapping AEAD
//!       36    48  wrapped_dek      32-byte DEK || 16-byte GCM tag
//!       84     1  capability_hint  advisory only; see below
//!       85     1  kdf_cost         Argon2id parameters used
//!       86     2  reserved
//!       88     4  sql_root         this scope's catalog tree
//! ```
//!
//! Entry size is fixed at 88 bytes, so a 4 KiB keyring page holds 45 scopes
//! and pages chain for more.
//!
//! # What this does not protect
//!
//! - **A live process.** While tenant A's data is in use, `DEK_a` is in
//!   memory. An attacker inside that process has it. Independent keys bound
//!   the blast radius to one scope; they do not create one where the data
//!   must be plaintext to be used.
//! - **The capability hint.** It records what a key was created for, and
//!   nothing enforces it cryptographically — read-only remains an API-level
//!   restriction, as it must be, since AES-GCM has no decrypt-only mode.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use argon2::Argon2;
use rand::RngCore;
use zeroize::Zeroize;

use crate::crypto::{Key, NONCE_LEN, SALT_LEN, TAG_LEN};
use crate::error::{Error, Result};
use crate::scope::{Capability, SCOPE_ID_LEN};

/// Domain separator for the key-wrapping key.
const WRAP_INFO: &[u8] = b"thalam-keywrap-v1";

/// How hard a wrapping key is to derive.
///
/// Argon2id is memory-hard on purpose: it is what makes a stolen file
/// expensive to attack offline. That same cost applies to every legitimate
/// unwrap, so it is a real trade rather than a free win.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum KdfCost {
    /// Argon2id defaults: 19 MiB, 2 passes. Roughly 50 ms per derivation on
    /// current hardware. The right choice for anything holding real data.
    #[default]
    Standard,
    /// 8 KiB, 1 pass. **Not secure** — a weak passphrase falls to a trivial
    /// offline search. Exists so test suites that unwrap thousands of keys
    /// can finish, and so benchmarks are not dominated by the KDF.
    Fast,
}

impl KdfCost {
    fn params(self) -> Result<argon2::Params> {
        let (m_cost, t_cost, p_cost) = match self {
            KdfCost::Standard => (19 * 1024, 2, 1),
            KdfCost::Fast => (8, 1, 1),
        };
        argon2::Params::new(m_cost, t_cost, p_cost, Some(32))
            .map_err(|e| Error::Key(format!("argon2 params: {e}")))
    }

    fn argon2(self) -> Result<Argon2<'static>> {
        Ok(Argon2::new(
            argon2::Algorithm::Argon2id,
            argon2::Version::V0x13,
            self.params()?,
        ))
    }

    fn tag(self) -> u8 {
        match self {
            KdfCost::Standard => 1,
            KdfCost::Fast => 2,
        }
    }

    fn from_tag(b: u8) -> Result<KdfCost> {
        match b {
            1 => Ok(KdfCost::Standard),
            2 => Ok(KdfCost::Fast),
            n => Err(Error::Corrupt(format!("unknown kdf cost {n}"))),
        }
    }
}

/// Bytes one keyring entry occupies.
pub const ENTRY_SIZE: usize = 92;

/// Length of a wrapped DEK: the key plus its GCM tag.
const WRAPPED_LEN: usize = 32 + TAG_LEN;

/// One scope's wrapped data encryption key.
#[derive(Clone)]
pub struct KeyringEntry {
    pub scope_id: [u8; SCOPE_ID_LEN],
    pub kdf_salt: [u8; SALT_LEN],
    pub nonce: [u8; NONCE_LEN],
    pub wrapped_dek: [u8; WRAPPED_LEN],
    pub capability_hint: Capability,
    /// KDF cost this entry was wrapped with, so it can be unwrapped later.
    pub kdf_cost: KdfCost,
    /// Root page of this scope's SQL catalog, or 0 if it has none.
    ///
    /// Each scope needs its own catalog: the file header's root is sealed
    /// under the root scope's key, so a tenant handle cannot decrypt it.
    pub sql_root: u32,
}

impl std::fmt::Debug for KeyringEntry {
    /// Prints identity only; the wrapped key never appears.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyringEntry")
            .field("scope_id", &hex(&self.scope_id))
            .field("capability_hint", &self.capability_hint)
            .finish_non_exhaustive()
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Derive the key that wraps a DEK, from a scope's own secret.
///
/// Argon2id, so a stolen file costs an attacker memory and time per guess
/// rather than a cheap hash comparison. The salt is per entry: two tenants
/// choosing the same passphrase still produce different wrapping keys.
fn wrapping_key(secret: &[u8], kdf_salt: &[u8; SALT_LEN], cost: KdfCost) -> Result<[u8; 32]> {
    let mut salted = Vec::with_capacity(WRAP_INFO.len() + SALT_LEN);
    salted.extend_from_slice(WRAP_INFO);
    salted.extend_from_slice(kdf_salt);

    let mut out = [0u8; 32];
    cost.argon2()?
        .hash_password_into(secret, &salted, &mut out)
        .map_err(|e| Error::Key(format!("argon2: {e}")))?;
    Ok(out)
}

impl KeyringEntry {
    /// Generate a fresh random DEK for a scope and wrap it under `secret`.
    ///
    /// The DEK comes from the OS random source and is never derived from the
    /// secret, so learning one scope's secret reveals nothing about any
    /// other scope's key.
    pub fn create(
        scope_id: [u8; SCOPE_ID_LEN],
        secret: &[u8],
        capability: Capability,
    ) -> Result<(KeyringEntry, Key)> {
        Self::create_with_cost(scope_id, secret, capability, KdfCost::Standard)
    }

    /// As [`KeyringEntry::create`], with an explicit KDF cost.
    ///
    /// Only pass [`KdfCost::Fast`] in tests and benchmarks.
    pub fn create_with_cost(
        scope_id: [u8; SCOPE_ID_LEN],
        secret: &[u8],
        capability: Capability,
        kdf_cost: KdfCost,
    ) -> Result<(KeyringEntry, Key)> {
        let mut rng = rand::thread_rng();

        let mut dek = [0u8; 32];
        rng.fill_bytes(&mut dek);
        let mut kdf_salt = [0u8; SALT_LEN];
        rng.fill_bytes(&mut kdf_salt);
        let mut nonce = [0u8; NONCE_LEN];
        rng.fill_bytes(&mut nonce);

        let mut wrap = wrapping_key(secret, &kdf_salt, kdf_cost)?;
        let cipher = Aes256Gcm::new((&wrap).into());

        // The scope id is associated data: an entry cannot be moved to
        // another scope's slot without the unwrap failing.
        let sealed = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &dek,
                    aad: &scope_id,
                },
            )
            .map_err(|_| Error::Key("failed to wrap scope key".into()))?;
        wrap.zeroize();

        if sealed.len() != WRAPPED_LEN {
            return Err(Error::Key("unexpected wrapped key length".into()));
        }
        let mut wrapped_dek = [0u8; WRAPPED_LEN];
        wrapped_dek.copy_from_slice(&sealed);

        let key = Key::from_bytes(dek);
        dek.zeroize();

        Ok((
            KeyringEntry {
                scope_id,
                kdf_salt,
                nonce,
                wrapped_dek,
                capability_hint: capability,
                kdf_cost,
                sql_root: 0,
            },
            key,
        ))
    }

    /// Unwrap this entry's DEK using the scope's secret.
    ///
    /// Fails if the secret is wrong, the entry was altered, or the entry was
    /// moved to a different scope's slot.
    pub fn unwrap_dek(&self, secret: &[u8]) -> Result<Key> {
        let mut wrap = wrapping_key(secret, &self.kdf_salt, self.kdf_cost)?;
        let cipher = Aes256Gcm::new((&wrap).into());
        let opened = cipher
            .decrypt(
                Nonce::from_slice(&self.nonce),
                Payload {
                    msg: &self.wrapped_dek,
                    aad: &self.scope_id,
                },
            )
            .map_err(|_| Error::WrongScopeSecret(hex(&self.scope_id)));
        wrap.zeroize();

        let mut dek = opened?;
        if dek.len() != 32 {
            dek.zeroize();
            return Err(Error::Key("unwrapped key has wrong length".into()));
        }
        let mut raw = [0u8; 32];
        raw.copy_from_slice(&dek);
        dek.zeroize();
        let key = Key::from_bytes(raw);
        raw.zeroize();
        Ok(key)
    }

    /// Re-wrap the same DEK under a new secret.
    ///
    /// Rotating a scope's secret rewrites one 88-byte entry; the DEK is
    /// unchanged, so none of that scope's pages need re-encrypting, and no
    /// other scope is touched.
    pub fn rewrap(&self, old_secret: &[u8], new_secret: &[u8]) -> Result<KeyringEntry> {
        let dek = self.unwrap_dek(old_secret)?;

        let mut rng = rand::thread_rng();
        let mut kdf_salt = [0u8; SALT_LEN];
        rng.fill_bytes(&mut kdf_salt);
        let mut nonce = [0u8; NONCE_LEN];
        rng.fill_bytes(&mut nonce);

        let mut wrap = wrapping_key(new_secret, &kdf_salt, self.kdf_cost)?;
        let cipher = Aes256Gcm::new((&wrap).into());
        let sealed = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: dek.as_bytes(),
                    aad: &self.scope_id,
                },
            )
            .map_err(|_| Error::Key("failed to rewrap scope key".into()))?;
        wrap.zeroize();

        let mut wrapped_dek = [0u8; WRAPPED_LEN];
        wrapped_dek.copy_from_slice(&sealed);

        Ok(KeyringEntry {
            scope_id: self.scope_id,
            kdf_salt,
            nonce,
            wrapped_dek,
            capability_hint: self.capability_hint,
            kdf_cost: self.kdf_cost,
            sql_root: self.sql_root,
        })
    }

    /// Serialize into exactly [`ENTRY_SIZE`] bytes.
    pub fn encode(&self) -> [u8; ENTRY_SIZE] {
        let mut out = [0u8; ENTRY_SIZE];
        out[0..8].copy_from_slice(&self.scope_id);
        out[8..24].copy_from_slice(&self.kdf_salt);
        out[24..36].copy_from_slice(&self.nonce);
        out[36..84].copy_from_slice(&self.wrapped_dek);
        out[84] = match self.capability_hint {
            Capability::ReadWrite => 1,
            Capability::ReadOnly => 2,
        };
        out[85] = self.kdf_cost.tag();
        out[88..92].copy_from_slice(&self.sql_root.to_le_bytes());
        out
    }

    /// Parse an entry. Returns `None` for an unused slot (all zeroes).
    pub fn decode(buf: &[u8]) -> Result<Option<KeyringEntry>> {
        if buf.len() < ENTRY_SIZE {
            return Err(Error::Corrupt("keyring entry truncated".into()));
        }
        if buf[0..ENTRY_SIZE].iter().all(|&b| b == 0) {
            return Ok(None);
        }
        let mut scope_id = [0u8; SCOPE_ID_LEN];
        scope_id.copy_from_slice(&buf[0..8]);
        let mut kdf_salt = [0u8; SALT_LEN];
        kdf_salt.copy_from_slice(&buf[8..24]);
        let mut nonce = [0u8; NONCE_LEN];
        nonce.copy_from_slice(&buf[24..36]);
        let mut wrapped_dek = [0u8; WRAPPED_LEN];
        wrapped_dek.copy_from_slice(&buf[36..84]);
        let capability_hint = match buf[84] {
            1 => Capability::ReadWrite,
            2 => Capability::ReadOnly,
            n => return Err(Error::Corrupt(format!("unknown capability {n}"))),
        };
        Ok(Some(KeyringEntry {
            scope_id,
            kdf_salt,
            nonce,
            wrapped_dek,
            capability_hint,
            kdf_cost: KdfCost::from_tag(buf[85])?,
            sql_root: u32::from_le_bytes(buf[88..92].try_into().unwrap()),
        }))
    }
}

/// A page of keyring entries.
///
/// Stored in the clear — every DEK inside is already sealed under its own
/// scope's secret, and encrypting the page under some other key would
/// reintroduce exactly the single point of failure this design removes.
#[derive(Debug, Default, Clone)]
pub struct Keyring {
    pub entries: Vec<KeyringEntry>,
}

impl Keyring {
    pub fn new() -> Keyring {
        Keyring::default()
    }

    /// Entries that fit in one page body.
    pub fn capacity(page_body: usize) -> usize {
        page_body / ENTRY_SIZE
    }

    /// Find a scope's entry.
    pub fn find(&self, scope_id: &[u8; SCOPE_ID_LEN]) -> Option<&KeyringEntry> {
        self.entries.iter().find(|e| &e.scope_id == scope_id)
    }

    /// Add or replace an entry.
    pub fn put(&mut self, entry: KeyringEntry) {
        match self
            .entries
            .iter_mut()
            .find(|e| e.scope_id == entry.scope_id)
        {
            Some(slot) => *slot = entry,
            None => self.entries.push(entry),
        }
    }

    /// Remove a scope's entry, returning whether it was there.
    ///
    /// This is erasure: with the wrapped DEK gone, that scope's pages cannot
    /// be decrypted by anyone, including the holder of the secret — the only
    /// copy of the key was in this entry.
    pub fn remove(&mut self, scope_id: &[u8; SCOPE_ID_LEN]) -> bool {
        let before = self.entries.len();
        self.entries.retain(|e| &e.scope_id != scope_id);
        self.entries.len() != before
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.entries.len() * ENTRY_SIZE);
        for entry in &self.entries {
            out.extend_from_slice(&entry.encode());
        }
        out
    }

    pub fn decode(buf: &[u8]) -> Result<Keyring> {
        let mut entries = Vec::new();
        let mut pos = 0;
        while pos + ENTRY_SIZE <= buf.len() {
            if let Some(entry) = KeyringEntry::decode(&buf[pos..pos + ENTRY_SIZE])? {
                entries.push(entry);
            }
            pos += ENTRY_SIZE;
        }
        Ok(Keyring { entries })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SCOPE_A: [u8; SCOPE_ID_LEN] = [1, 2, 3, 4, 5, 6, 7, 8];
    const SCOPE_B: [u8; SCOPE_ID_LEN] = [9, 10, 11, 12, 13, 14, 15, 16];

    /// Tests use the cheap KDF: Argon2id at production cost would make this
    /// suite take hours, which is a suite nobody runs.
    fn entry(scope_id: [u8; SCOPE_ID_LEN], secret: &[u8], cap: Capability) -> (KeyringEntry, Key) {
        KeyringEntry::create_with_cost(scope_id, secret, cap, KdfCost::Fast).unwrap()
    }

    #[test]
    fn wrap_and_unwrap_roundtrip() {
        let (entry, key) = entry(SCOPE_A, b"tenant a secret", Capability::ReadWrite);
        let recovered = entry.unwrap_dek(b"tenant a secret").unwrap();
        assert_eq!(key.as_bytes(), recovered.as_bytes());
    }

    /// The property the whole design exists for.
    #[test]
    fn one_scopes_secret_does_not_unwrap_another() {
        let (entry_a, key_a) = entry(SCOPE_A, b"secret A", Capability::ReadWrite);
        let (entry_b, key_b) = entry(SCOPE_B, b"secret B", Capability::ReadWrite);

        assert_ne!(key_a.as_bytes(), key_b.as_bytes());
        assert!(entry_b.unwrap_dek(b"secret A").is_err());
        assert!(entry_a.unwrap_dek(b"secret B").is_err());
    }

    /// Two scopes sharing a passphrase must still get independent keys.
    #[test]
    fn identical_secrets_yield_independent_keys() {
        let (ea, ka) = entry(SCOPE_A, b"same", Capability::ReadWrite);
        let (eb, kb) = entry(SCOPE_B, b"same", Capability::ReadWrite);
        assert_ne!(ka.as_bytes(), kb.as_bytes());
        assert_ne!(ea.kdf_salt, eb.kdf_salt);
        // The scope id is bound in, so an entry cannot be moved sideways.
        assert!(eb.unwrap_dek(b"same").is_ok());
    }

    /// Creating the same scope twice must not reproduce the old key: DEKs
    /// are random, not derived.
    #[test]
    fn keys_are_random_not_derived() {
        let (_, k1) = entry(SCOPE_A, b"secret", Capability::ReadWrite);
        let (_, k2) = entry(SCOPE_A, b"secret", Capability::ReadWrite);
        assert_ne!(
            k1.as_bytes(),
            k2.as_bytes(),
            "same inputs produced the same key; DEK is being derived"
        );
    }

    #[test]
    fn wrong_secret_is_rejected() {
        let (entry, _) = entry(SCOPE_A, b"right", Capability::ReadWrite);
        assert!(matches!(
            entry.unwrap_dek(b"wrong"),
            Err(Error::WrongScopeSecret(_))
        ));
    }

    #[test]
    fn tampered_entry_is_rejected() {
        let (mut entry, _) = entry(SCOPE_A, b"secret", Capability::ReadWrite);
        entry.wrapped_dek[0] ^= 0x01;
        assert!(entry.unwrap_dek(b"secret").is_err());
    }

    /// An entry moved into another scope's slot must fail: the scope id is
    /// associated data.
    #[test]
    fn entry_cannot_be_relabelled() {
        let (mut entry, _) = entry(SCOPE_A, b"secret", Capability::ReadWrite);
        entry.scope_id = SCOPE_B;
        assert!(entry.unwrap_dek(b"secret").is_err());
    }

    #[test]
    fn rewrap_preserves_the_dek() {
        let (entry, key) = entry(SCOPE_A, b"old", Capability::ReadWrite);
        let rotated = entry.rewrap(b"old", b"new").unwrap();

        // Same data key, so no pages need re-encrypting.
        assert_eq!(
            rotated.unwrap_dek(b"new").unwrap().as_bytes(),
            key.as_bytes()
        );
        // The old secret no longer works.
        assert!(rotated.unwrap_dek(b"old").is_err());
    }

    #[test]
    fn rewrap_rejects_a_wrong_old_secret() {
        let (entry, _) = entry(SCOPE_A, b"old", Capability::ReadWrite);
        assert!(entry.rewrap(b"not the old secret", b"new").is_err());
    }

    #[test]
    fn entry_roundtrips_through_bytes() {
        let (entry, key) = entry(SCOPE_A, b"secret", Capability::ReadWrite);
        let decoded = KeyringEntry::decode(&entry.encode()).unwrap().unwrap();
        assert_eq!(decoded.scope_id, entry.scope_id);
        assert_eq!(
            decoded.unwrap_dek(b"secret").unwrap().as_bytes(),
            key.as_bytes()
        );
    }

    #[test]
    fn empty_slot_decodes_as_none() {
        assert!(KeyringEntry::decode(&[0u8; ENTRY_SIZE]).unwrap().is_none());
    }

    #[test]
    fn keyring_roundtrips() {
        let mut ring = Keyring::new();
        let (a, _) = entry(SCOPE_A, b"a", Capability::ReadWrite);
        let (b, _) = entry(SCOPE_B, b"b", Capability::ReadOnly);
        ring.put(a);
        ring.put(b);

        let decoded = Keyring::decode(&ring.encode()).unwrap();
        assert_eq!(decoded.len(), 2);
        assert!(decoded.find(&SCOPE_A).is_some());
        assert_eq!(
            decoded.find(&SCOPE_B).unwrap().capability_hint,
            Capability::ReadOnly
        );
    }

    #[test]
    fn put_replaces_an_existing_scope() {
        let mut ring = Keyring::new();
        let (first, k1) = entry(SCOPE_A, b"a", Capability::ReadWrite);
        ring.put(first);
        let (second, k2) = entry(SCOPE_A, b"a", Capability::ReadWrite);
        ring.put(second);

        assert_eq!(ring.len(), 1);
        let got = ring.find(&SCOPE_A).unwrap().unwrap_dek(b"a").unwrap();
        assert_eq!(got.as_bytes(), k2.as_bytes());
        assert_ne!(got.as_bytes(), k1.as_bytes());
    }

    /// Removing an entry destroys the only copy of that DEK.
    #[test]
    fn remove_destroys_the_only_copy_of_the_key() {
        let mut ring = Keyring::new();
        let (entry, _) = entry(SCOPE_A, b"secret", Capability::ReadWrite);
        ring.put(entry);

        assert!(ring.remove(&SCOPE_A));
        assert!(!ring.remove(&SCOPE_A));
        assert!(ring.find(&SCOPE_A).is_none());
        // Even the correct secret cannot recover it: there is nothing to
        // unwrap.
        assert!(Keyring::decode(&ring.encode())
            .unwrap()
            .find(&SCOPE_A)
            .is_none());
    }

    #[test]
    fn debug_does_not_leak_the_wrapped_key() {
        let (entry, _) = entry(SCOPE_A, b"secret", Capability::ReadWrite);
        let printed = format!("{entry:?}");
        assert!(!printed.contains(&hex(&entry.wrapped_dek)));
        assert!(!printed.contains(&hex(&entry.kdf_salt)));
    }

    /// The default must be the strong parameters: a cheap default would
    /// silently weaken every database that does not opt in.
    #[test]
    fn default_cost_is_standard() {
        assert_eq!(KdfCost::default(), KdfCost::Standard);
        let (e, _) = KeyringEntry::create(SCOPE_A, b"s", Capability::ReadWrite).unwrap();
        assert_eq!(e.kdf_cost, KdfCost::Standard);
    }

    #[test]
    fn cost_survives_encoding() {
        let (e, k) = entry(SCOPE_A, b"s", Capability::ReadWrite);
        let decoded = KeyringEntry::decode(&e.encode()).unwrap().unwrap();
        assert_eq!(decoded.kdf_cost, KdfCost::Fast);
        assert_eq!(decoded.unwrap_dek(b"s").unwrap().as_bytes(), k.as_bytes());
    }

    #[test]
    fn capacity_fits_a_page() {
        assert_eq!(Keyring::capacity(crate::page::MAX_PAYLOAD), 43);
    }

    #[test]
    fn sql_root_survives_encoding() {
        let (mut e, _) = entry(SCOPE_A, b"s", Capability::ReadWrite);
        e.sql_root = 4242;
        let decoded = KeyringEntry::decode(&e.encode()).unwrap().unwrap();
        assert_eq!(decoded.sql_root, 4242);
    }

    #[test]
    fn many_scopes_stay_independent() {
        use std::collections::HashSet;
        let mut keys = HashSet::new();
        let mut entries = Vec::new();
        for i in 0u8..25 {
            let mut id = [0u8; SCOPE_ID_LEN];
            id[0] = i;
            let secret = format!("secret for tenant {i}");
            let (entry, key) = KeyringEntry::create_with_cost(
                id,
                secret.as_bytes(),
                Capability::ReadWrite,
                KdfCost::Fast,
            )
            .unwrap();
            assert!(keys.insert(key.as_bytes().to_vec()), "DEK collision at {i}");
            entries.push((entry, secret));
        }
        // No tenant's secret opens any other tenant's entry.
        for (i, (entry, _)) in entries.iter().enumerate() {
            for (j, (_, secret)) in entries.iter().enumerate() {
                let opened = entry.unwrap_dek(secret.as_bytes()).is_ok();
                assert_eq!(opened, i == j, "tenant {j}'s secret opened tenant {i}");
            }
        }
    }
}
