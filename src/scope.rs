//! Scopes: capability keys.
//!
//! Thalam has no users, roles or grants. It has one concept: a **scope**,
//! which is a key. Holding that key is what grants access to the data it
//! covers, and not holding it is what denies access — not a flag the engine
//! checks, but a key the engine lacks.
//!
//! ```text
//!   master key  (passphrase / env / KMS)
//!     ├── scope "tenant_a"  → encrypts tenant A's pages
//!     ├── scope "tenant_b"  → encrypts tenant B's pages
//!     └── root scope        → encrypts everything else
//! ```
//!
//! # Why this and not permissions
//!
//! In an embedded database a permission check is advisory. The application
//! process holds the file and the key, so a flag saying "tenant A may not
//! read this row" is a byte an attacker edits, or a branch they skip. It
//! protects against mistakes, not against anyone who has the file.
//!
//! A scope key protects against both. A handle opened for tenant A cannot
//! decrypt tenant B's pages — not *may not*, **cannot**. The boundary is
//! AES-256-GCM, not an `if`.
//!
//! This also gives erasure for free. Destroying a scope deletes one wrapped
//! key, after which that scope's pages are unrecoverable ciphertext. A
//! tenant is forgotten in constant time, with no cascade of deletes and no
//! rows left behind in a backup.
//!
//! # Zero configuration
//!
//! A database with no scopes has exactly one key and behaves as if this
//! module did not exist. The machinery appears when [`Db::scope`](crate::Db::scope) is first
//! called, not before.
//!
//! # Derivation
//!
//! Scope keys are derived, not stored, so there is no keyring to steal:
//!
//! ```text
//!   scope_key = HKDF-SHA256(
//!       ikm  = master_key,
//!       salt = file_salt,
//!       info = "thalam-scope-v1" || scope_name )
//! ```
//!
//! Deriving means a scope cannot be enumerated from the file. The names a
//! database contains are not written down anywhere; a reader who knows a
//! name and holds the master key can derive its key, and a reader who does
//! not cannot discover it.

use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroize;

use crate::crypto::{Key, SALT_LEN};
use crate::error::{Error, Result};

/// Domain separator, so scope keys can never collide with another use of
/// the master key.
const HKDF_INFO: &[u8] = b"thalam-scope-v1";

/// Length of a scope's on-disk identifier.
pub const SCOPE_ID_LEN: usize = 8;

/// The root scope, used when a database has no explicit scopes.
pub const ROOT_SCOPE: &str = "";

/// What a holder of a scope key may do.
///
/// # This one is not structural, and the difference matters
///
/// Scope *isolation* is enforced by cryptography: lacking a scope's key
/// makes its pages undecryptable, full stop. Read-only is weaker. Reading
/// and writing need the same key — AES-GCM has no decrypt-only mode — so
/// this is an API-level check, not a mathematical one.
///
/// Concretely: a read-only handle holds a key that *could* write if the
/// check were bypassed. It guards against mistakes, not against an attacker
/// who already has the key and will edit your binary.
///
/// Said plainly here, and in the README, because a security property that
/// is weaker than it sounds is worse than one that is absent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Capability {
    /// May decrypt and encrypt.
    ReadWrite,
    /// May decrypt. Writes are refused by the API.
    ReadOnly,
}

impl Capability {
    pub fn can_write(self) -> bool {
        matches!(self, Capability::ReadWrite)
    }
}

/// A derived scope key and the identity of the scope it belongs to.
#[derive(Clone)]
pub struct Scope {
    name: String,
    id: [u8; SCOPE_ID_LEN],
    key: Key,
    capability: Capability,
}

impl std::fmt::Debug for Scope {
    /// Prints the scope's identity, never its key.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Scope")
            .field("name", &self.name)
            .field("capability", &self.capability)
            .finish_non_exhaustive()
    }
}

impl Scope {
    /// Derive a scope from a master key.
    ///
    /// Deterministic: the same master key, file salt, name and capability
    /// always yield the same scope key, which is what lets a database be
    /// reopened without storing anything.
    pub fn derive(
        master: &Key,
        file_salt: &[u8; SALT_LEN],
        name: &str,
        capability: Capability,
    ) -> Result<Scope> {
        if name.len() > 255 {
            return Err(Error::Key("scope name exceeds 255 bytes".into()));
        }

        let hk = Hkdf::<Sha256>::new(Some(file_salt), master.as_bytes());

        // Capability is deliberately *not* part of the derivation: a
        // read-only handle must open the very pages the read-write handle
        // sealed, so both need the same key. See [`Capability`].
        let mut info = Vec::with_capacity(HKDF_INFO.len() + 1 + name.len());
        info.extend_from_slice(HKDF_INFO);
        info.push(b'|');
        info.extend_from_slice(name.as_bytes());

        let mut okm = [0u8; 32];
        hk.expand(&info, &mut okm)
            .map_err(|e| Error::Key(format!("hkdf: {e}")))?;
        let key = Key::from_bytes(okm);
        okm.zeroize();

        // The scope id is derived from the name and the file salt, never
        // from key material: it is written to page headers in the clear, so
        // it must leak nothing about the key.
        let id = scope_id(file_salt, name);

        Ok(Scope {
            name: name.to_string(),
            id,
            key,
            capability,
        })
    }

    /// Build a scope around a key that already exists.
    ///
    /// Used for independently-keyed scopes, whose keys come from the
    /// keyring rather than from derivation.
    pub fn from_key(name: &str, id: [u8; SCOPE_ID_LEN], key: Key, capability: Capability) -> Scope {
        Scope {
            name: name.to_string(),
            id,
            key,
            capability,
        }
    }

    /// The scope's name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The identifier written into page headers.
    pub fn id(&self) -> &[u8; SCOPE_ID_LEN] {
        &self.id
    }

    /// The derived key.
    pub fn key(&self) -> &Key {
        &self.key
    }

    /// What this scope's holder may do.
    pub fn capability(&self) -> Capability {
        self.capability
    }

    /// Whether this scope is the implicit root.
    pub fn is_root(&self) -> bool {
        self.name == ROOT_SCOPE
    }
}

/// Identifier for a scope, written into page headers in plaintext.
///
/// This is a salted hash of the name, not a key and not derived from one.
/// It tells the pager which key a page expects without revealing the scope's
/// name to anyone reading the raw file, and without the holder of a scope
/// key being able to compute any other scope's key from it.
pub fn scope_id(file_salt: &[u8; SALT_LEN], name: &str) -> [u8; SCOPE_ID_LEN] {
    use sha2::Digest;
    let mut hasher = Sha256::new();
    hasher.update(b"thalam-scope-id-v1");
    hasher.update(file_salt);
    hasher.update((name.len() as u32).to_le_bytes());
    hasher.update(name.as_bytes());
    let digest = hasher.finalize();
    let mut id = [0u8; SCOPE_ID_LEN];
    id.copy_from_slice(&digest[0..SCOPE_ID_LEN]);
    id
}

/// Scope id of the root scope.
pub fn root_scope_id(file_salt: &[u8; SALT_LEN]) -> [u8; SCOPE_ID_LEN] {
    scope_id(file_salt, ROOT_SCOPE)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn master() -> Key {
        Key::from_bytes([5u8; 32])
    }

    const SALT: [u8; SALT_LEN] = [9u8; SALT_LEN];

    #[test]
    fn derivation_is_deterministic() {
        let a = Scope::derive(&master(), &SALT, "tenant_a", Capability::ReadWrite).unwrap();
        let b = Scope::derive(&master(), &SALT, "tenant_a", Capability::ReadWrite).unwrap();
        assert_eq!(a.key().as_bytes(), b.key().as_bytes());
        assert_eq!(a.id(), b.id());
    }

    /// The property the whole design rests on.
    #[test]
    fn different_scopes_get_different_keys() {
        let a = Scope::derive(&master(), &SALT, "tenant_a", Capability::ReadWrite).unwrap();
        let b = Scope::derive(&master(), &SALT, "tenant_b", Capability::ReadWrite).unwrap();
        assert_ne!(a.key().as_bytes(), b.key().as_bytes());
        assert_ne!(a.id(), b.id());
    }

    /// A read-only handle must open the same pages the writer sealed, so
    /// capability must not change the key. The restriction is in the API.
    #[test]
    fn capability_does_not_change_the_key() {
        let rw = Scope::derive(&master(), &SALT, "t", Capability::ReadWrite).unwrap();
        let ro = Scope::derive(&master(), &SALT, "t", Capability::ReadOnly).unwrap();
        assert_eq!(rw.key().as_bytes(), ro.key().as_bytes());
        assert_eq!(rw.id(), ro.id());
        assert!(rw.capability().can_write());
        assert!(!ro.capability().can_write());
    }

    #[test]
    fn a_different_master_yields_different_scopes() {
        let a = Scope::derive(&master(), &SALT, "t", Capability::ReadWrite).unwrap();
        let b = Scope::derive(
            &Key::from_bytes([6u8; 32]),
            &SALT,
            "t",
            Capability::ReadWrite,
        )
        .unwrap();
        assert_ne!(a.key().as_bytes(), b.key().as_bytes());
    }

    /// Two databases with the same passphrase must not share scope keys.
    #[test]
    fn file_salt_separates_databases() {
        let a = Scope::derive(&master(), &[1u8; SALT_LEN], "t", Capability::ReadWrite).unwrap();
        let b = Scope::derive(&master(), &[2u8; SALT_LEN], "t", Capability::ReadWrite).unwrap();
        assert_ne!(a.key().as_bytes(), b.key().as_bytes());
        assert_ne!(a.id(), b.id());
    }

    /// Names that concatenate identically must not collide: "ab"+"c" and
    /// "a"+"bc" are different scopes.
    #[test]
    fn scope_ids_are_not_ambiguous() {
        let x = scope_id(&SALT, "ab");
        let y = scope_id(&SALT, "a");
        assert_ne!(x, y);
        let long = scope_id(&SALT, "abc");
        assert_ne!(long, x);
    }

    #[test]
    fn root_scope_is_stable() {
        let r = Scope::derive(&master(), &SALT, ROOT_SCOPE, Capability::ReadWrite).unwrap();
        assert!(r.is_root());
        assert_eq!(r.id(), &root_scope_id(&SALT));
    }

    #[test]
    fn debug_does_not_leak_the_key() {
        let s = Scope::derive(&master(), &SALT, "secret_tenant", Capability::ReadOnly).unwrap();
        let printed = format!("{s:?}");
        assert!(printed.contains("secret_tenant"));
        assert!(!printed.contains("Key("));
        let key_hex: String = s
            .key()
            .as_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert!(!printed.contains(&key_hex));
    }

    #[test]
    fn oversized_name_is_rejected() {
        let long = "x".repeat(256);
        assert!(Scope::derive(&master(), &SALT, &long, Capability::ReadWrite).is_err());
    }

    #[test]
    fn many_scopes_have_distinct_keys_and_ids() {
        use std::collections::HashSet;
        let mut keys = HashSet::new();
        let mut ids = HashSet::new();
        for i in 0..500 {
            let s = Scope::derive(
                &master(),
                &SALT,
                &format!("tenant_{i}"),
                Capability::ReadWrite,
            )
            .unwrap();
            assert!(
                keys.insert(s.key().as_bytes().to_vec()),
                "key collision at {i}"
            );
            assert!(ids.insert(*s.id()), "id collision at {i}");
        }
    }
}
