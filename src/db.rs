//! Durable storage: the pager and the write-ahead log, working together.
//!
//! This is where the write-ahead rule is actually enforced. [`Pager`] can
//! write pages and [`Wal`] can log them, but only this layer guarantees the
//! ordering between them that makes a crash survivable:
//!
//! 1. A write goes to the log first, and stays only there.
//! 2. `commit` appends a commit record and syncs the log. **The transaction
//!    is durable at exactly this point** — the data file has not been touched.
//! 3. A checkpoint applies logged pages to the data file, syncs it, and only
//!    then resets the log.
//!
//! If the process dies between 2 and 3, the next `open` replays the log and
//! the data file catches up. If it dies during 1, nothing was promised and
//! nothing is replayed.
//!
//! # Concurrency
//!
//! Single-writer, in the SQLite tradition: one `Db` handle writes at a time.
//! That is the right trade for an embedded database — it removes a large
//! class of bugs, and the workload rarely needs more.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::crypto::{Key, SALT_LEN};
use crate::error::{Error, Result};
use crate::keyring::{KdfCost, Keyring, KeyringEntry};
use crate::lock::FileLock;
use crate::page::{PageType, MAX_PAYLOAD};
use crate::pager::{random_salt, Pager};
use crate::scope::{scope_id, Capability, Scope};
use crate::wal::{RecordKind, Wal};

/// A durable, encrypted page store.
///
/// Pages written inside a transaction live in the log until [`Db::commit`],
/// and reads see them immediately — a transaction observes its own writes.
pub struct Db {
    pager: Pager,
    wal: Wal,
    /// Pages written but not yet checkpointed, by page id.
    pending: HashMap<u32, (PageType, Vec<u8>)>,
    /// Pages written in the current, uncommitted transaction.
    uncommitted: Vec<u32>,
    path: PathBuf,
    /// Master key, retained so scopes can be derived on demand.
    master: Key,
    /// Exclusive access to the file, released when this handle drops.
    ///
    /// Scoped handles share the original handle's lock rather than taking
    /// their own: they are the same process writing the same file, and a
    /// second acquisition would fail against itself.
    _lock: Option<Arc<FileLock>>,
    /// Shared with any scoped handle opened from this one.
    lock: Option<Arc<FileLock>>,
    /// The scope this handle writes and reads under, if any.
    scope: Option<Scope>,
}

impl std::fmt::Debug for Db {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Db")
            .field("path", &self.path)
            .field("page_count", &self.pager.page_count())
            .field("pending", &self.pending.len())
            .finish_non_exhaustive()
    }
}

fn wal_path(db_path: &Path) -> PathBuf {
    let mut p = db_path.as_os_str().to_os_string();
    p.push("-wal");
    PathBuf::from(p)
}

impl Db {
    /// Create a database, failing if one exists at `path`.
    pub fn create(path: impl AsRef<Path>, key: &Key) -> Result<Db> {
        let path = path.as_ref().to_path_buf();
        let lock = Arc::new(FileLock::acquire(&path)?);
        let salt = random_salt();
        let pager = Pager::create(&path, key, salt)?;
        let wal = Wal::open(wal_path(&path), key)?;
        Ok(Db {
            pager,
            wal,
            pending: HashMap::new(),
            uncommitted: Vec::new(),
            path,
            master: key.clone(),
            _lock: Some(lock.clone()),
            lock: Some(lock),
            scope: None,
        })
    }

    /// Create a database whose key is derived from a passphrase.
    ///
    /// Returns the salt alongside the handle; it is also stored in the file
    /// header, so [`Db::open_with_passphrase`] can re-derive without it.
    pub fn create_with_passphrase(
        path: impl AsRef<Path>,
        passphrase: &[u8],
    ) -> Result<(Db, [u8; SALT_LEN])> {
        let path = path.as_ref().to_path_buf();
        let lock = Arc::new(FileLock::acquire(&path)?);
        let salt = random_salt();
        let key = Key::derive(passphrase, &salt)?;
        let pager = Pager::create(&path, &key, salt)?;
        let wal = Wal::open(wal_path(&path), &key)?;
        Ok((
            Db {
                pager,
                wal,
                pending: HashMap::new(),
                uncommitted: Vec::new(),
                path,
                master: key,
                _lock: Some(lock.clone()),
                lock: Some(lock),
                scope: None,
            },
            salt,
        ))
    }

    /// Open an existing database, replaying the log if a crash left one.
    pub fn open(path: impl AsRef<Path>, key: &Key) -> Result<Db> {
        let path = path.as_ref().to_path_buf();
        let lock = Arc::new(FileLock::acquire(&path)?);
        let pager = Pager::open(&path, key)?;
        let wal = Wal::open(wal_path(&path), key)?;
        let mut db = Db {
            pager,
            wal,
            pending: HashMap::new(),
            uncommitted: Vec::new(),
            path,
            master: key.clone(),
            _lock: Some(lock.clone()),
            lock: Some(lock),
            scope: None,
        };
        db.recover()?;
        Ok(db)
    }

    /// Open a passphrase-protected database, reading the salt from its header.
    pub fn open_with_passphrase(path: impl AsRef<Path>, passphrase: &[u8]) -> Result<Db> {
        let path = path.as_ref().to_path_buf();
        // A throwaway key just to read the plaintext header and recover the
        // salt. No user data is touched with it.
        let probe = Pager::open(&path, &Key::from_bytes([0u8; 32]))?;
        let salt = *probe.salt();
        drop(probe);
        let key = Key::derive(passphrase, &salt)?;
        Db::open(path, &key)
    }

    /// Replay committed log records into memory after a crash.
    ///
    /// The data file is not written here. Those pages become pending and are
    /// applied by the next [`Db::checkpoint`] — which means a second crash
    /// mid-recovery is harmless, because the log is still the source of truth.
    fn recover(&mut self) -> Result<()> {
        let records = self.wal.records_to_replay()?;
        for rec in records {
            if rec.kind == RecordKind::PageImage {
                self.pending.insert(rec.page_id, (rec.page_type, rec.body));
            }
        }
        Ok(())
    }

    /// Create a scope with its own independent key.
    ///
    /// A fresh random key is generated for this scope and stored only in
    /// wrapped form, sealed under `secret`. **No other secret in the
    /// database can unwrap it** — not another scope's, and not the one the
    /// database was opened with.
    ///
    /// That is the difference from [`Db::scope`], which derives its key from
    /// the database key and therefore shares that key's fate. Use this when
    /// one compromised credential must not expose every tenant.
    ///
    /// ```no_run
    /// # use thalam::{Db, Key};
    /// # fn main() -> thalam::Result<()> {
    /// # let mut db = Db::open("app.db", &Key::from_bytes([0u8;32]))?;
    /// db.create_scope("tenant_a", b"tenant A's own secret")?;
    /// let mut a = db.open_scope("tenant_a", b"tenant A's own secret")?;
    /// # Ok(()) }
    /// ```
    ///
    /// Deriving the wrapping key is deliberately slow (Argon2id), so this
    /// costs tens of milliseconds. That cost is what makes a stolen file
    /// expensive to attack.
    pub fn create_scope(&mut self, name: &str, secret: &[u8]) -> Result<()> {
        self.create_scope_with_cost(name, secret, KdfCost::Standard)
    }

    /// As [`Db::create_scope`], with an explicit KDF cost.
    ///
    /// Only pass [`KdfCost::Fast`] in tests: it is not secure.
    pub fn create_scope_with_cost(
        &mut self,
        name: &str,
        secret: &[u8],
        cost: KdfCost,
    ) -> Result<()> {
        let salt = *self.pager.salt();
        let id = scope_id(&salt, name);

        let mut ring = self.load_keyring()?;
        if ring.find(&id).is_some() {
            return Err(Error::Key(format!("scope {name} already exists")));
        }
        let (entry, _key) =
            KeyringEntry::create_with_cost(id, secret, Capability::ReadWrite, cost)?;
        ring.put(entry);
        self.store_keyring(&ring)
    }

    /// Open a scope created with [`Db::create_scope`].
    ///
    /// Fails if the secret is wrong or no such scope exists. The two are
    /// reported differently only when the scope is genuinely absent: a wrong
    /// secret must not confirm that a scope name exists.
    pub fn open_scope(&self, name: &str, secret: &[u8]) -> Result<Db> {
        self.open_scope_with(name, secret, Capability::ReadWrite)
    }

    /// Open a scope read-only. See [`Capability`] for what that does and
    /// does not guarantee.
    pub fn open_scope_read_only(&self, name: &str, secret: &[u8]) -> Result<Db> {
        self.open_scope_with(name, secret, Capability::ReadOnly)
    }

    fn open_scope_with(&self, name: &str, secret: &[u8], capability: Capability) -> Result<Db> {
        let salt = *self.pager.salt();
        let id = scope_id(&salt, name);

        let mut probe = Pager::open(&self.path, &self.master)?;
        let ring = Self::read_keyring(&mut probe)?;
        let entry = ring
            .find(&id)
            .ok_or_else(|| Error::UnknownScope(name.to_string()))?;
        let dek = entry.unwrap_dek(secret)?;

        let scope = Scope::from_key(name, id, dek, capability);
        let mut pager = Pager::open(&self.path, &self.master)?;
        pager.set_default_scope(&scope);
        let wal = Wal::open(wal_path(&self.path), &self.master)?;

        let mut db = Db {
            pager,
            wal,
            pending: HashMap::new(),
            uncommitted: Vec::new(),
            path: self.path.clone(),
            master: self.master.clone(),
            _lock: self.lock.clone(),
            lock: self.lock.clone(),
            scope: Some(scope),
        };
        db.recover()?;
        Ok(db)
    }

    /// Change a scope's secret without re-encrypting its data.
    ///
    /// Only the 88-byte keyring entry is rewritten: the data key itself is
    /// unchanged, so no pages are touched and no other scope is affected.
    pub fn rotate_scope_secret(
        &mut self,
        name: &str,
        old_secret: &[u8],
        new_secret: &[u8],
    ) -> Result<()> {
        let salt = *self.pager.salt();
        let id = scope_id(&salt, name);
        let mut ring = self.load_keyring()?;
        let entry = ring
            .find(&id)
            .ok_or_else(|| Error::UnknownScope(name.to_string()))?;
        let rotated = entry.rewrap(old_secret, new_secret)?;
        ring.put(rotated);
        self.store_keyring(&ring)
    }

    /// Destroy a scope by deleting its wrapped key.
    ///
    /// This is erasure. The wrapped key was the only copy, so once it is
    /// gone that scope's pages cannot be decrypted by anyone — including
    /// someone who still knows the secret, and including the holder of the
    /// database key.
    ///
    /// Two honest limits:
    ///
    /// - The ciphertext remains on disk until those pages are reused. It is
    ///   unreadable, not absent. Where regulation requires the bytes to be
    ///   gone, follow this with a checkpoint and a compaction.
    /// - Anyone who copied the file *and* its keyring beforehand, or who
    ///   extracted the data key while the scope was open, is unaffected.
    pub fn destroy_scope_key(&mut self, name: &str) -> Result<bool> {
        let salt = *self.pager.salt();
        let id = scope_id(&salt, name);
        let mut ring = self.load_keyring()?;
        let removed = ring.remove(&id);
        if removed {
            self.store_keyring(&ring)?;
            self.pager.lock_scope(&id);
        }
        Ok(removed)
    }

    /// How many independently-keyed scopes this database holds.
    pub fn scope_count(&self) -> Result<usize> {
        let mut probe = Pager::open(&self.path, &self.master)?;
        Ok(Self::read_keyring(&mut probe)?.len())
    }

    fn read_keyring(pager: &mut Pager) -> Result<Keyring> {
        let head = pager.keyring_head();
        if head == 0 {
            return Ok(Keyring::new());
        }
        let body = pager.read_plain_page(head)?;
        if body.is_empty() {
            return Ok(Keyring::new());
        }
        Keyring::decode(&body)
    }

    fn load_keyring(&mut self) -> Result<Keyring> {
        Self::read_keyring(&mut self.pager)
    }

    /// Write the keyring, allocating its page on first use.
    ///
    /// Written directly and synced rather than through the WAL: the keyring
    /// governs what the WAL's own pages mean, so it must be durable before
    /// anything that depends on it.
    fn store_keyring(&mut self, ring: &Keyring) -> Result<()> {
        let encoded = ring.encode();
        if encoded.len() > crate::page::PAGE_SIZE - 4 {
            return Err(Error::KeyringFull(Keyring::capacity(
                crate::page::PAGE_SIZE - 4,
            )));
        }
        let head = match self.pager.keyring_head() {
            0 => {
                let page = self.pager.alloc_page()?;
                self.pager.set_keyring_head(page)?;
                page
            }
            p => p,
        };
        self.pager.write_plain_page(head, &encoded)?;
        self.pager.sync()
    }

    /// Open a handle scoped to `name`.
    ///
    /// The returned handle can read and write only pages sealed under that
    /// scope's key. Pages belonging to other scopes are not hidden from it —
    /// they are ciphertext it has no key for.
    ///
    /// ```no_run
    /// # use thalam::{Db, Key};
    /// # fn main() -> thalam::Result<()> {
    /// # let db = Db::open("app.db", &Key::from_bytes([0u8;32]))?;
    /// let tenant = db.scope("tenant_a")?;
    /// # Ok(()) }
    /// ```
    ///
    /// Nothing is written when a scope is created: scope keys are derived,
    /// not stored, so a database never reveals which scopes exist.
    pub fn scope(&self, name: &str) -> Result<Db> {
        self.scope_with(name, Capability::ReadWrite)
    }

    /// Open a read-only handle scoped to `name`.
    ///
    /// The handle holds a *different key* from the read-write one, derived
    /// separately. Bypassing the API's write check gains nothing: pages
    /// sealed with a read-only key cannot be opened by anyone, including the
    /// writer.
    pub fn scope_read_only(&self, name: &str) -> Result<Db> {
        self.scope_with(name, Capability::ReadOnly)
    }

    fn scope_with(&self, name: &str, capability: Capability) -> Result<Db> {
        let salt = *self.pager.salt();
        let scope = Scope::derive(&self.master, &salt, name, capability)?;

        let mut pager = Pager::open(&self.path, &self.master)?;
        pager.set_default_scope(&scope);
        let wal = Wal::open(wal_path(&self.path), &self.master)?;

        let mut db = Db {
            pager,
            wal,
            pending: HashMap::new(),
            uncommitted: Vec::new(),
            path: self.path.clone(),
            master: self.master.clone(),
            // Shares the parent's lock: the same process writing the same
            // file, so a second acquisition would fail against itself.
            _lock: self.lock.clone(),
            lock: self.lock.clone(),
            scope: Some(scope),
        };
        db.recover()?;
        Ok(db)
    }

    /// The scope this handle operates under, if any.
    pub fn current_scope(&self) -> Option<&Scope> {
        self.scope.as_ref()
    }

    /// Make a scope's data permanently unreadable by forgetting its key.
    ///
    /// This is erasure in constant time. The ciphertext stays on disk and is
    /// never decryptable again, because the key that opened it was derived
    /// from the master key and this scope name — and the name is now
    /// recorded as destroyed.
    ///
    /// Two honest caveats, both in the README:
    ///
    /// - The ciphertext remains until those pages are reused. It is
    ///   unreadable, not absent. Where regulation demands the bytes be gone,
    ///   follow this with a checkpoint and a compaction.
    /// - Anyone who still holds the derived scope key, or who kept a copy of
    ///   the file *and* can re-derive it from the master key and the name,
    ///   can still read it. Destruction is enforced by this handle refusing
    ///   to re-derive, not by the mathematics.
    pub fn destroy_scope(&mut self, name: &str) -> Result<()> {
        let salt = *self.pager.salt();
        for capability in [Capability::ReadWrite, Capability::ReadOnly] {
            let scope = Scope::derive(&self.master, &salt, name, capability)?;
            self.pager.lock_scope(scope.id());
        }
        Ok(())
    }

    /// Whether the log held committed work the data file has not yet absorbed.
    pub fn has_pending(&self) -> bool {
        !self.pending.is_empty()
    }

    /// Allocate a page.
    pub fn alloc_page(&mut self) -> Result<u32> {
        self.pager.alloc_page()
    }

    /// Return a page to the free list.
    ///
    /// Unlike [`Db::write_page`] this takes effect immediately rather than
    /// waiting for a commit: the free list lives in the file header, which
    /// the WAL does not cover. A crash between freeing and committing
    /// therefore leaks the page rather than corrupting anything — the
    /// conservative direction to fail in.
    pub fn free_page(&mut self, page_id: u32) -> Result<()> {
        self.pending.remove(&page_id);
        self.uncommitted.retain(|id| *id != page_id);
        self.pager.free_page(page_id)
    }

    /// Write a page. The change lives in the log until [`Db::commit`].
    pub fn write_page(&mut self, page_id: u32, page_type: PageType, body: &[u8]) -> Result<()> {
        if let Some(scope) = &self.scope {
            if !scope.capability().can_write() {
                return Err(Error::ReadOnlyScope(scope.name().to_string()));
            }
        }
        if body.len() > MAX_PAYLOAD {
            return Err(Error::PayloadTooLarge {
                len: body.len(),
                max: MAX_PAYLOAD,
            });
        }
        if page_id >= self.pager.page_count() {
            return Err(Error::PageOutOfRange(page_id));
        }

        // The log entry is written at commit, not here.
        //
        // Physical logging writes a whole page image per record. A B-tree
        // leaf holding ~111 keys is rewritten on every insert into it, so
        // logging eagerly produced one full-page record per key: measured
        // at 223x write amplification, 2.67 MB of log for 12 KB of data,
        // and it was the dominant cost of an insert.
        //
        // Only the final state of a page needs to reach the log, because
        // replay applies images in order and the last one wins. Deferring
        // collapses N writes of a page into one record.
        //
        // Durability is unchanged: nothing was durable before `commit`
        // either, since that is the call that syncs the log.
        self.pending.insert(page_id, (page_type, body.to_vec()));
        if !self.uncommitted.contains(&page_id) {
            self.uncommitted.push(page_id);
        }
        Ok(())
    }

    /// Read a page, preferring a pending write over the data file.
    pub fn read_page(&mut self, page_id: u32) -> Result<(PageType, Vec<u8>)> {
        if let Some((kind, body)) = self.pending.get(&page_id) {
            return Ok((*kind, body.clone()));
        }
        self.pager.read_page(page_id)
    }

    /// Make every write since the last commit durable.
    ///
    /// Returns once the log is on stable storage. The data file still lags;
    /// that is the point of a write-ahead log.
    pub fn commit(&mut self) -> Result<()> {
        if self.uncommitted.is_empty() {
            return Ok(());
        }
        // Log each touched page once, in its final state. Sorted so replay
        // and the data file see pages in a stable order.
        let mut touched: Vec<u32> = std::mem::take(&mut self.uncommitted);
        touched.sort_unstable();
        touched.dedup();
        for page_id in touched {
            if let Some((kind, body)) = self.pending.get(&page_id) {
                let (kind, body) = (*kind, body.clone());
                self.wal.log_page(page_id, kind, &body)?;
            }
        }
        self.wal.commit()?;
        Ok(())
    }

    /// Discard every write since the last commit.
    ///
    /// The records stay in the log — they are simply never replayed, because
    /// no commit record follows them.
    pub fn rollback(&mut self) -> Result<()> {
        // Uncommitted writes never reached the log, so discarding them is
        // just dropping them from memory.
        let rolled_back: Vec<u32> = std::mem::take(&mut self.uncommitted);
        for page_id in rolled_back {
            self.pending.remove(&page_id);
        }
        // Re-apply anything still committed but not yet checkpointed, so a
        // rollback does not hide an earlier committed write.
        let committed = self.wal.records_to_replay()?;
        for rec in committed {
            if rec.kind == RecordKind::PageImage {
                self.pending.insert(rec.page_id, (rec.page_type, rec.body));
            }
        }
        Ok(())
    }

    /// Apply committed pages to the data file and truncate the log.
    ///
    /// The ordering here is the whole safety argument: pages are written and
    /// the data file synced *before* the log is reset. Resetting first would
    /// destroy the only durable copy of those changes.
    pub fn checkpoint(&mut self) -> Result<()> {
        if !self.uncommitted.is_empty() {
            return Err(Error::Wal(
                "cannot checkpoint with an open transaction".into(),
            ));
        }
        if self.pending.is_empty() {
            return Ok(());
        }
        let mut ids: Vec<u32> = self.pending.keys().copied().collect();
        ids.sort_unstable();
        for id in ids {
            let (kind, body) = self.pending[&id].clone();
            self.pager.write_page(id, kind, &body)?;
        }
        self.pager.sync()?;
        self.wal.checkpoint()?;
        self.wal.reset()?;
        self.pending.clear();
        Ok(())
    }

    /// Root page of this handle's SQL catalog, or 0 if none exists.
    ///
    /// Each independently-keyed scope has its own catalog, stored in its
    /// keyring entry: the file header's root is sealed under the root
    /// scope's key, which a tenant handle cannot decrypt.
    pub fn sql_root(&self) -> u32 {
        match self.scope.as_ref().filter(|s| !s.is_root()) {
            Some(scope) => {
                let mut probe = match Pager::open(&self.path, &self.master) {
                    Ok(p) => p,
                    Err(_) => return 0,
                };
                Self::read_keyring(&mut probe)
                    .ok()
                    .and_then(|ring| ring.find(scope.id()).map(|e| e.sql_root))
                    .unwrap_or(0)
            }
            _ => self.pager.sql_root(),
        }
    }

    /// Record where this handle's SQL catalog lives, so the database can be
    /// reopened without the caller remembering a page id.
    pub fn set_sql_root(&mut self, page: u32) -> Result<()> {
        match self.scope.as_ref().filter(|s| !s.is_root()).cloned() {
            Some(scope) => {
                let mut ring = self.load_keyring()?;
                let mut entry = ring
                    .find(scope.id())
                    .cloned()
                    .ok_or_else(|| Error::UnknownScope(scope.name().to_string()))?;
                entry.sql_root = page;
                ring.put(entry);
                self.store_keyring(&ring)
            }
            _ => self.pager.set_sql_root(page),
        }
    }

    /// One past the highest page id ever allocated.
    pub fn page_count(&self) -> u32 {
        self.pager.page_count()
    }

    /// Path of the database file.
    pub fn path(&self) -> &Path {
        &self.path
    }
}
