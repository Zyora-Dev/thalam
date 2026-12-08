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

use crate::crypto::{Key, SALT_LEN};
use crate::error::{Error, Result};
use crate::page::{PageType, MAX_PAYLOAD};
use crate::pager::{random_salt, Pager};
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
        let salt = random_salt();
        let pager = Pager::create(&path, key, salt)?;
        let wal = Wal::open(wal_path(&path), key)?;
        Ok(Db {
            pager,
            wal,
            pending: HashMap::new(),
            uncommitted: Vec::new(),
            path,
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
            },
            salt,
        ))
    }

    /// Open an existing database, replaying the log if a crash left one.
    pub fn open(path: impl AsRef<Path>, key: &Key) -> Result<Db> {
        let path = path.as_ref().to_path_buf();
        let pager = Pager::open(&path, key)?;
        let wal = Wal::open(wal_path(&path), key)?;
        let mut db = Db {
            pager,
            wal,
            pending: HashMap::new(),
            uncommitted: Vec::new(),
            path,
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

    /// Whether the log held committed work the data file has not yet absorbed.
    pub fn has_pending(&self) -> bool {
        !self.pending.is_empty()
    }

    /// Allocate a page.
    pub fn alloc_page(&mut self) -> Result<u32> {
        self.pager.alloc_page()
    }

    /// Write a page. The change lives in the log until [`Db::commit`].
    pub fn write_page(&mut self, page_id: u32, page_type: PageType, body: &[u8]) -> Result<()> {
        if body.len() > MAX_PAYLOAD {
            return Err(Error::PayloadTooLarge {
                len: body.len(),
                max: MAX_PAYLOAD,
            });
        }
        if page_id >= self.pager.page_count() {
            return Err(Error::PageOutOfRange(page_id));
        }
        self.wal.log_page(page_id, page_type, body)?;
        self.pending.insert(page_id, (page_type, body.to_vec()));
        self.uncommitted.push(page_id);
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
        self.wal.commit()?;
        self.uncommitted.clear();
        Ok(())
    }

    /// Discard every write since the last commit.
    ///
    /// The records stay in the log — they are simply never replayed, because
    /// no commit record follows them.
    pub fn rollback(&mut self) -> Result<()> {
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

    /// One past the highest page id ever allocated.
    pub fn page_count(&self) -> u32 {
        self.pager.page_count()
    }

    /// Path of the database file.
    pub fn path(&self) -> &Path {
        &self.path
    }
}
