//! Exclusive access to a database file.
//!
//! Thalam has one writer. Nothing enforced that across *processes*, so two
//! programs opening the same file would both write to it and corrupt it —
//! silently, with no error until the data was already unreadable. A missing
//! feature is a limitation; silent corruption is a bug.
//!
//! Opening a database now takes an advisory lock on a sidecar file. The
//! lock is held for the life of the handle and released when the process
//! exits, including when it crashes, because the operating system owns it.
//!
//! # Why a sidecar rather than the database file
//!
//! Locking the database itself would work, but the lock would then be tied
//! to a file descriptor the pager also reads and writes. On some platforms
//! closing *any* descriptor for a file drops that process's locks on it,
//! which makes the lifetime hard to reason about. A file that exists only
//! to be locked has one job.
//!
//! # Same process, different handles
//!
//! `flock` is per-descriptor, not per-process, so two `Db` handles in one
//! program each open the lock file and the second is refused — which is
//! what we want, since they would corrupt each other exactly as two
//! processes would.
//!
//! # Advisory, not mandatory
//!
//! A process that never asks for the lock is not stopped by it. This
//! protects against two copies of a program that both use Thalam — the
//! realistic accident — not against something deliberately writing to the
//! file behind your back. Nothing short of filesystem permissions does.

use std::fs::{File, OpenOptions};
use std::path::{Path, PathBuf};

use crate::error::{Error, Result};

/// Suffix for the lock file that sits beside a database.
pub const LOCK_SUFFIX: &str = "-lock";

/// An advisory exclusive lock on a database, released on drop.
#[derive(Debug)]
pub struct FileLock {
    /// Held open because the lock lives on the descriptor; dropping the
    /// file releases it.
    _file: File,
    path: PathBuf,
}

impl FileLock {
    /// Path of the lock file for a database.
    pub fn path_for(database: &Path) -> PathBuf {
        let mut path = database.as_os_str().to_os_string();
        path.push(LOCK_SUFFIX);
        PathBuf::from(path)
    }

    /// Take the lock, failing if another process holds it.
    ///
    /// Does not block. Waiting would turn a configuration mistake — two
    /// copies of a program running at once — into a hang, which is harder
    /// to diagnose than an error that names the file.
    pub fn acquire(database: &Path) -> Result<FileLock> {
        let path = Self::path_for(database);
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)?;

        match try_lock_exclusive(&file) {
            Ok(()) => Ok(FileLock { _file: file, path }),
            Err(e) => Err(Error::Locked {
                path: database.display().to_string(),
                reason: e.to_string(),
            }),
        }
    }

    /// The lock file's path.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for FileLock {
    fn drop(&mut self) {
        // The lock is released by closing the descriptor, which happens
        // when `_file` drops. The lock file itself is left behind on
        // purpose: removing it would race with another process that has
        // just opened it and is about to lock it, and an empty file costs
        // nothing.
    }
}

/// Take an exclusive, non-blocking lock.
///
/// `fs4` wraps `flock` on Unix and `LockFileEx` on Windows, which is why
/// this crate keeps `#![forbid(unsafe_code)]` instead of carving out an
/// exception for the FFI.
fn try_lock_exclusive(file: &File) -> std::io::Result<()> {
    use fs4::fs_std::FileExt;

    // Contention is reported as an error rather than a return value, so
    // there is no success case to distinguish.
    file.try_lock_exclusive()
}
