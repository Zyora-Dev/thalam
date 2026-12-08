//! Write-ahead log.
//!
//! This is the layer that makes a crash survivable. The rule it enforces is
//! the one every durable database rests on: **a change reaches the log, and
//! the log reaches stable storage, before the change reaches the database
//! file.** If the process dies at any point, the log holds enough to put the
//! file back into a consistent state.
//!
//! # What is logged
//!
//! Full page images, not deltas. Deltas are smaller; full images are easier
//! to make correct, and each record stands alone, which matters when you are
//! recovering from a file that may be truncated mid-record. For a v0 where
//! correctness is the entire point, that trade is the right way round.
//!
//! # Record layout
//!
//! ```text
//!   offset  size  field
//!        0     8  lsn              u64 le  -- nonce input
//!        8     4  page_id          u32 le
//!       12     1  kind             u8      (see RecordKind)
//!       13     1  page_type        u8
//!       14     2  reserved
//!       16     4  body_len         u32 le  -- plaintext length
//!       20     4  header_crc       u32 le  -- CRC32 over bytes 0..20
//!       24     n  sealed body      ciphertext || 16-byte GCM tag
//! ```
//!
//! The 24-byte record header is plaintext for the same reason the page header
//! is: recovery must read the LSN to derive the nonce before it can decrypt
//! anything. As with pages, it is bound to the body as associated data, so
//! altering it breaks authentication.
//!
//! # Crash semantics
//!
//! A commit record is durable only once `sync` has returned. Recovery replays
//! every record up to the last complete commit and discards anything after
//! it: a transaction that was mid-flight when the power failed leaves no
//! trace. Partial records at the tail — the normal result of a crash during
//! append — are detected by the header CRC or by a short read, and truncated.

use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use crate::crypto::{Key, PageCipher, TAG_LEN};
use crate::error::{Error, Result};
use crate::page::{PageType, MAX_PAYLOAD};

/// Identifies a Thalam WAL. "THALAMWL" in ASCII.
pub const WAL_MAGIC: [u8; 8] = *b"THALAMWL";

/// WAL format version.
pub const WAL_VERSION: u16 = 1;

/// Size of the WAL file header.
pub const WAL_HEADER_SIZE: usize = 32;

/// Size of a record's plaintext header.
pub const REC_HEADER_SIZE: usize = 24;

/// What a WAL record represents.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum RecordKind {
    /// A full page image written inside a transaction.
    PageImage = 1,
    /// Marks every preceding record as committed and durable.
    Commit = 2,
    /// Marks the log as applied to the database file up to this point.
    Checkpoint = 3,
}

impl RecordKind {
    fn from_byte(b: u8) -> Result<RecordKind> {
        match b {
            1 => Ok(RecordKind::PageImage),
            2 => Ok(RecordKind::Commit),
            3 => Ok(RecordKind::Checkpoint),
            n => Err(Error::Wal(format!("unknown record kind {n}"))),
        }
    }
}

/// A decoded WAL record.
#[derive(Debug, Clone)]
pub struct Record {
    pub lsn: u64,
    pub page_id: u32,
    pub kind: RecordKind,
    pub page_type: PageType,
    pub body: Vec<u8>,
}

/// The write-ahead log.
pub struct Wal {
    file: File,
    path: PathBuf,
    cipher: PageCipher,
    /// LSN the next appended record will carry.
    next_lsn: u64,
    /// Byte offset the next record will be written at.
    write_offset: u64,
    /// LSN of the last durable commit, or 0 if none.
    last_commit_lsn: u64,
}

impl std::fmt::Debug for Wal {
    /// Omits the cipher.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Wal")
            .field("path", &self.path)
            .field("next_lsn", &self.next_lsn)
            .field("last_commit_lsn", &self.last_commit_lsn)
            .finish_non_exhaustive()
    }
}

impl Wal {
    /// Open the log at `path`, creating it if absent.
    ///
    /// An existing log is scanned to find the tail: the next LSN, the append
    /// offset, and the last durable commit. A torn record at the end is
    /// discarded, which is the normal outcome of a crash during append.
    pub fn open(path: impl AsRef<Path>, key: &Key) -> Result<Wal> {
        let path = path.as_ref().to_path_buf();
        let exists = path.exists();
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)?;

        if !exists || file.metadata()?.len() < WAL_HEADER_SIZE as u64 {
            let mut hdr = [0u8; WAL_HEADER_SIZE];
            hdr[0..8].copy_from_slice(&WAL_MAGIC);
            hdr[8..10].copy_from_slice(&WAL_VERSION.to_le_bytes());
            let crc = crc32fast::hash(&hdr[0..10]);
            hdr[10..14].copy_from_slice(&crc.to_le_bytes());
            file.set_len(0)?;
            file.seek(SeekFrom::Start(0))?;
            file.write_all(&hdr)?;
            file.sync_all()?;
            return Ok(Wal {
                file,
                path,
                cipher: PageCipher::new(key),
                next_lsn: 1,
                write_offset: WAL_HEADER_SIZE as u64,
                last_commit_lsn: 0,
            });
        }

        let mut hdr = [0u8; WAL_HEADER_SIZE];
        file.seek(SeekFrom::Start(0))?;
        file.read_exact(&mut hdr)?;
        if hdr[0..8] != WAL_MAGIC {
            return Err(Error::Wal("bad magic".into()));
        }
        let stored = u32::from_le_bytes(hdr[10..14].try_into().unwrap());
        if crc32fast::hash(&hdr[0..10]) != stored {
            return Err(Error::Wal("header checksum mismatch".into()));
        }
        let version = u16::from_le_bytes(hdr[8..10].try_into().unwrap());
        if version != WAL_VERSION {
            return Err(Error::Wal(format!("unsupported wal version {version}")));
        }

        let mut wal = Wal {
            file,
            path,
            cipher: PageCipher::new(key),
            next_lsn: 1,
            write_offset: WAL_HEADER_SIZE as u64,
            last_commit_lsn: 0,
        };
        wal.scan_tail()?;
        Ok(wal)
    }

    /// Walk the log from the start, establishing where it ends.
    ///
    /// Stops at the first record that does not parse cleanly, which is how a
    /// torn tail is detected, and truncates the file there so the next append
    /// does not land after garbage.
    fn scan_tail(&mut self) -> Result<()> {
        let len = self.file.metadata()?.len();
        let mut offset = WAL_HEADER_SIZE as u64;
        let mut next_lsn = 1u64;
        let mut last_commit = 0u64;

        loop {
            if offset + REC_HEADER_SIZE as u64 > len {
                break;
            }
            let mut rh = [0u8; REC_HEADER_SIZE];
            self.file.seek(SeekFrom::Start(offset))?;
            if self.file.read_exact(&mut rh).is_err() {
                break;
            }
            let stored = u32::from_le_bytes(rh[20..24].try_into().unwrap());
            if crc32fast::hash(&rh[0..20]) != stored {
                break; // torn header
            }
            let lsn = u64::from_le_bytes(rh[0..8].try_into().unwrap());
            let body_len = u32::from_le_bytes(rh[16..20].try_into().unwrap()) as usize;
            if body_len > MAX_PAYLOAD {
                break;
            }
            let sealed_len = body_len + TAG_LEN;
            let total = REC_HEADER_SIZE as u64 + sealed_len as u64;
            if offset + total > len {
                break; // torn body
            }

            // The header parses, but only authentication proves the body is
            // whole. A record that fails here is treated as the tail.
            let mut sealed = vec![0u8; sealed_len];
            self.file
                .seek(SeekFrom::Start(offset + REC_HEADER_SIZE as u64))?;
            if self.file.read_exact(&mut sealed).is_err() {
                break;
            }
            if self.cipher.open(0, lsn, &rh, &sealed).is_err() {
                break;
            }

            let kind = match RecordKind::from_byte(rh[12]) {
                Ok(k) => k,
                Err(_) => break,
            };
            if kind == RecordKind::Commit {
                last_commit = lsn;
            }
            next_lsn = lsn + 1;
            offset += total;
        }

        // Drop anything past the last intact record.
        if offset < len {
            self.file.set_len(offset)?;
            self.file.sync_all()?;
        }

        self.next_lsn = next_lsn;
        self.write_offset = offset;
        self.last_commit_lsn = last_commit;
        Ok(())
    }

    /// LSN the next appended record will carry.
    pub fn next_lsn(&self) -> u64 {
        self.next_lsn
    }

    /// LSN of the last durable commit, or 0 if the log holds none.
    pub fn last_commit_lsn(&self) -> u64 {
        self.last_commit_lsn
    }

    /// Append a record. Does **not** sync; call [`Wal::sync`] for durability.
    fn append(
        &mut self,
        page_id: u32,
        kind: RecordKind,
        page_type: PageType,
        body: &[u8],
    ) -> Result<u64> {
        if body.len() > MAX_PAYLOAD {
            return Err(Error::PayloadTooLarge {
                len: body.len(),
                max: MAX_PAYLOAD,
            });
        }
        let lsn = self.next_lsn;

        let mut rh = [0u8; REC_HEADER_SIZE];
        rh[0..8].copy_from_slice(&lsn.to_le_bytes());
        rh[8..12].copy_from_slice(&page_id.to_le_bytes());
        rh[12] = kind as u8;
        rh[13] = page_type.to_byte();
        rh[16..20].copy_from_slice(&(body.len() as u32).to_le_bytes());
        let crc = crc32fast::hash(&rh[0..20]);
        rh[20..24].copy_from_slice(&crc.to_le_bytes());

        // Stream 0, LSN as counter: the WAL domain keeps this disjoint from
        // every page nonce.
        let sealed = self.cipher.seal(0, lsn, &rh, body)?;
        debug_assert_eq!(sealed.len(), body.len() + TAG_LEN);

        let mut buf = Vec::with_capacity(REC_HEADER_SIZE + sealed.len());
        buf.extend_from_slice(&rh);
        buf.extend_from_slice(&sealed);

        self.file.seek(SeekFrom::Start(self.write_offset))?;
        self.file.write_all(&buf)?;
        self.write_offset += buf.len() as u64;
        self.next_lsn += 1;
        Ok(lsn)
    }

    /// Log a full page image.
    pub fn log_page(&mut self, page_id: u32, page_type: PageType, body: &[u8]) -> Result<u64> {
        self.append(page_id, RecordKind::PageImage, page_type, body)
    }

    /// Append a commit record and force the whole log to stable storage.
    ///
    /// Everything logged before this call is durable once it returns. This is
    /// the only point at which that is true.
    pub fn commit(&mut self) -> Result<u64> {
        let lsn = self.append(0, RecordKind::Commit, PageType::Free, &[])?;
        self.sync()?;
        self.last_commit_lsn = lsn;
        Ok(lsn)
    }

    /// Append a checkpoint record, marking the log applied to the data file.
    pub fn checkpoint(&mut self) -> Result<u64> {
        let lsn = self.append(0, RecordKind::Checkpoint, PageType::Free, &[])?;
        self.sync()?;
        Ok(lsn)
    }

    /// Force buffered appends to stable storage.
    pub fn sync(&mut self) -> Result<()> {
        self.file.sync_all()?;
        Ok(())
    }

    /// Read every record up to and including the last durable commit.
    ///
    /// Records after it belong to a transaction that never committed and are
    /// deliberately excluded: replaying them would resurrect a write the
    /// caller was never told had succeeded.
    pub fn records_to_replay(&mut self) -> Result<Vec<Record>> {
        let mut out = Vec::new();
        if self.last_commit_lsn == 0 {
            return Ok(out);
        }
        let len = self.file.metadata()?.len();
        let mut offset = WAL_HEADER_SIZE as u64;

        while offset + REC_HEADER_SIZE as u64 <= len {
            let mut rh = [0u8; REC_HEADER_SIZE];
            self.file.seek(SeekFrom::Start(offset))?;
            self.file.read_exact(&mut rh)?;
            let stored = u32::from_le_bytes(rh[20..24].try_into().unwrap());
            if crc32fast::hash(&rh[0..20]) != stored {
                break;
            }
            let lsn = u64::from_le_bytes(rh[0..8].try_into().unwrap());
            let page_id = u32::from_le_bytes(rh[8..12].try_into().unwrap());
            let kind = RecordKind::from_byte(rh[12])?;
            let page_type = PageType::from_byte(rh[13]);
            let body_len = u32::from_le_bytes(rh[16..20].try_into().unwrap()) as usize;
            let sealed_len = body_len + TAG_LEN;
            if offset + REC_HEADER_SIZE as u64 + sealed_len as u64 > len {
                break;
            }

            let mut sealed = vec![0u8; sealed_len];
            self.file
                .seek(SeekFrom::Start(offset + REC_HEADER_SIZE as u64))?;
            self.file.read_exact(&mut sealed)?;
            let body = self.cipher.open(0, lsn, &rh, &sealed)?;

            if lsn > self.last_commit_lsn {
                break;
            }
            out.push(Record {
                lsn,
                page_id,
                kind,
                page_type,
                body,
            });
            offset += REC_HEADER_SIZE as u64 + sealed_len as u64;
        }
        Ok(out)
    }

    /// Discard the log and start a fresh one.
    ///
    /// Called after a checkpoint has applied every record to the data file
    /// and that file has been synced. Doing this before the data file is
    /// durable would lose the only copy of those changes.
    pub fn reset(&mut self) -> Result<()> {
        let mut hdr = [0u8; WAL_HEADER_SIZE];
        hdr[0..8].copy_from_slice(&WAL_MAGIC);
        hdr[8..10].copy_from_slice(&WAL_VERSION.to_le_bytes());
        let crc = crc32fast::hash(&hdr[0..10]);
        hdr[10..14].copy_from_slice(&crc.to_le_bytes());

        self.file.set_len(0)?;
        self.file.seek(SeekFrom::Start(0))?;
        self.file.write_all(&hdr)?;
        self.file.sync_all()?;

        // next_lsn deliberately keeps advancing. Restarting it would reuse
        // (Wal, 0, lsn) nonces under the same key.
        self.write_offset = WAL_HEADER_SIZE as u64;
        self.last_commit_lsn = 0;
        Ok(())
    }

    /// Path of the log file.
    pub fn path(&self) -> &Path {
        &self.path
    }
}
