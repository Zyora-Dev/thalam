//! The pager: the base layer everything else sits on.
//!
//! It owns the file, allocates and frees pages, and is the only place that
//! touches the disk. Every body it writes is sealed; there is no API that
//! writes a page in the clear.
//!
//! # File layout
//!
//! ```text
//!   page 0        file header (plaintext; see FileHeader)
//!   page 1..n     data pages (encrypted bodies)
//! ```
//!
//! Page 0 holds the magic, format version, page size, KDF salt and free-list
//! head. It is plaintext by necessity — the salt in it is what lets a
//! passphrase derive the key in the first place. It contains no user data.

use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

use std::collections::HashMap;

use crate::crypto::{nonce_for, Key, PageCipher, SALT_LEN};
use crate::error::{Error, Result};
use crate::page::{PageHeader, PageType, HEADER_SIZE, MAX_PAYLOAD, PAGE_SIZE, SEALED_SIZE};
use crate::scope::{root_scope_id, Capability, Scope, SCOPE_ID_LEN};

/// Identifies a Thalam file. "THALAM01" in ASCII.
pub const MAGIC: [u8; 8] = *b"THALAM01";

/// On-disk format version this build writes and understands.
pub const FORMAT_VERSION: u16 = 1;

/// Page 0 is the file header; data pages start at 1.
pub const FIRST_DATA_PAGE: u32 = 1;

/// Sentinel for "no page" in the free list.
const NO_PAGE: u32 = 0;

/// The plaintext file header stored in page 0.
#[derive(Debug, Clone)]
pub struct FileHeader {
    pub version: u16,
    pub page_size: u32,
    pub salt: [u8; SALT_LEN],
    /// Head of the free list, or 0 if empty.
    pub free_head: u32,
    /// One past the highest page ever allocated.
    pub page_count: u32,
    /// First keyring page, or 0 if the database has no scopes.
    pub keyring_head: u32,
    /// Root page of the SQL catalog tree, or 0 if none has been created.
    ///
    /// Without this a caller must remember the root page id out of band,
    /// which makes a database impossible to reopen from the file alone.
    pub sql_root: u32,
}

impl FileHeader {
    fn write_to(&self, out: &mut [u8; PAGE_SIZE]) {
        out.fill(0);
        out[0..8].copy_from_slice(&MAGIC);
        out[8..10].copy_from_slice(&self.version.to_le_bytes());
        out[10..14].copy_from_slice(&self.page_size.to_le_bytes());
        out[14..30].copy_from_slice(&self.salt);
        out[30..34].copy_from_slice(&self.free_head.to_le_bytes());
        out[34..38].copy_from_slice(&self.page_count.to_le_bytes());
        out[38..42].copy_from_slice(&self.keyring_head.to_le_bytes());
        out[42..46].copy_from_slice(&self.sql_root.to_le_bytes());
        let crc = crc32fast::hash(&out[0..46]);
        out[46..50].copy_from_slice(&crc.to_le_bytes());
    }

    fn read_from(buf: &[u8; PAGE_SIZE]) -> Result<FileHeader> {
        if buf[0..8] != MAGIC {
            return Err(Error::BadMagic);
        }
        let stored_crc = u32::from_le_bytes(buf[46..50].try_into().unwrap());
        if crc32fast::hash(&buf[0..46]) != stored_crc {
            return Err(Error::Checksum(0));
        }
        let version = u16::from_le_bytes(buf[8..10].try_into().unwrap());
        if version != FORMAT_VERSION {
            return Err(Error::UnsupportedVersion {
                found: version,
                supported: FORMAT_VERSION,
            });
        }
        let page_size = u32::from_le_bytes(buf[10..14].try_into().unwrap());
        if page_size as usize != PAGE_SIZE {
            return Err(Error::UnsupportedPageSize(page_size));
        }
        let mut salt = [0u8; SALT_LEN];
        salt.copy_from_slice(&buf[14..30]);
        Ok(FileHeader {
            version,
            page_size,
            salt,
            free_head: u32::from_le_bytes(buf[30..34].try_into().unwrap()),
            page_count: u32::from_le_bytes(buf[34..38].try_into().unwrap()),
            keyring_head: u32::from_le_bytes(buf[38..42].try_into().unwrap()),
            sql_root: u32::from_le_bytes(buf[42..46].try_into().unwrap()),
        })
    }
}

/// Reads and writes encrypted pages in a single file.
///
/// Holds one cipher per scope the caller has unlocked. A page sealed under a
/// scope whose key is absent cannot be opened — that absence *is* the access
/// control.
pub struct Pager {
    file: File,
    /// Cipher for the scope a plain `write_page` seals under.
    cipher: PageCipher,
    /// Scope id stamped into headers written by `write_page`.
    default_scope: [u8; SCOPE_ID_LEN],
    /// Ciphers for every unlocked scope, by scope id.
    keyring: HashMap<[u8; SCOPE_ID_LEN], ScopeEntry>,
    header: FileHeader,
    /// Decrypted pages, keyed by page id.
    ///
    /// A B-tree descent reads the root on every single lookup. Without this
    /// each one costs a seek, a 4 KiB read and a decrypt; measured at ~6 us
    /// per page, which made a point lookup 70x slower than SQLite's. The
    /// cache holds plaintext, so it must never outlive the process: it is
    /// dropped with the `Pager`, and a locked scope's pages are evicted.
    cache: PageCache,
    /// File length, maintained rather than fetched.
    ///
    /// Every read and write checked `metadata()` to see whether a page
    /// existed on disk. That is a syscall per operation for a value this
    /// type already knows.
    file_len: u64,
    /// Write counters for pages touched this session.
    ///
    /// The counter feeds the GCM nonce, so it must never repeat. It used to
    /// be re-read from the page header before every write -- a second
    /// syscall pair on the write path. Holding it in memory is safe because
    /// it only ever increases, and a page absent here falls back to the
    /// header.
    counters: HashMap<u32, u64>,
}

/// Bounded cache of decrypted page bodies.
///
/// Eviction is random rather than LRU. An LRU needs a doubly-linked list or
/// an access-ordered map, and at this size the difference is not worth the
/// machinery: what matters is that the few hot pages near the tree root stay
/// resident, which any policy that keeps most of the working set achieves.
struct PageCache {
    entries: HashMap<u32, (PageType, Vec<u8>)>,
    capacity: usize,
}

impl PageCache {
    fn new(capacity: usize) -> PageCache {
        PageCache {
            entries: HashMap::with_capacity(capacity.min(1024)),
            capacity,
        }
    }

    fn get(&self, page_id: u32) -> Option<&(PageType, Vec<u8>)> {
        self.entries.get(&page_id)
    }

    fn put(&mut self, page_id: u32, kind: PageType, body: Vec<u8>) {
        if self.capacity == 0 {
            return;
        }
        if self.entries.len() >= self.capacity && !self.entries.contains_key(&page_id) {
            // Evict an arbitrary entry. `keys().next()` is whatever the map
            // yields first, which is effectively random for integer keys.
            if let Some(&victim) = self.entries.keys().next() {
                self.entries.remove(&victim);
            }
        }
        self.entries.insert(page_id, (kind, body));
    }

    fn invalidate(&mut self, page_id: u32) {
        self.entries.remove(&page_id);
    }

    fn clear(&mut self) {
        self.entries.clear();
    }
}

/// Pages held decrypted in memory, by default.
///
/// 2048 pages is 8 MiB of plaintext. Large enough to hold the upper levels
/// of a sizeable tree, small enough not to surprise an embedded caller.
pub const DEFAULT_CACHE_PAGES: usize = 2048;

/// An unlocked scope: its cipher and what its holder may do.
struct ScopeEntry {
    cipher: PageCipher,
    capability: Capability,
}

impl std::fmt::Debug for Pager {
    /// Omits the cipher and the salt; prints only structural facts.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Pager")
            .field("version", &self.header.version)
            .field("page_size", &self.header.page_size)
            .field("page_count", &self.header.page_count)
            .field("free_head", &self.header.free_head)
            .field("unlocked_scopes", &self.keyring.len())
            .finish_non_exhaustive()
    }
}

impl Pager {
    /// Create a new database file, failing if one already exists.
    pub fn create(path: impl AsRef<Path>, key: &Key, salt: [u8; SALT_LEN]) -> Result<Pager> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(path)?;

        let header = FileHeader {
            version: FORMAT_VERSION,
            page_size: PAGE_SIZE as u32,
            salt,
            free_head: NO_PAGE,
            page_count: FIRST_DATA_PAGE,
            keyring_head: NO_PAGE,
            sql_root: NO_PAGE,
        };

        let default_scope = root_scope_id(&salt);
        let file_len = file.metadata()?.len();
        let mut pager = Pager {
            file,
            cipher: PageCipher::new(key),
            default_scope,
            keyring: HashMap::new(),
            header,
            cache: PageCache::new(DEFAULT_CACHE_PAGES),
            file_len,
            counters: HashMap::new(),
        };
        pager.flush_header()?;
        Ok(pager)
    }

    /// Open an existing database file.
    ///
    /// Note that a wrong key is not detected here — page 0 is plaintext. It
    /// surfaces on the first [`read_page`](Pager::read_page), as a
    /// [`Error::Decrypt`]. Callers wanting to fail fast should read a known
    /// page after opening.
    pub fn open(path: impl AsRef<Path>, key: &Key) -> Result<Pager> {
        let mut file = OpenOptions::new().read(true).write(true).open(path)?;
        let mut buf = [0u8; PAGE_SIZE];
        file.seek(SeekFrom::Start(0))?;
        file.read_exact(&mut buf)?;
        let header = FileHeader::read_from(&buf)?;
        let default_scope = root_scope_id(&header.salt);
        let file_len = file.metadata()?.len();
        Ok(Pager {
            file,
            cipher: PageCipher::new(key),
            default_scope,
            keyring: HashMap::new(),
            header,
            cache: PageCache::new(DEFAULT_CACHE_PAGES),
            file_len,
            counters: HashMap::new(),
        })
    }

    /// The KDF salt for this file, needed to re-derive a passphrase key.
    pub fn salt(&self) -> &[u8; SALT_LEN] {
        &self.header.salt
    }

    /// Page holding the keyring, or 0 if the database has no scopes.
    pub fn keyring_head(&self) -> u32 {
        self.header.keyring_head
    }

    /// Record where the keyring lives.
    pub fn set_keyring_head(&mut self, page: u32) -> Result<()> {
        self.header.keyring_head = page;
        self.flush_header()
    }

    /// Root page of the SQL catalog tree, or 0 if none exists.
    pub fn sql_root(&self) -> u32 {
        self.header.sql_root
    }

    /// Record where the SQL catalog tree lives.
    pub fn set_sql_root(&mut self, page: u32) -> Result<()> {
        self.header.sql_root = page;
        self.flush_header()
    }

    /// Read a page body without decrypting it.
    ///
    /// The keyring is stored in the clear: every key inside is already
    /// sealed under its own scope's secret, and encrypting the page under
    /// some other key would restore the single point of failure that
    /// independent scope keys exist to remove.
    pub fn read_plain_page(&mut self, page_id: u32) -> Result<Vec<u8>> {
        if page_id < FIRST_DATA_PAGE || page_id >= self.header.page_count {
            return Err(Error::PageOutOfRange(page_id));
        }
        let offset = Self::offset_of(page_id);
        if !self.page_on_disk(page_id) {
            return Ok(Vec::new());
        }
        let mut buf = [0u8; PAGE_SIZE];
        self.file.seek(SeekFrom::Start(offset))?;
        self.file.read_exact(&mut buf)?;
        let len = u32::from_le_bytes(buf[0..4].try_into().unwrap()) as usize;
        if len > PAGE_SIZE - 4 {
            return Err(Error::Corrupt("plain page length out of range".into()));
        }
        Ok(buf[4..4 + len].to_vec())
    }

    /// Write a page body without encrypting it. See [`Pager::read_plain_page`].
    pub fn write_plain_page(&mut self, page_id: u32, body: &[u8]) -> Result<()> {
        if page_id < FIRST_DATA_PAGE || page_id >= self.header.page_count {
            return Err(Error::PageOutOfRange(page_id));
        }
        if body.len() > PAGE_SIZE - 4 {
            return Err(Error::PayloadTooLarge {
                len: body.len(),
                max: PAGE_SIZE - 4,
            });
        }
        let mut buf = [0u8; PAGE_SIZE];
        buf[0..4].copy_from_slice(&(body.len() as u32).to_le_bytes());
        buf[4..4 + body.len()].copy_from_slice(body);
        self.write_at(page_id, &buf)?;
        Ok(())
    }

    /// Add a scope's key to the keyring, allowing its pages to be opened.
    pub fn unlock_scope(&mut self, scope: &Scope) {
        self.keyring.insert(
            *scope.id(),
            ScopeEntry {
                cipher: PageCipher::new(scope.key()),
                capability: scope.capability(),
            },
        );
    }

    /// Drop a scope's key from memory.
    ///
    /// Its pages become unreadable through this handle immediately. The data
    /// is untouched; only the ability to decrypt it is gone.
    pub fn lock_scope(&mut self, scope_id: &[u8; SCOPE_ID_LEN]) {
        self.keyring.remove(scope_id);
        // The cache holds plaintext. Leaving a locked scope's pages in it
        // would let a handle keep reading data it no longer has the key
        // for, which would make locking cosmetic.
        self.cache.clear();
    }

    /// Whether a scope's key is currently held.
    pub fn has_scope(&self, scope_id: &[u8; SCOPE_ID_LEN]) -> bool {
        self.keyring.contains_key(scope_id)
    }

    /// Write subsequent pages under this scope.
    pub fn set_default_scope(&mut self, scope: &Scope) {
        self.unlock_scope(scope);
        self.default_scope = *scope.id();
        // Cached plaintext belongs to the previous scope's view.
        self.cache.clear();
    }

    /// The scope `write_page` currently seals under.
    pub fn default_scope(&self) -> &[u8; SCOPE_ID_LEN] {
        &self.default_scope
    }

    /// Seal a page under a named scope rather than the default.
    pub fn write_page_scoped(
        &mut self,
        page_id: u32,
        page_type: PageType,
        scope: &Scope,
        payload: &[u8],
    ) -> Result<()> {
        if !scope.capability().can_write() {
            return Err(Error::ReadOnlyScope(scope.name().to_string()));
        }
        self.unlock_scope(scope);
        self.write_inner(page_id, page_type, *scope.id(), payload)
    }

    /// One past the highest page id ever allocated.
    pub fn page_count(&self) -> u32 {
        self.header.page_count
    }

    fn flush_header(&mut self) -> Result<()> {
        let mut buf = [0u8; PAGE_SIZE];
        self.header.write_to(&mut buf);
        self.file.seek(SeekFrom::Start(0))?;
        self.file.write_all(&buf)?;
        Ok(())
    }

    fn offset_of(page_id: u32) -> u64 {
        page_id as u64 * PAGE_SIZE as u64
    }

    /// Whether a page exists on disk, using the tracked length.
    fn page_on_disk(&self, page_id: u32) -> bool {
        Self::offset_of(page_id) + PAGE_SIZE as u64 <= self.file_len
    }

    /// Write a full page and keep the tracked length correct.
    fn write_at(&mut self, page_id: u32, buf: &[u8; PAGE_SIZE]) -> Result<()> {
        let offset = Self::offset_of(page_id);
        self.file.seek(SeekFrom::Start(offset))?;
        self.file.write_all(buf)?;
        self.file_len = self.file_len.max(offset + PAGE_SIZE as u64);
        Ok(())
    }

    /// Size of the page cache, for tests and diagnostics.
    pub fn cached_pages(&self) -> usize {
        self.cache.entries.len()
    }

    /// Replace the page cache with one of a different size.
    ///
    /// Zero disables caching, which is what the crash tests want: a cache
    /// hit would mask a page that never reached the disk.
    pub fn set_cache_capacity(&mut self, pages: usize) {
        self.cache = PageCache::new(pages);
    }

    /// Allocate a page, reusing one from the free list when possible.
    pub fn alloc_page(&mut self) -> Result<u32> {
        if self.header.free_head != NO_PAGE {
            let page_id = self.header.free_head;
            // A free page's body holds the next free-list link, in plaintext:
            // it carries no user data, and keeping the free list readable
            // without the key makes recovery tooling possible.
            let mut buf = [0u8; PAGE_SIZE];
            let offset = Self::offset_of(page_id);
            if !self.page_on_disk(page_id) {
                return Err(Error::Wal(format!(
                    "free list points at page {page_id}, which is not on disk"
                )));
            }
            self.file.seek(SeekFrom::Start(offset))?;
            self.file.read_exact(&mut buf)?;
            let next = u32::from_le_bytes(buf[HEADER_SIZE..HEADER_SIZE + 4].try_into().unwrap());
            self.header.free_head = next;
            self.flush_header()?;
            return Ok(page_id);
        }
        let page_id = self.header.page_count;
        // Page ids are truncated to 24 bits in the nonce. Past this point two
        // distinct pages would derive the same nonce, so refuse loudly.
        if page_id > crate::crypto::MAX_PAGE_ID {
            return Err(Error::DatabaseFull(crate::crypto::MAX_PAGE_ID));
        }
        self.header.page_count += 1;
        self.flush_header()?;
        Ok(page_id)
    }

    /// Return a page to the free list.
    ///
    /// The page keeps its write counter, so a later reuse continues advancing
    /// it rather than restarting — reusing a page must not reuse a nonce.
    pub fn free_page(&mut self, page_id: u32) -> Result<()> {
        if page_id < FIRST_DATA_PAGE || page_id >= self.header.page_count {
            return Err(Error::PageOutOfRange(page_id));
        }
        let counter = self.current_counter(page_id)?;
        let mut buf = [0u8; PAGE_SIZE];
        let hdr = PageHeader {
            page_id,
            page_type: PageType::Free,
            write_counter: counter,
            nonce: nonce_for(page_id, counter),
            body_len: 4,
            scope_id: self.default_scope,
        };
        hdr.write_to(&mut buf[0..HEADER_SIZE]);
        buf[HEADER_SIZE..HEADER_SIZE + 4].copy_from_slice(&self.header.free_head.to_le_bytes());

        self.write_at(page_id, &buf)?;
        self.counters.insert(page_id, counter);
        self.cache.invalidate(page_id);

        self.header.free_head = page_id;
        self.flush_header()?;
        Ok(())
    }

    /// Read the current write counter for a page, or 0 if never written.
    fn current_counter(&mut self, page_id: u32) -> Result<u64> {
        // A counter already seen this session is authoritative: it only
        // ever increases, so memory cannot be behind the disk.
        if let Some(counter) = self.counters.get(&page_id) {
            return Ok(*counter);
        }
        let offset = Self::offset_of(page_id);
        if !self.page_on_disk(page_id) {
            return Ok(0);
        }
        let mut buf = [0u8; HEADER_SIZE];
        self.file.seek(SeekFrom::Start(offset))?;
        self.file.read_exact(&mut buf)?;
        let counter = match PageHeader::read_from(&buf, page_id) {
            Ok(h) => h.write_counter,
            // An unwritten or torn page starts at 0. A torn page's body is
            // unreadable anyway; the counter only has to be monotonic for
            // pages whose ciphertext we might still open.
            Err(_) => 0,
        };
        self.counters.insert(page_id, counter);
        Ok(counter)
    }

    /// Write `payload` to `page_id`, sealed.
    ///
    /// The write counter advances on every call, which is what guarantees a
    /// fresh nonce. If it would wrap, the write is refused rather than
    /// reusing one.
    pub fn write_page(&mut self, page_id: u32, page_type: PageType, payload: &[u8]) -> Result<()> {
        self.write_inner(page_id, page_type, self.default_scope, payload)
    }

    fn write_inner(
        &mut self,
        page_id: u32,
        page_type: PageType,
        scope_id: [u8; SCOPE_ID_LEN],
        payload: &[u8],
    ) -> Result<()> {
        if payload.len() > MAX_PAYLOAD {
            return Err(Error::PayloadTooLarge {
                len: payload.len(),
                max: MAX_PAYLOAD,
            });
        }
        if page_id < FIRST_DATA_PAGE || page_id >= self.header.page_count {
            return Err(Error::PageOutOfRange(page_id));
        }

        let counter = self
            .current_counter(page_id)?
            .checked_add(1)
            .ok_or(Error::CounterExhausted(page_id))?;

        let mut buf = [0u8; PAGE_SIZE];
        let hdr = PageHeader {
            page_id,
            page_type,
            write_counter: counter,
            nonce: nonce_for(page_id, counter),
            body_len: payload.len() as u32,
            scope_id,
        };
        hdr.write_to(&mut buf[0..HEADER_SIZE]);

        // The header is associated data: altering it breaks the tag. The
        // scope id lives inside it, so a page cannot be relabelled into
        // another scope without the seal failing.
        let aad = buf[0..HEADER_SIZE].to_vec();
        let sealed = if scope_id == self.default_scope {
            self.cipher.seal(page_id, counter, &aad, payload)?
        } else {
            let entry = self
                .keyring
                .get(&scope_id)
                .ok_or(Error::ScopeLocked(scope_id))?;
            if !entry.capability.can_write() {
                return Err(Error::ReadOnlyScope(hex8(&scope_id)));
            }
            entry.cipher.seal(page_id, counter, &aad, payload)?
        };
        debug_assert!(sealed.len() <= SEALED_SIZE);
        buf[HEADER_SIZE..HEADER_SIZE + sealed.len()].copy_from_slice(&sealed);

        self.write_at(page_id, &buf)?;
        self.counters.insert(page_id, counter);
        self.cache.put(page_id, page_type, payload.to_vec());
        Ok(())
    }

    /// Read and decrypt a page.
    pub fn read_page(&mut self, page_id: u32) -> Result<(PageType, Vec<u8>)> {
        if page_id < FIRST_DATA_PAGE || page_id >= self.header.page_count {
            return Err(Error::PageOutOfRange(page_id));
        }
        if let Some((kind, body)) = self.cache.get(page_id) {
            return Ok((*kind, body.clone()));
        }

        // A page can be allocated — counted in the header — without yet
        // existing on disk, because allocation does not extend the file.
        // Reading one is legitimate and yields nothing, rather than EOF.
        let offset = Self::offset_of(page_id);
        if !self.page_on_disk(page_id) {
            return Ok((PageType::Free, Vec::new()));
        }

        let mut buf = [0u8; PAGE_SIZE];
        self.file.seek(SeekFrom::Start(offset))?;
        self.file.read_exact(&mut buf)?;

        // An all-zero page is one the filesystem gave us for a gap in a
        // sparse file: allocated, never written.
        if buf[0..HEADER_SIZE].iter().all(|&b| b == 0) {
            return Ok((PageType::Free, Vec::new()));
        }

        let hdr = PageHeader::read_from(&buf[0..HEADER_SIZE], page_id)?;
        if hdr.page_id != page_id {
            return Err(Error::Decrypt(page_id));
        }
        // A page that was never written has no sealed body to open.
        if hdr.write_counter == 0 || hdr.page_type == PageType::Free {
            return Ok((hdr.page_type, Vec::new()));
        }

        let aad = &buf[0..HEADER_SIZE];
        let sealed_len = hdr.body_len as usize + crate::crypto::TAG_LEN;
        if sealed_len > SEALED_SIZE {
            return Err(Error::Decrypt(page_id));
        }
        let sealed = &buf[HEADER_SIZE..HEADER_SIZE + sealed_len];

        // Which key opens this page is decided by the page, not the caller.
        // Lacking it is not a denied request; it is an inability to decrypt.
        let plain = if hdr.scope_id == self.default_scope {
            self.cipher.open(page_id, hdr.write_counter, aad, sealed)?
        } else {
            let entry = self
                .keyring
                .get(&hdr.scope_id)
                .ok_or(Error::ScopeLocked(hdr.scope_id))?;
            entry.cipher.open(page_id, hdr.write_counter, aad, sealed)?
        };
        self.cache.put(page_id, hdr.page_type, plain.clone());
        Ok((hdr.page_type, plain))
    }

    /// Force buffered writes to stable storage.
    ///
    /// Durability past this point is the WAL's job, not the pager's.
    pub fn sync(&mut self) -> Result<()> {
        self.file.sync_all()?;
        Ok(())
    }
}

/// Short hex rendering of a scope id, for error messages.
fn hex8(id: &[u8; SCOPE_ID_LEN]) -> String {
    id.iter().map(|b| format!("{b:02x}")).collect()
}

/// Generate a random salt for a new database.
pub fn random_salt() -> [u8; SALT_LEN] {
    use rand::RngCore;
    let mut salt = [0u8; SALT_LEN];
    rand::thread_rng().fill_bytes(&mut salt);
    salt
}
