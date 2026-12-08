//! On-disk page layout.
//!
//! A page is 4 KiB. The first 48 bytes are a plaintext header; the rest is
//! the sealed body. The header is plaintext because the pager must know the
//! page id and write counter *before* it can derive the nonce to decrypt the
//! body. It is not unprotected: the header is passed to AES-GCM as
//! associated data, so altering it breaks the body's authentication tag.
//!
//! ```text
//!   offset  size  field
//!   ------  ----  -----------------------------------------------
//!        0     4  page_id          u32 le
//!        4     1  page_type        u8   (see PageType)
//!        5     3  reserved         zero
//!        8     8  write_counter    u64 le  -- nonce input
//!       16    12  nonce            derived, stored for verification
//!       28     4  body_len         u32 le  -- plaintext length
//!       32     8  scope_id         which scope's key seals this page
//!       40     4  header_crc       u32 le  -- CRC32 of bytes 0..40
//!       44     4  reserved         zero
//!       48  4048  sealed body      ciphertext || 16-byte GCM tag
//! ```
//!
//! The `scope_id` is a salted hash of the scope's name, never key material.
//! It tells the pager which key a page expects. A reader who lacks that key
//! learns only that the page belongs to *some* scope, not which one — the
//! names themselves are nowhere in the file.
//!
//! The usable payload is 4048 - 16 = 4032 bytes.

use crate::crypto::{NONCE_LEN, TAG_LEN};
use crate::error::{Error, Result};
use crate::scope::SCOPE_ID_LEN;

/// Page size in bytes. Fixed at 4 KiB: it matches the OS page size and the
/// common filesystem block size, which keeps a page write to a single I/O.
pub const PAGE_SIZE: usize = 4096;

/// Size of the plaintext page header.
pub const HEADER_SIZE: usize = 48;

/// Bytes available for the sealed body, including the GCM tag.
pub const SEALED_SIZE: usize = PAGE_SIZE - HEADER_SIZE;

/// Maximum plaintext payload a single page can hold.
pub const MAX_PAYLOAD: usize = SEALED_SIZE - TAG_LEN;

/// What a page contains.
///
/// The pager itself only distinguishes `Free` from everything else. Higher
/// layers — and extensions such as the vector index addon — claim their own
/// discriminants, which is what lets an addon store pages the core engine
/// does not need to understand.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum PageType {
    /// On the free list, available for reuse.
    Free = 0,
    /// B-tree interior node.
    BTreeInterior = 1,
    /// B-tree leaf node.
    BTreeLeaf = 2,
    /// Continuation page for a value too large to fit inline.
    Overflow = 3,
    /// Reserved for extensions (vector indexes and similar).
    Extension(u8),
}

impl PageType {
    pub fn to_byte(self) -> u8 {
        match self {
            PageType::Free => 0,
            PageType::BTreeInterior => 1,
            PageType::BTreeLeaf => 2,
            PageType::Overflow => 3,
            PageType::Extension(n) => n,
        }
    }

    pub fn from_byte(b: u8) -> PageType {
        match b {
            0 => PageType::Free,
            1 => PageType::BTreeInterior,
            2 => PageType::BTreeLeaf,
            3 => PageType::Overflow,
            n => PageType::Extension(n),
        }
    }

    /// Discriminants below this are reserved for the core engine.
    pub const EXTENSION_BASE: u8 = 64;
}

/// The plaintext header of a page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PageHeader {
    pub page_id: u32,
    pub page_type: PageType,
    pub write_counter: u64,
    pub nonce: [u8; NONCE_LEN],
    pub body_len: u32,
    /// Which scope's key seals this page's body.
    pub scope_id: [u8; SCOPE_ID_LEN],
}

impl PageHeader {
    /// Serialize into the first [`HEADER_SIZE`] bytes of `out`, computing the
    /// CRC over the preceding fields.
    pub fn write_to(&self, out: &mut [u8]) {
        debug_assert!(out.len() >= HEADER_SIZE);
        out[0..4].copy_from_slice(&self.page_id.to_le_bytes());
        out[4] = self.page_type.to_byte();
        out[5..8].fill(0);
        out[8..16].copy_from_slice(&self.write_counter.to_le_bytes());
        out[16..28].copy_from_slice(&self.nonce);
        out[28..32].copy_from_slice(&self.body_len.to_le_bytes());
        out[32..40].copy_from_slice(&self.scope_id);
        let crc = crc32fast::hash(&out[0..40]);
        out[40..44].copy_from_slice(&crc.to_le_bytes());
        out[44..48].fill(0);
    }

    /// Parse a header, verifying its CRC.
    ///
    /// The CRC catches accidental corruption cheaply — a torn write or a bad
    /// sector — without needing the key. Deliberate tampering is caught later
    /// by GCM, which this cannot substitute for.
    pub fn read_from(buf: &[u8], expect_page_id: u32) -> Result<PageHeader> {
        debug_assert!(buf.len() >= HEADER_SIZE);
        let stored_crc = u32::from_le_bytes(buf[40..44].try_into().unwrap());
        if crc32fast::hash(&buf[0..40]) != stored_crc {
            return Err(Error::Checksum(expect_page_id));
        }
        let mut nonce = [0u8; NONCE_LEN];
        nonce.copy_from_slice(&buf[16..28]);
        let mut scope_id = [0u8; SCOPE_ID_LEN];
        scope_id.copy_from_slice(&buf[32..40]);
        Ok(PageHeader {
            page_id: u32::from_le_bytes(buf[0..4].try_into().unwrap()),
            page_type: PageType::from_byte(buf[4]),
            write_counter: u64::from_le_bytes(buf[8..16].try_into().unwrap()),
            nonce,
            body_len: u32::from_le_bytes(buf[28..32].try_into().unwrap()),
            scope_id,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> PageHeader {
        PageHeader {
            page_id: 42,
            page_type: PageType::BTreeLeaf,
            write_counter: 7,
            nonce: crate::crypto::nonce_for(42, 7),
            body_len: 128,
            scope_id: [3u8; SCOPE_ID_LEN],
        }
    }

    #[test]
    fn sizes_are_consistent() {
        assert_eq!(PAGE_SIZE, 4096);
        assert_eq!(HEADER_SIZE + SEALED_SIZE, PAGE_SIZE);
        assert_eq!(MAX_PAYLOAD, 4032);
    }

    #[test]
    fn header_roundtrips() {
        let h = sample();
        let mut buf = [0u8; HEADER_SIZE];
        h.write_to(&mut buf);
        assert_eq!(PageHeader::read_from(&buf, 42).unwrap(), h);
    }

    #[test]
    fn corrupt_header_fails_crc() {
        let mut buf = [0u8; HEADER_SIZE];
        sample().write_to(&mut buf);
        buf[0] ^= 0xFF;
        assert!(matches!(
            PageHeader::read_from(&buf, 42),
            Err(Error::Checksum(42))
        ));
    }

    #[test]
    fn page_type_roundtrips() {
        for t in [
            PageType::Free,
            PageType::BTreeInterior,
            PageType::BTreeLeaf,
            PageType::Overflow,
            PageType::Extension(64),
            PageType::Extension(200),
        ] {
            assert_eq!(PageType::from_byte(t.to_byte()), t);
        }
    }
}
