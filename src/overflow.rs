//! Values too large for one page.
//!
//! A page body holds [`MAX_PAYLOAD`] bytes, and a B-tree node has to fit
//! several entries inside that, so anything approaching a page has to live
//! elsewhere. A 1536-dimension float32 embedding is 6 KiB on its own —
//! larger than the whole page — so vectors cannot be stored inline at all.
//!
//! An oversized value is written to a chain of overflow pages, and the leaf
//! stores a small reference instead:
//!
//! ```text
//!   leaf entry ──► OverflowRef { first_page, total_len }
//!                       │
//!                       ▼
//!                  ┌─────────┐    ┌─────────┐    ┌─────────┐
//!                  │ next ──►│───►│ next ──►│───►│ next=0  │
//!                  │ bytes   │    │ bytes   │    │ bytes   │
//!                  └─────────┘    └─────────┘    └─────────┘
//! ```
//!
//! Each overflow page is sealed like any other, so a large value is no less
//! protected than a small one. The chain link is inside the encrypted body,
//! not the plaintext header: a reader without the key learns the page is an
//! overflow page and nothing else, not which pages belong together.

use crate::db::Db;
use crate::error::{Error, Result};
use crate::page::{PageType, MAX_PAYLOAD};

/// Bytes of each overflow page given to the chain link.
const LINK_SIZE: usize = 4;

/// Payload one overflow page carries.
pub const CHUNK_SIZE: usize = MAX_PAYLOAD - LINK_SIZE;

/// Values at or above this go to overflow rather than inline.
///
/// Well below [`MAX_PAYLOAD`]: a leaf must hold several entries to be a
/// useful node, and a single value filling the page would make every
/// insert split.
pub const INLINE_LIMIT: usize = 512;

/// A reference to a value stored outside the leaf.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OverflowRef {
    /// First page of the chain.
    pub first_page: u32,
    /// Length of the whole value, so reading knows when to stop.
    pub total_len: u32,
}

impl OverflowRef {
    /// Bytes an encoded reference occupies.
    pub const ENCODED_LEN: usize = 8;

    pub fn encode(&self) -> [u8; Self::ENCODED_LEN] {
        let mut out = [0u8; Self::ENCODED_LEN];
        out[0..4].copy_from_slice(&self.first_page.to_le_bytes());
        out[4..8].copy_from_slice(&self.total_len.to_le_bytes());
        out
    }

    pub fn decode(buf: &[u8]) -> Result<OverflowRef> {
        if buf.len() < Self::ENCODED_LEN {
            return Err(Error::Corrupt("overflow reference truncated".into()));
        }
        Ok(OverflowRef {
            first_page: u32::from_le_bytes(buf[0..4].try_into().unwrap()),
            total_len: u32::from_le_bytes(buf[4..8].try_into().unwrap()),
        })
    }
}

/// Write `data` to a chain of overflow pages.
///
/// Pages are allocated as needed and linked forwards. The write goes
/// through [`Db::write_page`], so it is logged and committed with
/// everything else in the transaction.
pub fn write(db: &mut Db, data: &[u8]) -> Result<OverflowRef> {
    if data.is_empty() {
        return Err(Error::Sql("cannot overflow an empty value".into()));
    }
    if data.len() > u32::MAX as usize {
        return Err(Error::PayloadTooLarge {
            len: data.len(),
            max: u32::MAX as usize,
        });
    }

    // Allocate the whole chain first. Allocation mutates the free list, and
    // interleaving it with writes would make a failure partway through
    // harder to reason about.
    let chunks: Vec<&[u8]> = data.chunks(CHUNK_SIZE).collect();
    let mut pages = Vec::with_capacity(chunks.len());
    for _ in 0..chunks.len() {
        pages.push(db.alloc_page()?);
    }

    for (i, chunk) in chunks.iter().enumerate() {
        // The last page links to 0, which ends the chain.
        let next = pages.get(i + 1).copied().unwrap_or(0);
        let mut body = Vec::with_capacity(LINK_SIZE + chunk.len());
        body.extend_from_slice(&next.to_le_bytes());
        body.extend_from_slice(chunk);
        db.write_page(pages[i], PageType::Overflow, &body)?;
    }

    Ok(OverflowRef {
        first_page: pages[0],
        total_len: data.len() as u32,
    })
}

/// Read a value back from its chain.
pub fn read(db: &mut Db, reference: OverflowRef) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(reference.total_len as usize);
    let mut page = reference.first_page;
    let mut visited = 0usize;

    while page != 0 {
        let (kind, body) = db.read_page(page)?;
        if kind != PageType::Overflow {
            return Err(Error::Corrupt(format!(
                "overflow chain reached page {page}, which is {kind:?}"
            )));
        }
        if body.len() < LINK_SIZE {
            return Err(Error::Corrupt(format!("overflow page {page} is too short")));
        }
        let next = u32::from_le_bytes(body[0..LINK_SIZE].try_into().unwrap());
        out.extend_from_slice(&body[LINK_SIZE..]);

        page = next;
        visited += 1;
        // A corrupt link could point backwards. Bound the walk by the pages
        // that exist, so a cycle is an error rather than a hang.
        if visited > db.page_count() as usize {
            return Err(Error::Corrupt("cycle in overflow chain".into()));
        }
    }

    out.truncate(reference.total_len as usize);
    if out.len() != reference.total_len as usize {
        return Err(Error::Corrupt(format!(
            "overflow chain yielded {} bytes, expected {}",
            out.len(),
            reference.total_len
        )));
    }
    Ok(out)
}

/// Return a chain's pages to the free list.
///
/// Called when the value they hold is deleted or replaced. A chain left
/// behind leaks pages; freeing one still referenced loses data, so this is
/// only safe once the referring entry is gone.
pub fn free(db: &mut Db, reference: OverflowRef) -> Result<()> {
    let mut page = reference.first_page;
    let mut visited = 0usize;

    while page != 0 {
        let (kind, body) = db.read_page(page)?;
        if kind != PageType::Overflow {
            // Not ours to free. Stop rather than release a live page.
            break;
        }
        let next = if body.len() >= LINK_SIZE {
            u32::from_le_bytes(body[0..LINK_SIZE].try_into().unwrap())
        } else {
            0
        };
        db.free_page(page)?;

        page = next;
        visited += 1;
        if visited > db.page_count() as usize {
            return Err(Error::Corrupt("cycle in overflow chain".into()));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reference_roundtrips() {
        let r = OverflowRef {
            first_page: 42,
            total_len: 9000,
        };
        assert_eq!(OverflowRef::decode(&r.encode()).unwrap(), r);
    }

    #[test]
    fn reference_rejects_truncation() {
        assert!(OverflowRef::decode(&[0u8; 4]).is_err());
    }

    /// Checked at compile time: these are constants, so a runtime
    /// assertion would only fail after someone had already shipped the
    /// broken constant.
    const _: () = assert!(CHUNK_SIZE + LINK_SIZE == MAX_PAYLOAD);
    const _: () = assert!(INLINE_LIMIT < CHUNK_SIZE);
}
