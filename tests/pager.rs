//! Integration tests for the pager.
//!
//! The ones that matter most are `plaintext_never_reaches_disk` and the
//! nonce-reuse tests: those cover the failures that are silent and
//! unrecoverable rather than loud and fixable.

use std::fs;
use std::io::{Read, Seek, SeekFrom};

use tempfile::tempdir;
use thalam::page::{PageHeader, HEADER_SIZE};
use thalam::{random_salt, Error, Key, PageType, Pager, MAX_PAYLOAD, PAGE_SIZE};

fn key() -> Key {
    Key::from_bytes([42u8; 32])
}

#[test]
fn create_write_read_roundtrip() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("t.db");
    let mut p = Pager::create(&path, &key(), random_salt()).unwrap();
    let id = p.alloc_page().unwrap();
    p.write_page(id, PageType::BTreeLeaf, b"hello thalam")
        .unwrap();
    let (kind, data) = p.read_page(id).unwrap();
    assert_eq!(kind, PageType::BTreeLeaf);
    assert_eq!(data, b"hello thalam");
}

#[test]
fn data_survives_close_and_reopen() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("t.db");
    let salt = random_salt();
    let id = {
        let mut p = Pager::create(&path, &key(), salt).unwrap();
        let id = p.alloc_page().unwrap();
        p.write_page(id, PageType::BTreeLeaf, b"durable").unwrap();
        p.sync().unwrap();
        id
    };
    let mut p = Pager::open(&path, &key()).unwrap();
    assert_eq!(p.read_page(id).unwrap().1, b"durable");
}

/// The central claim of the project: open the file as bytes and the user's
/// data is not in it.
#[test]
fn plaintext_never_reaches_disk() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("t.db");
    let secret = b"PATIENT_NAME_RAJESH_KUMAR_DIAGNOSIS_CONFIDENTIAL";

    let mut p = Pager::create(&path, &key(), random_salt()).unwrap();
    for _ in 0..20 {
        let id = p.alloc_page().unwrap();
        p.write_page(id, PageType::BTreeLeaf, secret).unwrap();
    }
    p.sync().unwrap();
    drop(p);

    let raw = fs::read(&path).unwrap();
    assert!(
        !raw.windows(secret.len()).any(|w| w == secret),
        "plaintext found on disk"
    );
    // Not even a recognisable fragment.
    let fragment = &secret[0..12];
    assert!(!raw.windows(fragment.len()).any(|w| w == fragment));
}

#[test]
fn wrong_key_cannot_read() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("t.db");
    let salt = random_salt();
    let id = {
        let mut p = Pager::create(&path, &key(), salt).unwrap();
        let id = p.alloc_page().unwrap();
        p.write_page(id, PageType::BTreeLeaf, b"secret").unwrap();
        p.sync().unwrap();
        id
    };
    let mut wrong = Pager::open(&path, &Key::from_bytes([9u8; 32])).unwrap();
    assert!(matches!(wrong.read_page(id), Err(Error::Decrypt(_))));
}

#[test]
fn passphrase_roundtrips_via_stored_salt() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("t.db");
    let salt = random_salt();
    let id = {
        let k = Key::derive(b"correct horse battery staple", &salt).unwrap();
        let mut p = Pager::create(&path, &k, salt).unwrap();
        let id = p.alloc_page().unwrap();
        p.write_page(id, PageType::BTreeLeaf, b"phrase").unwrap();
        p.sync().unwrap();
        id
    };

    // Reopen knowing only the passphrase: the salt comes from the file.
    let probe = Pager::open(&path, &Key::from_bytes([0u8; 32])).unwrap();
    let stored_salt = *probe.salt();
    drop(probe);

    let k = Key::derive(b"correct horse battery staple", &stored_salt).unwrap();
    let mut p = Pager::open(&path, &k).unwrap();
    assert_eq!(p.read_page(id).unwrap().1, b"phrase");
}

#[test]
fn wrong_passphrase_is_rejected() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("t.db");
    let salt = random_salt();
    let id = {
        let k = Key::derive(b"right", &salt).unwrap();
        let mut p = Pager::create(&path, &k, salt).unwrap();
        let id = p.alloc_page().unwrap();
        p.write_page(id, PageType::BTreeLeaf, b"x").unwrap();
        id
    };
    let k = Key::derive(b"wrong", &salt).unwrap();
    let mut p = Pager::open(&path, &k).unwrap();
    assert!(p.read_page(id).is_err());
}

/// Flipping any byte of the sealed body must be caught.
#[test]
fn tampered_body_is_detected() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("t.db");
    let salt = random_salt();
    let id = {
        let mut p = Pager::create(&path, &key(), salt).unwrap();
        let id = p.alloc_page().unwrap();
        p.write_page(id, PageType::BTreeLeaf, b"authentic").unwrap();
        p.sync().unwrap();
        id
    };

    let mut raw = fs::read(&path).unwrap();
    let body = id as usize * PAGE_SIZE + HEADER_SIZE;
    raw[body] ^= 0x01;
    fs::write(&path, &raw).unwrap();

    let mut p = Pager::open(&path, &key()).unwrap();
    assert!(matches!(p.read_page(id), Err(Error::Decrypt(_))));
}

/// Editing the plaintext header must also be caught — it is bound to the
/// body as associated data.
#[test]
fn tampered_header_is_detected() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("t.db");
    let salt = random_salt();
    let id = {
        let mut p = Pager::create(&path, &key(), salt).unwrap();
        let id = p.alloc_page().unwrap();
        p.write_page(id, PageType::BTreeLeaf, b"authentic").unwrap();
        p.sync().unwrap();
        id
    };

    // Rewrite the page type and fix the CRC, so only GCM can catch it.
    let mut raw = fs::read(&path).unwrap();
    let off = id as usize * PAGE_SIZE;
    raw[off + 4] = PageType::Overflow.to_byte();
    // Repair the CRC so only GCM can catch the edit. The header covers
    // bytes 0..40, with the checksum at 40..44.
    let crc = crc32fast::hash(&raw[off..off + 40]);
    raw[off + 40..off + 44].copy_from_slice(&crc.to_le_bytes());
    fs::write(&path, &raw).unwrap();

    let mut p = Pager::open(&path, &key()).unwrap();
    assert!(matches!(p.read_page(id), Err(Error::Decrypt(_))));
}

/// An attacker swapping two whole pages must not go unnoticed.
#[test]
fn page_swap_is_detected() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("t.db");
    let salt = random_salt();
    let (a, b) = {
        let mut p = Pager::create(&path, &key(), salt).unwrap();
        let a = p.alloc_page().unwrap();
        let b = p.alloc_page().unwrap();
        p.write_page(a, PageType::BTreeLeaf, b"page A content")
            .unwrap();
        p.write_page(b, PageType::BTreeLeaf, b"page B content")
            .unwrap();
        p.sync().unwrap();
        (a, b)
    };

    let mut raw = fs::read(&path).unwrap();
    let (oa, ob) = (a as usize * PAGE_SIZE, b as usize * PAGE_SIZE);
    let tmp: Vec<u8> = raw[oa..oa + PAGE_SIZE].to_vec();
    let other: Vec<u8> = raw[ob..ob + PAGE_SIZE].to_vec();
    raw[oa..oa + PAGE_SIZE].copy_from_slice(&other);
    raw[ob..ob + PAGE_SIZE].copy_from_slice(&tmp);
    fs::write(&path, &raw).unwrap();

    let mut p = Pager::open(&path, &key()).unwrap();
    assert!(p.read_page(a).is_err() && p.read_page(b).is_err());
}

/// Every write to a page must use a fresh nonce. This is the failure that
/// would be silent and unrecoverable, so it is checked directly against the
/// bytes on disk.
#[test]
fn nonce_never_repeats_across_writes() {
    use std::collections::HashSet;

    let dir = tempdir().unwrap();
    let path = dir.path().join("t.db");
    let mut p = Pager::create(&path, &key(), random_salt()).unwrap();
    let id = p.alloc_page().unwrap();

    let mut seen = HashSet::new();
    for i in 0..500u32 {
        p.write_page(id, PageType::BTreeLeaf, &i.to_le_bytes())
            .unwrap();
        p.sync().unwrap();

        let mut f = fs::File::open(&path).unwrap();
        f.seek(SeekFrom::Start(id as u64 * PAGE_SIZE as u64))
            .unwrap();
        let mut hdr = [0u8; HEADER_SIZE];
        f.read_exact(&mut hdr).unwrap();
        let parsed = PageHeader::read_from(&hdr, id).unwrap();
        assert!(seen.insert(parsed.nonce), "nonce reused at write {i}");
    }
}

/// Reusing a freed page must continue the counter, not restart it.
#[test]
fn freed_page_reuse_does_not_reset_nonce() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("t.db");
    let mut p = Pager::create(&path, &key(), random_salt()).unwrap();

    let id = p.alloc_page().unwrap();
    p.write_page(id, PageType::BTreeLeaf, b"first life")
        .unwrap();

    let before = {
        let mut f = fs::File::open(&path).unwrap();
        f.seek(SeekFrom::Start(id as u64 * PAGE_SIZE as u64))
            .unwrap();
        let mut hdr = [0u8; HEADER_SIZE];
        f.read_exact(&mut hdr).unwrap();
        PageHeader::read_from(&hdr, id).unwrap().write_counter
    };

    p.free_page(id).unwrap();
    let reused = p.alloc_page().unwrap();
    assert_eq!(reused, id, "free list should hand back the same page");
    p.write_page(reused, PageType::BTreeLeaf, b"second life")
        .unwrap();

    let after = {
        let mut f = fs::File::open(&path).unwrap();
        f.seek(SeekFrom::Start(id as u64 * PAGE_SIZE as u64))
            .unwrap();
        let mut hdr = [0u8; HEADER_SIZE];
        f.read_exact(&mut hdr).unwrap();
        PageHeader::read_from(&hdr, id).unwrap().write_counter
    };

    assert!(
        after > before,
        "counter went backwards: {before} -> {after}"
    );
    assert_eq!(p.read_page(id).unwrap().1, b"second life");
}

#[test]
fn free_list_reuses_pages_lifo() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("t.db");
    let mut p = Pager::create(&path, &key(), random_salt()).unwrap();

    let a = p.alloc_page().unwrap();
    let b = p.alloc_page().unwrap();
    let c = p.alloc_page().unwrap();
    p.write_page(a, PageType::BTreeLeaf, b"a").unwrap();
    p.write_page(b, PageType::BTreeLeaf, b"b").unwrap();
    p.write_page(c, PageType::BTreeLeaf, b"c").unwrap();

    p.free_page(b).unwrap();
    p.free_page(c).unwrap();

    assert_eq!(p.alloc_page().unwrap(), c);
    assert_eq!(p.alloc_page().unwrap(), b);
    assert_eq!(p.alloc_page().unwrap(), 4, "then extend the file");
}

#[test]
fn payload_boundaries() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("t.db");
    let mut p = Pager::create(&path, &key(), random_salt()).unwrap();
    let id = p.alloc_page().unwrap();

    p.write_page(id, PageType::BTreeLeaf, b"").unwrap();
    assert_eq!(p.read_page(id).unwrap().1, b"");

    let full = vec![0xAB; MAX_PAYLOAD];
    p.write_page(id, PageType::BTreeLeaf, &full).unwrap();
    assert_eq!(p.read_page(id).unwrap().1, full);

    let over = vec![0xAB; MAX_PAYLOAD + 1];
    assert!(matches!(
        p.write_page(id, PageType::BTreeLeaf, &over),
        Err(Error::PayloadTooLarge { .. })
    ));
}

#[test]
fn out_of_range_pages_are_rejected() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("t.db");
    let mut p = Pager::create(&path, &key(), random_salt()).unwrap();
    assert!(matches!(p.read_page(0), Err(Error::PageOutOfRange(0))));
    assert!(matches!(p.read_page(999), Err(Error::PageOutOfRange(999))));
    assert!(matches!(
        p.write_page(999, PageType::BTreeLeaf, b"x"),
        Err(Error::PageOutOfRange(999))
    ));
}

#[test]
fn non_thalam_file_is_rejected() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("not.db");
    fs::write(&path, vec![0u8; PAGE_SIZE]).unwrap();
    assert!(matches!(Pager::open(&path, &key()), Err(Error::BadMagic)));
}

#[test]
fn create_refuses_to_clobber_existing_file() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("t.db");
    Pager::create(&path, &key(), random_salt()).unwrap();
    assert!(Pager::create(&path, &key(), random_salt()).is_err());
}

#[test]
fn many_pages_hold_distinct_content() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("t.db");
    let mut p = Pager::create(&path, &key(), random_salt()).unwrap();

    let mut ids = Vec::new();
    for i in 0..200u32 {
        let id = p.alloc_page().unwrap();
        p.write_page(id, PageType::BTreeLeaf, format!("row {i}").as_bytes())
            .unwrap();
        ids.push((id, i));
    }
    p.sync().unwrap();

    for (id, i) in ids {
        assert_eq!(p.read_page(id).unwrap().1, format!("row {i}").as_bytes());
    }
}

/// Extension page types pass through untouched — this is what lets the
/// vector addon store pages the core does not understand.
#[test]
fn extension_page_types_roundtrip() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("t.db");
    let mut p = Pager::create(&path, &key(), random_salt()).unwrap();
    let id = p.alloc_page().unwrap();
    p.write_page(id, PageType::Extension(77), b"hnsw node")
        .unwrap();
    let (kind, data) = p.read_page(id).unwrap();
    assert_eq!(kind, PageType::Extension(77));
    assert_eq!(data, b"hnsw node");
}

/// Regression: `alloc_page` advances the header's page count without
/// extending the file, so a page can be allocated but absent from disk.
/// Reading one must yield nothing rather than EOF.
#[test]
fn allocated_but_unwritten_page_reads_empty() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("t.db");
    let mut p = Pager::create(&path, &key(), random_salt()).unwrap();
    let id = p.alloc_page().unwrap();
    let (kind, data) = p.read_page(id).unwrap();
    assert_eq!(kind, PageType::Free);
    assert!(data.is_empty());
}

/// The same, after a reopen: the file on disk is genuinely short.
#[test]
fn allocated_but_unwritten_page_reads_empty_after_reopen() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("t.db");
    let salt = random_salt();
    let id = {
        let mut p = Pager::create(&path, &key(), salt).unwrap();
        let id = p.alloc_page().unwrap();
        p.sync().unwrap();
        id
    };
    let mut p = Pager::open(&path, &key()).unwrap();
    assert!(p.read_page(id).unwrap().1.is_empty());
}
