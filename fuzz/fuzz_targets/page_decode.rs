//! A tampered database file against the pager.
//!
//! This is the adversarial case the threat model names: an attacker who has
//! the file and edits it. Every page must either decrypt and authenticate,
//! or fail cleanly. What must never happen is a panic, or plaintext coming
//! back from a page whose tag does not verify.
#![no_main]

use libfuzzer_sys::fuzz_target;
use thalam::{Db, Key, PageType};

fuzz_target!(|data: &[u8]| {
    if data.len() < 64 {
        return;
    }
    let key = Key::from_bytes([3u8; 32]);
    let Ok(dir) = tempfile::TempDir::new() else {
        return;
    };
    let path = dir.path().join("f.db");

    // Build a real database, then corrupt it.
    let page_id = {
        let Ok(mut db) = Db::create(&path, &key) else {
            return;
        };
        let Ok(id) = db.alloc_page() else { return };
        if db.write_page(id, PageType::BTreeLeaf, b"authentic page body").is_err() {
            return;
        }
        if db.commit().is_err() || db.checkpoint().is_err() {
            return;
        }
        id
    };

    let Ok(mut raw) = std::fs::read(&path) else {
        return;
    };
    // Splice the fuzzer's bytes over the page, leaving the file header
    // intact so the database still opens.
    let offset = page_id as usize * thalam::PAGE_SIZE;
    if offset + data.len() <= raw.len() {
        raw[offset..offset + data.len()].copy_from_slice(data);
    }
    if std::fs::write(&path, &raw).is_err() {
        return;
    }

    if let Ok(mut db) = Db::open(&path, &key) {
        match db.read_page(page_id) {
            Ok((_, body)) => {
                // Anything returned must have authenticated, so it can only
                // be what was written -- or empty, for a page the corruption
                // made look unwritten.
                assert!(
                    body.is_empty() || body == b"authentic page body",
                    "tampered page returned unauthenticated data: {body:?}"
                );
            }
            Err(_) => {} // Rejection is the expected outcome.
        }
    }
});
