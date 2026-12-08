//! End-to-end durability tests.
//!
//! These exercise the promise a database actually makes: **if `commit`
//! returned, the data is there after a crash; if it did not, the data is
//! gone and leaves no trace.** Each test drops the handle without a clean
//! shutdown, which is the closest a test can get to pulling the power cord.

use std::fs;

use tempfile::tempdir;
use thalam::{Db, Key, PageType};

fn key() -> Key {
    Key::from_bytes([33u8; 32])
}

#[test]
fn committed_data_survives_crash_before_checkpoint() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("t.db");

    let id = {
        let mut db = Db::create(&path, &key()).unwrap();
        let id = db.alloc_page().unwrap();
        db.write_page(id, PageType::BTreeLeaf, b"committed value")
            .unwrap();
        db.commit().unwrap();
        // Crash here: committed, never checkpointed. The data file has not
        // been touched; only the log holds this.
        id
    };

    let mut db = Db::open(&path, &key()).unwrap();
    assert!(db.has_pending(), "log should hold uncheckpointed work");
    assert_eq!(db.read_page(id).unwrap().1, b"committed value");
}

#[test]
fn uncommitted_data_is_gone_after_crash() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("t.db");

    let id = {
        let mut db = Db::create(&path, &key()).unwrap();
        let id = db.alloc_page().unwrap();
        db.write_page(id, PageType::BTreeLeaf, b"GHOST").unwrap();
        // No commit. Crash.
        id
    };

    let mut db = Db::open(&path, &key()).unwrap();
    assert!(!db.has_pending());
    assert_eq!(db.read_page(id).unwrap().1, b"", "ghost write resurfaced");
}

/// A committed write followed by an uncommitted one: the first must survive,
/// the second must not.
#[test]
fn crash_mid_transaction_keeps_only_committed_work() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("t.db");

    let (a, b) = {
        let mut db = Db::create(&path, &key()).unwrap();
        let a = db.alloc_page().unwrap();
        let b = db.alloc_page().unwrap();
        db.write_page(a, PageType::BTreeLeaf, b"safe").unwrap();
        db.commit().unwrap();
        db.write_page(b, PageType::BTreeLeaf, b"LOST").unwrap();
        (a, b)
    };

    let mut db = Db::open(&path, &key()).unwrap();
    assert_eq!(db.read_page(a).unwrap().1, b"safe");
    assert_eq!(db.read_page(b).unwrap().1, b"");
}

#[test]
fn checkpoint_moves_data_into_the_file_and_clears_the_log() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("t.db");

    let id = {
        let mut db = Db::create(&path, &key()).unwrap();
        let id = db.alloc_page().unwrap();
        db.write_page(id, PageType::BTreeLeaf, b"checkpointed")
            .unwrap();
        db.commit().unwrap();
        db.checkpoint().unwrap();
        assert!(!db.has_pending());
        id
    };

    let mut db = Db::open(&path, &key()).unwrap();
    assert!(!db.has_pending(), "nothing should remain to replay");
    assert_eq!(db.read_page(id).unwrap().1, b"checkpointed");
}

/// Deleting the log after a checkpoint must be harmless — the data file is
/// authoritative at that point.
#[test]
fn data_survives_losing_the_wal_after_checkpoint() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("t.db");

    let id = {
        let mut db = Db::create(&path, &key()).unwrap();
        let id = db.alloc_page().unwrap();
        db.write_page(id, PageType::BTreeLeaf, b"durable").unwrap();
        db.commit().unwrap();
        db.checkpoint().unwrap();
        id
    };

    let wal = dir.path().join("t.db-wal");
    fs::remove_file(&wal).unwrap();

    let mut db = Db::open(&path, &key()).unwrap();
    assert_eq!(db.read_page(id).unwrap().1, b"durable");
}

#[test]
fn rollback_discards_only_the_open_transaction() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("t.db");
    let mut db = Db::create(&path, &key()).unwrap();

    let a = db.alloc_page().unwrap();
    let b = db.alloc_page().unwrap();
    db.write_page(a, PageType::BTreeLeaf, b"keep").unwrap();
    db.commit().unwrap();

    db.write_page(b, PageType::BTreeLeaf, b"discard").unwrap();
    db.rollback().unwrap();

    assert_eq!(db.read_page(a).unwrap().1, b"keep");
    assert_eq!(db.read_page(b).unwrap().1, b"");
}

#[test]
fn a_transaction_sees_its_own_writes_before_commit() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("t.db");
    let mut db = Db::create(&path, &key()).unwrap();
    let id = db.alloc_page().unwrap();
    db.write_page(id, PageType::BTreeLeaf, b"visible").unwrap();
    assert_eq!(db.read_page(id).unwrap().1, b"visible");
}

#[test]
fn repeated_crash_and_recovery_is_stable() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("t.db");

    let mut ids = Vec::new();
    {
        let mut db = Db::create(&path, &key()).unwrap();
        for i in 0..5u32 {
            let id = db.alloc_page().unwrap();
            db.write_page(id, PageType::BTreeLeaf, format!("gen0 {i}").as_bytes())
                .unwrap();
            ids.push(id);
        }
        db.commit().unwrap();
    }

    // Reopen and crash repeatedly without ever checkpointing.
    for gen in 1..6u32 {
        let mut db = Db::open(&path, &key()).unwrap();
        for (i, &id) in ids.iter().enumerate() {
            assert_eq!(
                db.read_page(id).unwrap().1,
                format!("gen{} {}", gen - 1, i).as_bytes(),
                "generation {gen} lost data"
            );
        }
        for (i, &id) in ids.iter().enumerate() {
            db.write_page(id, PageType::BTreeLeaf, format!("gen{gen} {i}").as_bytes())
                .unwrap();
        }
        db.commit().unwrap();
    }

    let mut db = Db::open(&path, &key()).unwrap();
    for (i, &id) in ids.iter().enumerate() {
        assert_eq!(db.read_page(id).unwrap().1, format!("gen5 {i}").as_bytes());
    }
}

#[test]
fn checkpoint_then_more_writes_then_crash() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("t.db");

    let (a, b) = {
        let mut db = Db::create(&path, &key()).unwrap();
        let a = db.alloc_page().unwrap();
        db.write_page(a, PageType::BTreeLeaf, b"first era").unwrap();
        db.commit().unwrap();
        db.checkpoint().unwrap();

        let b = db.alloc_page().unwrap();
        db.write_page(b, PageType::BTreeLeaf, b"second era")
            .unwrap();
        db.commit().unwrap();
        (a, b)
    };

    let mut db = Db::open(&path, &key()).unwrap();
    assert_eq!(db.read_page(a).unwrap().1, b"first era");
    assert_eq!(db.read_page(b).unwrap().1, b"second era");
}

#[test]
fn passphrase_roundtrip_end_to_end() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("t.db");

    let id = {
        let (mut db, _salt) = Db::create_with_passphrase(&path, b"a long passphrase").unwrap();
        let id = db.alloc_page().unwrap();
        db.write_page(id, PageType::BTreeLeaf, b"phrase protected")
            .unwrap();
        db.commit().unwrap();
        db.checkpoint().unwrap();
        id
    };

    let mut db = Db::open_with_passphrase(&path, b"a long passphrase").unwrap();
    assert_eq!(db.read_page(id).unwrap().1, b"phrase protected");

    let mut wrong = Db::open_with_passphrase(&path, b"not the passphrase").unwrap();
    assert!(wrong.read_page(id).is_err());
}

/// Neither file may contain plaintext, at any point in the commit cycle.
#[test]
fn neither_file_contains_plaintext() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("t.db");
    let wal = dir.path().join("t.db-wal");
    let secret = b"AADHAAR_1234_5678_9012_PRIVATE";

    let mut db = Db::create(&path, &key()).unwrap();
    for _ in 0..10 {
        let id = db.alloc_page().unwrap();
        db.write_page(id, PageType::BTreeLeaf, secret).unwrap();
    }
    db.commit().unwrap();

    // Logged but not checkpointed: the secret is only in the WAL.
    let wal_bytes = fs::read(&wal).unwrap();
    assert!(!wal_bytes.windows(secret.len()).any(|w| w == secret));

    db.checkpoint().unwrap();

    // Checkpointed: now in the data file.
    let db_bytes = fs::read(&path).unwrap();
    assert!(!db_bytes.windows(secret.len()).any(|w| w == secret));
    let wal_bytes = fs::read(&wal).unwrap();
    assert!(!wal_bytes.windows(secret.len()).any(|w| w == secret));
}

#[test]
fn checkpoint_refuses_with_open_transaction() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("t.db");
    let mut db = Db::create(&path, &key()).unwrap();
    let id = db.alloc_page().unwrap();
    db.write_page(id, PageType::BTreeLeaf, b"open").unwrap();
    assert!(db.checkpoint().is_err());
}

#[test]
fn many_pages_survive_a_crash() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("t.db");

    let mut ids = Vec::new();
    {
        let mut db = Db::create(&path, &key()).unwrap();
        for i in 0..100u32 {
            let id = db.alloc_page().unwrap();
            db.write_page(id, PageType::BTreeLeaf, format!("row {i}").as_bytes())
                .unwrap();
            ids.push((id, i));
        }
        db.commit().unwrap();
    }

    let mut db = Db::open(&path, &key()).unwrap();
    for (id, i) in &ids {
        assert_eq!(db.read_page(*id).unwrap().1, format!("row {i}").as_bytes());
    }
    db.checkpoint().unwrap();
    for (id, i) in &ids {
        assert_eq!(db.read_page(*id).unwrap().1, format!("row {i}").as_bytes());
    }
}
