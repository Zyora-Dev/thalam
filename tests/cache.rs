//! Page cache correctness.
//!
//! A cache is a second source of truth, and the failures it introduces are
//! quiet ones: a stale read, a page that was never written surfacing anyway,
//! plaintext outliving the key that unsealed it. These tests go after those
//! specifically, because the ordinary suite would pass with a badly broken
//! cache as long as the happy paths lined up.

use std::fs;

use tempfile::tempdir;
use thalam::{BTree, Db, Key, PageType, Sql};

fn key() -> Key {
    Key::from_bytes([99u8; 32])
}

/// A write must be visible to the next read, not shadowed by the old page.
#[test]
fn write_then_read_sees_the_new_value() {
    let dir = tempdir().unwrap();
    let mut db = Db::create(dir.path().join("t.db"), &key()).unwrap();
    let id = db.alloc_page().unwrap();

    for generation in 0..50u32 {
        let body = format!("generation {generation}");
        db.write_page(id, PageType::BTreeLeaf, body.as_bytes())
            .unwrap();
        assert_eq!(
            db.read_page(id).unwrap().1,
            body.as_bytes(),
            "stale read at generation {generation}"
        );
    }
}

/// Repeated reads must not drift from what was written.
#[test]
fn repeated_reads_are_stable() {
    let dir = tempdir().unwrap();
    let mut db = Db::create(dir.path().join("t.db"), &key()).unwrap();
    let id = db.alloc_page().unwrap();
    db.write_page(id, PageType::BTreeLeaf, b"stable").unwrap();
    db.commit().unwrap();
    db.checkpoint().unwrap();

    for _ in 0..100 {
        assert_eq!(db.read_page(id).unwrap().1, b"stable");
    }
}

/// Reopening must read from disk, not from a cache that outlived the handle.
#[test]
fn reopen_reads_from_disk() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("t.db");

    let id = {
        let mut db = Db::create(&path, &key()).unwrap();
        let id = db.alloc_page().unwrap();
        db.write_page(id, PageType::BTreeLeaf, b"persisted")
            .unwrap();
        db.commit().unwrap();
        db.checkpoint().unwrap();
        id
    };

    let mut db = Db::open(&path, &key()).unwrap();
    assert_eq!(db.read_page(id).unwrap().1, b"persisted");
}

/// The cache must not resurrect a write that was never committed.
#[test]
fn cache_does_not_survive_an_uncommitted_write() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("t.db");

    let id = {
        let mut db = Db::create(&path, &key()).unwrap();
        let id = db.alloc_page().unwrap();
        db.write_page(id, PageType::BTreeLeaf, b"committed")
            .unwrap();
        db.commit().unwrap();
        db.checkpoint().unwrap();

        db.write_page(id, PageType::BTreeLeaf, b"GHOST").unwrap();
        // Crash before commit.
        id
    };

    let mut db = Db::open(&path, &key()).unwrap();
    assert_eq!(
        db.read_page(id).unwrap().1,
        b"committed",
        "uncommitted write resurfaced"
    );
}

/// Freeing a page must evict it: a reused page must not serve its old body.
#[test]
fn freed_page_is_evicted() {
    let dir = tempdir().unwrap();
    let mut db = Db::create(dir.path().join("t.db"), &key()).unwrap();

    let id = db.alloc_page().unwrap();
    db.write_page(id, PageType::BTreeLeaf, b"first life")
        .unwrap();
    db.commit().unwrap();
    db.checkpoint().unwrap();
    assert_eq!(db.read_page(id).unwrap().1, b"first life");

    db.free_page(id).unwrap();
    let reused = db.alloc_page().unwrap();
    assert_eq!(reused, id);
    db.write_page(reused, PageType::BTreeLeaf, b"second life")
        .unwrap();
    assert_eq!(db.read_page(reused).unwrap().1, b"second life");
}

/// The cache holds plaintext, so locking a scope must drop it. Otherwise a
/// handle keeps reading data it no longer has the key for, and locking is
/// cosmetic.
#[test]
fn locking_a_scope_drops_its_cached_plaintext() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("t.db");
    let mut db = Db::create(&path, &key()).unwrap();

    db.create_scope_with_cost("tenant", b"secret", thalam::KdfCost::Fast)
        .unwrap();
    let id = {
        let mut s = db.open_scope("tenant", b"secret").unwrap();
        let id = s.alloc_page().unwrap();
        s.write_page(id, PageType::BTreeLeaf, b"tenant plaintext")
            .unwrap();
        s.commit().unwrap();
        s.checkpoint().unwrap();
        // Read it so it is certainly cached.
        assert_eq!(s.read_page(id).unwrap().1, b"tenant plaintext");
        id
    };

    db.destroy_scope_key("tenant").unwrap();
    assert!(
        db.read_page(id).is_err(),
        "cached plaintext outlived the key"
    );
}

/// One scope's cached pages must never be served to another.
#[test]
fn cache_does_not_leak_across_scopes() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("t.db");
    let db = Db::create(&path, &key()).unwrap();

    let id = {
        let mut a = db.scope("tenant_a").unwrap();
        let id = a.alloc_page().unwrap();
        a.write_page(id, PageType::BTreeLeaf, b"A private").unwrap();
        a.commit().unwrap();
        a.checkpoint().unwrap();
        assert_eq!(a.read_page(id).unwrap().1, b"A private");
        id
    };

    let mut b = db.scope("tenant_b").unwrap();
    assert!(b.read_page(id).is_err(), "tenant B read a cached page");
}

/// A tree larger than the cache must stay correct: eviction is normal
/// operation, not an error path.
#[test]
fn tree_larger_than_the_cache_is_correct() {
    let dir = tempdir().unwrap();
    let mut db = Db::create(dir.path().join("t.db"), &key()).unwrap();
    let mut tree = BTree::create(&mut db).unwrap();

    // ~1 KiB values, so 20k rows need far more pages than the cache holds.
    let value = vec![0xCD; 1000];
    const N: u32 = 20_000;
    for i in 0..N {
        tree.insert(&mut db, format!("k{i:06}").as_bytes(), &value)
            .unwrap();
    }
    let stats = tree.verify(&mut db).unwrap();
    assert_eq!(stats.entries, N as usize);
    assert!(
        stats.leaves > 2048,
        "only {} leaves; cache was not exceeded",
        stats.leaves
    );

    for i in (0..N).step_by(211) {
        assert_eq!(
            tree.get(&mut db, format!("k{i:06}").as_bytes())
                .unwrap()
                .unwrap(),
            value,
            "lost key {i} under cache pressure"
        );
    }
}

/// Interleaved writes and reads across many pages: the pattern most likely
/// to expose a stale entry.
#[test]
fn interleaved_writes_and_reads_stay_consistent() {
    let dir = tempdir().unwrap();
    let mut db = Db::create(dir.path().join("t.db"), &key()).unwrap();

    let mut ids = Vec::new();
    for _ in 0..100 {
        ids.push(db.alloc_page().unwrap());
    }

    for round in 0..10u32 {
        for (i, id) in ids.iter().enumerate() {
            let body = format!("round {round} page {i}");
            db.write_page(*id, PageType::BTreeLeaf, body.as_bytes())
                .unwrap();
        }
        for (i, id) in ids.iter().enumerate() {
            assert_eq!(
                db.read_page(*id).unwrap().1,
                format!("round {round} page {i}").as_bytes(),
                "stale page {i} in round {round}"
            );
        }
    }
}

/// SQL over a cached pager must return the same answers as before.
#[test]
fn sql_results_are_unchanged_with_caching() {
    let dir = tempdir().unwrap();
    let mut db = Db::create(dir.path().join("t.db"), &key()).unwrap();
    let mut sql = Sql::create(&mut db).unwrap();
    sql.execute(
        &mut db,
        "CREATE TABLE t (id INTEGER PRIMARY KEY, name TEXT NOT NULL, email TEXT UNIQUE)",
    )
    .unwrap();

    for i in 1..=1000 {
        sql.execute(
            &mut db,
            &format!("INSERT INTO t (id, name, email) VALUES ({i}, 'n{i}', 'e{i}@x.in')"),
        )
        .unwrap();
    }

    // Update, then read back repeatedly: a stale cache would show the old row.
    sql.execute(&mut db, "UPDATE t SET name = 'updated' WHERE id = 500")
        .unwrap();
    for _ in 0..20 {
        let out = sql
            .execute(&mut db, "SELECT name FROM t WHERE id = 500")
            .unwrap();
        assert_eq!(out.rows()[0][0], thalam::Value::Text("updated".into()));
    }

    // Delete, then confirm the index entry is really gone.
    sql.execute(&mut db, "DELETE FROM t WHERE id = 250")
        .unwrap();
    for _ in 0..20 {
        let out = sql
            .execute(&mut db, "SELECT id FROM t WHERE email = 'e250@x.in'")
            .unwrap();
        assert_eq!(out.rows().len(), 0, "deleted row served from cache");
    }

    assert_eq!(
        sql.execute(&mut db, "SELECT * FROM t")
            .unwrap()
            .rows()
            .len(),
        999
    );
}

/// Caching must not change what reaches the disk.
#[test]
fn caching_does_not_weaken_encryption() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("t.db");
    let secret = b"CACHED_BUT_STILL_SECRET_4821";

    let mut db = Db::create(&path, &key()).unwrap();
    for _ in 0..50 {
        let id = db.alloc_page().unwrap();
        db.write_page(id, PageType::BTreeLeaf, secret).unwrap();
        // Read it back so it is certainly cached.
        assert_eq!(db.read_page(id).unwrap().1, secret);
    }
    db.commit().unwrap();
    db.checkpoint().unwrap();

    let raw = fs::read(&path).unwrap();
    assert!(!raw.windows(secret.len()).any(|w| w == secret));
}

/// Write counters are held in memory now. They must still never go
/// backwards, since a repeated counter repeats a GCM nonce.
#[test]
fn cached_counters_never_repeat_a_nonce() {
    use std::collections::HashSet;
    use std::io::{Read, Seek, SeekFrom};
    use thalam::page::{PageHeader, HEADER_SIZE};
    use thalam::PAGE_SIZE;

    let dir = tempdir().unwrap();
    let path = dir.path().join("t.db");
    let mut db = Db::create(&path, &key()).unwrap();
    let id = db.alloc_page().unwrap();

    let mut seen = HashSet::new();
    for i in 0..300u32 {
        db.write_page(id, PageType::BTreeLeaf, &i.to_le_bytes())
            .unwrap();
        db.commit().unwrap();
        db.checkpoint().unwrap();

        let mut f = fs::File::open(&path).unwrap();
        f.seek(SeekFrom::Start(id as u64 * PAGE_SIZE as u64))
            .unwrap();
        let mut hdr = [0u8; HEADER_SIZE];
        f.read_exact(&mut hdr).unwrap();
        let parsed = PageHeader::read_from(&hdr, id).unwrap();
        assert!(seen.insert(parsed.nonce), "nonce reused at write {i}");
    }
}
