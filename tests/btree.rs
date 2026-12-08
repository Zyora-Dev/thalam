//! B+tree tests.
//!
//! The ones that matter force the tree to actually split — a B-tree that is
//! only ever tested with a handful of keys never leaves its root leaf, and
//! split and descent are where the bugs live.

use tempfile::tempdir;
use thalam::{BTree, Db, Key, PageType};

fn key() -> Key {
    Key::from_bytes([11u8; 32])
}

fn fresh() -> (tempfile::TempDir, Db) {
    let dir = tempdir().unwrap();
    let db = Db::create(dir.path().join("t.db"), &key()).unwrap();
    (dir, db)
}

#[test]
fn insert_and_get() {
    let (_d, mut db) = fresh();
    let mut tree = BTree::create(&mut db).unwrap();
    tree.insert(&mut db, b"user:1", b"Rajesh").unwrap();
    tree.insert(&mut db, b"user:2", b"Priya").unwrap();

    assert_eq!(tree.get(&mut db, b"user:1").unwrap().unwrap(), b"Rajesh");
    assert_eq!(tree.get(&mut db, b"user:2").unwrap().unwrap(), b"Priya");
    assert!(tree.get(&mut db, b"user:3").unwrap().is_none());
}

#[test]
fn insert_replaces_existing_key() {
    let (_d, mut db) = fresh();
    let mut tree = BTree::create(&mut db).unwrap();
    tree.insert(&mut db, b"k", b"first").unwrap();
    tree.insert(&mut db, b"k", b"second").unwrap();
    assert_eq!(tree.get(&mut db, b"k").unwrap().unwrap(), b"second");
    assert_eq!(tree.len(&mut db).unwrap(), 1);
}

#[test]
fn remove_works() {
    let (_d, mut db) = fresh();
    let mut tree = BTree::create(&mut db).unwrap();
    tree.insert(&mut db, b"a", b"1").unwrap();
    tree.insert(&mut db, b"b", b"2").unwrap();

    assert!(tree.remove(&mut db, b"a").unwrap());
    assert!(!tree.remove(&mut db, b"a").unwrap());
    assert!(tree.get(&mut db, b"a").unwrap().is_none());
    assert_eq!(tree.get(&mut db, b"b").unwrap().unwrap(), b"2");
}

/// Enough keys to split the root several times over.
#[test]
fn thousands_of_keys_survive_splits() {
    let (_d, mut db) = fresh();
    let mut tree = BTree::create(&mut db).unwrap();

    const N: u32 = 3000;
    for i in 0..N {
        tree.insert(
            &mut db,
            format!("key{i:06}").as_bytes(),
            format!("value {i}").as_bytes(),
        )
        .unwrap();
    }

    let stats = tree.verify(&mut db).unwrap();
    assert_eq!(stats.entries, N as usize);
    // The root must have split into an interior node over many leaves,
    // otherwise this test is only exercising a single leaf.
    assert!(
        stats.leaves > 10,
        "only {} leaves; no real splitting",
        stats.leaves
    );
    assert!(stats.depth >= 1, "tree never split: depth {}", stats.depth);
    assert_eq!(
        db.read_page(tree.root()).unwrap().0,
        PageType::BTreeInterior,
        "root should be interior after {N} inserts"
    );

    for i in 0..N {
        assert_eq!(
            tree.get(&mut db, format!("key{i:06}").as_bytes())
                .unwrap()
                .unwrap(),
            format!("value {i}").as_bytes(),
            "lost key {i}"
        );
    }
}

/// Large values mean few entries per leaf, which forces the tree deeper and
/// exercises splits that propagate past the root's children.
#[test]
fn deep_tree_from_large_values() {
    let (_d, mut db) = fresh();
    let mut tree = BTree::create(&mut db).unwrap();

    // ~1 KiB values put roughly 3 entries in a leaf, so 2000 of them build
    // several interior levels.
    let value = vec![0xAB; 1000];
    const N: u32 = 2000;
    for i in 0..N {
        tree.insert(&mut db, format!("k{i:06}").as_bytes(), &value)
            .unwrap();
    }

    let stats = tree.verify(&mut db).unwrap();
    assert_eq!(stats.entries, N as usize);
    assert!(
        stats.depth >= 2,
        "expected a multi-level tree, got depth {}",
        stats.depth
    );
    assert!(stats.leaves > 100, "only {} leaves", stats.leaves);

    for i in (0..N).step_by(37) {
        assert_eq!(
            tree.get(&mut db, format!("k{i:06}").as_bytes())
                .unwrap()
                .unwrap(),
            value,
            "lost key {i} in a depth-{} tree",
            stats.depth
        );
    }
}

/// Descending order exercises a different split path from ascending.
#[test]
fn descending_inserts_survive_splits() {
    let (_d, mut db) = fresh();
    let mut tree = BTree::create(&mut db).unwrap();

    const N: u32 = 2000;
    for i in (0..N).rev() {
        tree.insert(&mut db, format!("key{i:06}").as_bytes(), b"v")
            .unwrap();
    }
    let stats = tree.verify(&mut db).unwrap();
    assert_eq!(stats.entries, N as usize);
    for i in 0..N {
        assert!(tree
            .contains(&mut db, format!("key{i:06}").as_bytes())
            .unwrap());
    }
}

/// Pseudo-random order, the realistic case.
#[test]
fn random_order_inserts_survive_splits() {
    let (_d, mut db) = fresh();
    let mut tree = BTree::create(&mut db).unwrap();

    // A deterministic shuffle: multiply by a coprime stride modulo N.
    const N: u32 = 2000;
    const STRIDE: u32 = 977;
    for i in 0..N {
        let k = (i * STRIDE) % N;
        tree.insert(
            &mut db,
            format!("key{k:06}").as_bytes(),
            format!("{k}").as_bytes(),
        )
        .unwrap();
    }

    let stats = tree.verify(&mut db).unwrap();
    assert_eq!(stats.entries, N as usize);
    for i in 0..N {
        assert_eq!(
            tree.get(&mut db, format!("key{i:06}").as_bytes())
                .unwrap()
                .unwrap(),
            format!("{i}").as_bytes()
        );
    }
}

#[test]
fn scan_returns_sorted_entries() {
    let (_d, mut db) = fresh();
    let mut tree = BTree::create(&mut db).unwrap();
    for i in (0..500u32).rev() {
        tree.insert(&mut db, format!("k{i:04}").as_bytes(), b"v")
            .unwrap();
    }
    let all = tree.scan(&mut db).unwrap();
    assert_eq!(all.len(), 500);
    for w in all.windows(2) {
        assert!(w[0].0 < w[1].0, "scan out of order");
    }
}

#[test]
fn range_is_half_open() {
    let (_d, mut db) = fresh();
    let mut tree = BTree::create(&mut db).unwrap();
    for i in 0..100u32 {
        tree.insert(&mut db, format!("k{i:03}").as_bytes(), b"v")
            .unwrap();
    }
    let got = tree.range(&mut db, b"k010", b"k020").unwrap();
    assert_eq!(got.len(), 10);
    assert_eq!(got[0].0, b"k010");
    assert_eq!(got[9].0, b"k019", "end must be exclusive");
}

#[test]
fn range_spans_many_leaves() {
    let (_d, mut db) = fresh();
    let mut tree = BTree::create(&mut db).unwrap();
    for i in 0..3000u32 {
        tree.insert(&mut db, format!("k{i:06}").as_bytes(), &[b'x'; 50])
            .unwrap();
    }
    let got = tree.range(&mut db, b"k001000", b"k002000").unwrap();
    assert_eq!(got.len(), 1000);
    assert_eq!(got[0].0, b"k001000");
}

/// The mechanism that lets one tree hold many tables.
#[test]
fn prefix_scan_separates_tables() {
    let (_d, mut db) = fresh();
    let mut tree = BTree::create(&mut db).unwrap();

    for i in 0..500u32 {
        tree.insert(&mut db, format!("users:{i:04}").as_bytes(), b"user row")
            .unwrap();
        tree.insert(&mut db, format!("orders:{i:04}").as_bytes(), b"order row")
            .unwrap();
        tree.insert(&mut db, format!("idx:email:{i:04}").as_bytes(), b"row id")
            .unwrap();
    }

    let users = tree.prefix(&mut db, b"users:").unwrap();
    assert_eq!(users.len(), 500);
    assert!(users.iter().all(|(k, _)| k.starts_with(b"users:")));

    let orders = tree.prefix(&mut db, b"orders:").unwrap();
    assert_eq!(orders.len(), 500);

    let idx = tree.prefix(&mut db, b"idx:").unwrap();
    assert_eq!(idx.len(), 500);

    assert_eq!(tree.len(&mut db).unwrap(), 1500);
}

#[test]
fn prefix_handles_high_bytes() {
    let (_d, mut db) = fresh();
    let mut tree = BTree::create(&mut db).unwrap();
    tree.insert(&mut db, &[0xFF, 0x01], b"a").unwrap();
    tree.insert(&mut db, &[0xFF, 0x02], b"b").unwrap();
    tree.insert(&mut db, &[0xFE, 0x01], b"c").unwrap();

    let got = tree.prefix(&mut db, &[0xFF]).unwrap();
    assert_eq!(got.len(), 2);
}

#[test]
fn deletes_then_reinserts_stay_consistent() {
    let (_d, mut db) = fresh();
    let mut tree = BTree::create(&mut db).unwrap();

    for i in 0..1000u32 {
        tree.insert(&mut db, format!("k{i:05}").as_bytes(), b"v")
            .unwrap();
    }
    for i in (0..1000u32).step_by(2) {
        assert!(tree.remove(&mut db, format!("k{i:05}").as_bytes()).unwrap());
    }
    let stats = tree.verify(&mut db).unwrap();
    assert_eq!(stats.entries, 500);

    for i in (0..1000u32).step_by(2) {
        tree.insert(&mut db, format!("k{i:05}").as_bytes(), b"again")
            .unwrap();
    }
    let stats = tree.verify(&mut db).unwrap();
    assert_eq!(stats.entries, 1000);
    assert_eq!(tree.get(&mut db, b"k00000").unwrap().unwrap(), b"again");
}

/// The tree sits on the WAL, so it must survive a crash like anything else.
#[test]
fn tree_survives_crash_and_recovery() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("t.db");

    let root = {
        let mut db = Db::create(&path, &key()).unwrap();
        let mut tree = BTree::create(&mut db).unwrap();
        for i in 0..1500u32 {
            tree.insert(
                &mut db,
                format!("k{i:05}").as_bytes(),
                format!("v{i}").as_bytes(),
            )
            .unwrap();
        }
        db.commit().unwrap();
        // Crash: committed, never checkpointed.
        tree.root()
    };

    let mut db = Db::open(&path, &key()).unwrap();
    let tree = BTree::open(root);
    let stats = tree.verify(&mut db).unwrap();
    assert_eq!(stats.entries, 1500);
    for i in 0..1500u32 {
        assert_eq!(
            tree.get(&mut db, format!("k{i:05}").as_bytes())
                .unwrap()
                .unwrap(),
            format!("v{i}").as_bytes()
        );
    }
}

/// Uncommitted tree writes must vanish, leaving the committed tree intact.
#[test]
fn uncommitted_tree_writes_are_discarded() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("t.db");

    let root = {
        let mut db = Db::create(&path, &key()).unwrap();
        let mut tree = BTree::create(&mut db).unwrap();
        for i in 0..100u32 {
            tree.insert(&mut db, format!("k{i:03}").as_bytes(), b"committed")
                .unwrap();
        }
        db.commit().unwrap();

        tree.insert(&mut db, b"GHOST", b"never committed").unwrap();
        tree.root()
    };

    let mut db = Db::open(&path, &key()).unwrap();
    let tree = BTree::open(root);
    assert!(tree.get(&mut db, b"GHOST").unwrap().is_none());
    assert_eq!(tree.len(&mut db).unwrap(), 100);
}

/// Tree data is sealed like every other page.
#[test]
fn tree_data_is_encrypted_on_disk() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("t.db");
    let secret = b"PAN_ABCDE1234F_CONFIDENTIAL";

    let mut db = Db::create(&path, &key()).unwrap();
    let mut tree = BTree::create(&mut db).unwrap();
    for i in 0..200u32 {
        tree.insert(&mut db, format!("k{i:04}").as_bytes(), secret)
            .unwrap();
    }
    db.commit().unwrap();
    db.checkpoint().unwrap();

    let raw = std::fs::read(&path).unwrap();
    assert!(!raw.windows(secret.len()).any(|w| w == secret));
}

/// A tree inside a scope is readable only with that scope's key.
#[test]
fn scoped_trees_are_isolated() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("t.db");

    let root = {
        let db = Db::create(&path, &key()).unwrap();
        let mut a = db.scope("tenant_a").unwrap();
        let mut tree = BTree::create(&mut a).unwrap();
        for i in 0..300u32 {
            tree.insert(&mut a, format!("k{i:04}").as_bytes(), b"tenant A row")
                .unwrap();
        }
        a.commit().unwrap();
        a.checkpoint().unwrap();
        tree.root()
    };

    let db = Db::open(&path, &key()).unwrap();

    let mut a = db.scope("tenant_a").unwrap();
    let tree = BTree::open(root);
    assert_eq!(tree.len(&mut a).unwrap(), 300);

    let mut b = db.scope("tenant_b").unwrap();
    assert!(
        tree.get(&mut b, b"k0000").is_err(),
        "tenant B read the tree"
    );
}

#[test]
fn large_values_roundtrip() {
    let (_d, mut db) = fresh();
    let mut tree = BTree::create(&mut db).unwrap();
    let big = vec![0xAB; 2000];
    for i in 0..50u32 {
        tree.insert(&mut db, format!("k{i:03}").as_bytes(), &big)
            .unwrap();
    }
    tree.verify(&mut db).unwrap();
    assert_eq!(tree.get(&mut db, b"k025").unwrap().unwrap(), big);
}

#[test]
fn binary_keys_order_correctly() {
    let (_d, mut db) = fresh();
    let mut tree = BTree::create(&mut db).unwrap();
    for i in 0u16..1000 {
        tree.insert(&mut db, &i.to_be_bytes(), b"v").unwrap();
    }
    let all = tree.scan(&mut db).unwrap();
    assert_eq!(all.len(), 1000);
    for w in all.windows(2) {
        assert!(w[0].0 < w[1].0);
    }
    assert_eq!(all[0].0, 0u16.to_be_bytes());
}

#[test]
fn empty_tree_behaves() {
    let (_d, mut db) = fresh();
    let tree = BTree::create(&mut db).unwrap();
    assert!(tree.is_empty(&mut db).unwrap());
    assert_eq!(tree.scan(&mut db).unwrap().len(), 0);
    assert_eq!(tree.range(&mut db, b"a", b"z").unwrap().len(), 0);
    assert!(tree.get(&mut db, b"missing").unwrap().is_none());
    tree.verify(&mut db).unwrap();
}

#[test]
fn oversized_key_is_rejected() {
    let (_d, mut db) = fresh();
    let mut tree = BTree::create(&mut db).unwrap();
    let big = vec![b'k'; 1000];
    assert!(tree.insert(&mut db, &big, b"v").is_err());
}

#[test]
fn page_types_are_set_correctly() {
    let (_d, mut db) = fresh();
    let mut tree = BTree::create(&mut db).unwrap();
    for i in 0..2000u32 {
        tree.insert(&mut db, format!("k{i:05}").as_bytes(), b"v")
            .unwrap();
    }
    let (kind, _) = db.read_page(tree.root()).unwrap();
    assert_eq!(kind, PageType::BTreeInterior, "root should have split");
}
