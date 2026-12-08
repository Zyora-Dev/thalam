//! Node rebalancing on delete.
//!
//! Without it a tree that sees heavy deletion keeps every page it ever
//! allocated: nodes drain to a handful of keys and stay that way, so scans
//! walk far more pages than they hold data, and the file never shrinks.
//!
//! Rebalancing is also where B-tree implementations traditionally hide
//! their worst bugs, because a merge touches three nodes at once -- two
//! siblings and their parent -- and an error in any of them loses a subtree
//! silently. These tests assert structure, not just contents: a tree that
//! returns the right rows through a corrupted shape is a tree that will
//! lose data later.

use tempfile::tempdir;
use thalam::{BTree, Db, Key, TreeStats};

fn key() -> Key {
    Key::from_bytes([13u8; 32])
}

fn fresh() -> (tempfile::TempDir, Db) {
    let dir = tempdir().unwrap();
    let db = Db::create(dir.path().join("t.db"), &key()).unwrap();
    (dir, db)
}

/// Build a tree deep enough that deletion has to merge interior nodes, not
/// just leaves. Large values keep the fanout low.
fn build_deep(db: &mut Db, n: u32) -> (BTree, Vec<u8>) {
    let mut tree = BTree::create(db).unwrap();
    let value = vec![0xAB; 900];
    for i in 0..n {
        tree.insert(db, format!("k{i:06}").as_bytes(), &value)
            .unwrap();
    }
    (tree, value)
}

fn stats(tree: &BTree, db: &mut Db) -> TreeStats {
    tree.verify(db).unwrap()
}

/// Deleting most of a tree must release pages, not merely empty them.
#[test]
fn heavy_deletion_releases_pages() {
    let (_d, mut db) = fresh();
    let (mut tree, _) = build_deep(&mut db, 4000);

    let before = stats(&tree, &mut db);
    assert!(before.leaves > 100, "tree too small to test merging");

    // Delete 90% of the keys.
    for i in 0..4000u32 {
        if i % 10 != 0 {
            assert!(tree.remove(&mut db, format!("k{i:06}").as_bytes()).unwrap());
        }
    }

    let after = stats(&tree, &mut db);
    assert_eq!(after.entries, 400, "wrong number of survivors");
    assert!(
        after.leaves < before.leaves / 3,
        "deleting 90% left {} of {} leaves: nodes are not merging",
        after.leaves,
        before.leaves
    );

    // And every survivor is still reachable.
    for i in (0..4000u32).step_by(10) {
        assert!(
            tree.get(&mut db, format!("k{i:06}").as_bytes())
                .unwrap()
                .is_some(),
            "lost surviving key {i}"
        );
    }
}

/// Deleting everything must collapse the tree back to a single empty leaf.
#[test]
fn deleting_everything_collapses_the_tree() {
    let (_d, mut db) = fresh();
    let (mut tree, _) = build_deep(&mut db, 2000);
    assert!(stats(&tree, &mut db).depth >= 2, "tree never got deep");

    for i in 0..2000u32 {
        assert!(tree.remove(&mut db, format!("k{i:06}").as_bytes()).unwrap());
    }

    let after = stats(&tree, &mut db);
    assert_eq!(after.entries, 0);
    assert_eq!(after.depth, 0, "tree did not collapse to a single leaf");
    assert_eq!(after.leaves, 1);
    assert!(tree.is_empty(&mut db).unwrap());
}

/// The tree must stay valid at every step, not only at the end.
#[test]
fn structure_is_valid_after_every_delete() {
    let (_d, mut db) = fresh();
    let (mut tree, _) = build_deep(&mut db, 600);

    for i in 0..600u32 {
        tree.remove(&mut db, format!("k{i:06}").as_bytes()).unwrap();
        // verify() checks key order within and across nodes, child counts,
        // and that the leaf chain yields exactly the entries the tree holds.
        let s = tree.verify(&mut db).unwrap_or_else(|e| {
            panic!("tree invalid after deleting k{i:06}: {e}");
        });
        assert_eq!(
            s.entries,
            (600 - i - 1) as usize,
            "wrong count after k{i:06}"
        );
    }
}

/// Deleting from the end backwards exercises a different merge direction
/// from deleting forwards.
#[test]
fn reverse_order_deletion_is_correct() {
    let (_d, mut db) = fresh();
    let (mut tree, _) = build_deep(&mut db, 1500);

    for i in (0..1500u32).rev() {
        assert!(tree.remove(&mut db, format!("k{i:06}").as_bytes()).unwrap());
    }
    let after = stats(&tree, &mut db);
    assert_eq!(after.entries, 0);
    assert_eq!(after.depth, 0);
}

/// Deleting from the middle outwards, which merges in both directions.
#[test]
fn middle_out_deletion_is_correct() {
    let (_d, mut db) = fresh();
    let (mut tree, _) = build_deep(&mut db, 1200);

    let mut lo = 600i32;
    let mut hi = 601i32;
    while lo >= 0 || hi < 1200 {
        if lo >= 0 {
            tree.remove(&mut db, format!("k{lo:06}").as_bytes())
                .unwrap();
            lo -= 1;
        }
        if hi < 1200 {
            tree.remove(&mut db, format!("k{hi:06}").as_bytes())
                .unwrap();
            hi += 1;
        }
    }
    let after = stats(&tree, &mut db);
    assert_eq!(after.entries, 0);
}

/// Delete then re-insert: freed pages must be reusable, and the tree must
/// rebuild correctly on top of them.
#[test]
fn delete_then_reinsert_reuses_pages() {
    let (_d, mut db) = fresh();
    let (mut tree, value) = build_deep(&mut db, 2000);
    let pages_after_build = db.page_count();

    for i in 0..2000u32 {
        tree.remove(&mut db, format!("k{i:06}").as_bytes()).unwrap();
    }
    for i in 0..2000u32 {
        tree.insert(&mut db, format!("k{i:06}").as_bytes(), &value)
            .unwrap();
    }

    let after = stats(&tree, &mut db);
    assert_eq!(after.entries, 2000);
    // Rebuilding should largely reuse the freed pages rather than extending
    // the file to twice its size.
    assert!(
        db.page_count() < pages_after_build * 2,
        "rebuild grew the file from {} to {} pages: freed pages are not being reused",
        pages_after_build,
        db.page_count()
    );

    for i in (0..2000u32).step_by(53) {
        assert_eq!(
            tree.get(&mut db, format!("k{i:06}").as_bytes())
                .unwrap()
                .unwrap(),
            value
        );
    }
}

/// Interleaved inserts and deletes, the pattern most likely to catch an
/// error in merge or borrow logic.
#[test]
fn interleaved_inserts_and_deletes() {
    let (_d, mut db) = fresh();
    let mut tree = BTree::create(&mut db).unwrap();
    let value = vec![0xCD; 700];

    // A deterministic pseudo-random order.
    const N: u32 = 3000;
    const STRIDE: u32 = 1013;
    let mut live = std::collections::BTreeSet::new();

    for round in 0..N {
        let k = (round * STRIDE) % N;
        if live.contains(&k) {
            assert!(tree.remove(&mut db, format!("k{k:06}").as_bytes()).unwrap());
            live.remove(&k);
        } else {
            tree.insert(&mut db, format!("k{k:06}").as_bytes(), &value)
                .unwrap();
            live.insert(k);
        }
        if round % 200 == 0 {
            let s = tree.verify(&mut db).unwrap();
            assert_eq!(s.entries, live.len(), "count diverged at round {round}");
        }
    }

    let s = tree.verify(&mut db).unwrap();
    assert_eq!(s.entries, live.len());
    for k in &live {
        assert!(
            tree.get(&mut db, format!("k{k:06}").as_bytes())
                .unwrap()
                .is_some(),
            "lost live key {k}"
        );
    }
}

/// A merge rewrites several nodes, so it must be durable as one unit.
#[test]
fn rebalanced_tree_survives_crash() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("t.db");

    let root = {
        let mut db = Db::create(&path, &key()).unwrap();
        let (mut tree, _) = build_deep(&mut db, 2000);
        for i in 0..2000u32 {
            if i % 4 != 0 {
                tree.remove(&mut db, format!("k{i:06}").as_bytes()).unwrap();
            }
        }
        db.commit().unwrap();
        // Crash: committed, never checkpointed.
        tree.root()
    };

    let mut db = Db::open(&path, &key()).unwrap();
    let tree = BTree::open(root);
    let s = tree.verify(&mut db).unwrap();
    assert_eq!(
        s.entries, 500,
        "rebalanced tree lost entries across a crash"
    );
    for i in (0..2000u32).step_by(4) {
        assert!(tree
            .contains(&mut db, format!("k{i:06}").as_bytes())
            .unwrap());
    }
}

/// Range scans must stay correct after merges: the leaf chain is what they
/// walk, and a merge has to relink it.
#[test]
fn leaf_chain_survives_merges() {
    let (_d, mut db) = fresh();
    let (mut tree, _) = build_deep(&mut db, 2000);

    for i in 0..2000u32 {
        if i % 3 != 0 {
            tree.remove(&mut db, format!("k{i:06}").as_bytes()).unwrap();
        }
    }

    let scanned = tree.scan(&mut db).unwrap();
    let expected: Vec<Vec<u8>> = (0..2000u32)
        .filter(|i| i % 3 == 0)
        .map(|i| format!("k{i:06}").into_bytes())
        .collect();
    let got: Vec<Vec<u8>> = scanned.iter().map(|(k, _)| k.clone()).collect();
    assert_eq!(got, expected, "leaf chain broken by merging");

    // And a range in the middle.
    let range = tree.range(&mut db, b"k000900", b"k001100").unwrap();
    assert!(range.iter().all(|(k, _)| k.as_slice() >= &b"k000900"[..]));
    assert_eq!(
        range.len(),
        expected
            .iter()
            .filter(|k| k.as_slice() >= &b"k000900"[..] && k.as_slice() < &b"k001100"[..])
            .count()
    );
}

/// Small trees must not be broken by rebalancing logic that assumes depth.
#[test]
fn small_trees_handle_deletion() {
    let (_d, mut db) = fresh();
    let mut tree = BTree::create(&mut db).unwrap();

    for i in 0..5u32 {
        tree.insert(&mut db, format!("k{i}").as_bytes(), b"v")
            .unwrap();
    }
    for i in 0..5u32 {
        assert!(tree.remove(&mut db, format!("k{i}").as_bytes()).unwrap());
        tree.verify(&mut db).unwrap();
    }
    assert!(tree.is_empty(&mut db).unwrap());

    // Removing from an empty tree is a no-op, not an error.
    assert!(!tree.remove(&mut db, b"k0").unwrap());
}

/// Deleting keys that were never present must not disturb the structure.
#[test]
fn removing_absent_keys_is_harmless() {
    let (_d, mut db) = fresh();
    let (mut tree, _) = build_deep(&mut db, 500);
    let before = stats(&tree, &mut db);

    for i in 5000..5100u32 {
        assert!(!tree.remove(&mut db, format!("k{i:06}").as_bytes()).unwrap());
    }
    assert_eq!(stats(&tree, &mut db), before);
}
