//! Property-based tests.
//!
//! Every other test in this repo was written by someone who already
//! believed the code was correct, so they encode the same assumptions the
//! implementation does. These do not: they generate operation sequences
//! nobody chose and check invariants that must hold regardless.
//!
//! The B-tree is checked against `BTreeMap` as an oracle. If the two ever
//! disagree, the tree is wrong — there is no argument to have about which
//! behaviour was intended.

use std::collections::BTreeMap;

use proptest::collection::vec;
use proptest::prelude::*;
use tempfile::TempDir;
use thalam::node::Node;
use thalam::value::{decode_row, encode_row, Value};
use thalam::{BTree, Db, Key, Sql};

fn db() -> (TempDir, Db) {
    let dir = TempDir::new().unwrap();
    let db = Db::create(dir.path().join("t.db"), &Key::from_bytes([42u8; 32])).unwrap();
    (dir, db)
}

/// Keys short enough to be legal, arbitrary enough to be interesting.
fn arb_key() -> impl Strategy<Value = Vec<u8>> {
    vec(any::<u8>(), 1..64)
}

fn arb_value() -> impl Strategy<Value = Vec<u8>> {
    vec(any::<u8>(), 0..200)
}

/// One thing the tree can be asked to do.
#[derive(Debug, Clone)]
enum Op {
    Insert(Vec<u8>, Vec<u8>),
    Remove(Vec<u8>),
    Get(Vec<u8>),
}

fn arb_op() -> impl Strategy<Value = Op> {
    prop_oneof![
        3 => (arb_key(), arb_value()).prop_map(|(k, v)| Op::Insert(k, v)),
        1 => arb_key().prop_map(Op::Remove),
        1 => arb_key().prop_map(Op::Get),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 64,
        max_shrink_iters: 2000,
        ..ProptestConfig::default()
    })]

    /// The tree must agree with a BTreeMap on every operation, and stay
    /// structurally valid throughout.
    #[test]
    fn tree_matches_btreemap(ops in vec(arb_op(), 1..300)) {
        let (_dir, mut db) = db();
        let mut tree = BTree::create(&mut db).unwrap();
        let mut oracle: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();

        for op in &ops {
            match op {
                Op::Insert(k, v) => {
                    tree.insert(&mut db, k, v).unwrap();
                    oracle.insert(k.clone(), v.clone());
                }
                Op::Remove(k) => {
                    let removed = tree.remove(&mut db, k).unwrap();
                    prop_assert_eq!(removed, oracle.remove(k).is_some());
                }
                Op::Get(k) => {
                    let got = tree.get(&mut db, k).unwrap();
                    prop_assert_eq!(got.as_ref(), oracle.get(k));
                }
            }
        }

        // Structure, not just contents.
        let stats = tree.verify(&mut db).unwrap();
        prop_assert_eq!(stats.entries, oracle.len());

        // A scan must yield exactly the oracle's contents, in order.
        let scanned = tree.scan(&mut db).unwrap();
        let expected: Vec<(Vec<u8>, Vec<u8>)> =
            oracle.into_iter().collect();
        prop_assert_eq!(scanned, expected);
    }

    /// Ranges must return exactly the keys the oracle says they should.
    #[test]
    fn ranges_match_btreemap(
        keys in vec(arb_key(), 1..200),
        lo in arb_key(),
        hi in arb_key(),
    ) {
        let (_dir, mut db) = db();
        let mut tree = BTree::create(&mut db).unwrap();
        let mut oracle = BTreeMap::new();
        for k in &keys {
            tree.insert(&mut db, k, b"v").unwrap();
            oracle.insert(k.clone(), b"v".to_vec());
        }

        let (start, end) = if lo <= hi { (lo, hi) } else { (hi, lo) };
        let got: Vec<Vec<u8>> = tree
            .range(&mut db, &start, &end)
            .unwrap()
            .into_iter()
            .map(|(k, _)| k)
            .collect();
        let expected: Vec<Vec<u8>> = oracle
            .range(start..end)
            .map(|(k, _)| k.clone())
            .collect();
        prop_assert_eq!(got, expected);
    }

    /// Prefix scans must return every key with that prefix and nothing else.
    #[test]
    fn prefix_scans_are_exact(
        keys in vec(arb_key(), 1..150),
        prefix in vec(any::<u8>(), 0..4),
    ) {
        let (_dir, mut db) = db();
        let mut tree = BTree::create(&mut db).unwrap();
        for k in &keys {
            tree.insert(&mut db, k, b"v").unwrap();
        }

        let got: Vec<Vec<u8>> = tree
            .prefix(&mut db, &prefix)
            .unwrap()
            .into_iter()
            .map(|(k, _)| k)
            .collect();

        let mut expected: Vec<Vec<u8>> = keys
            .iter()
            .filter(|k| k.starts_with(&prefix))
            .cloned()
            .collect();
        expected.sort();
        expected.dedup();
        prop_assert_eq!(got, expected);
    }

    /// Whatever goes into a page comes back out of it.
    #[test]
    fn pages_roundtrip(payloads in vec(vec(any::<u8>(), 0..4000), 1..30)) {
        let (_dir, mut db) = db();
        let mut written = Vec::new();
        for payload in &payloads {
            let id = db.alloc_page().unwrap();
            db.write_page(id, thalam::PageType::BTreeLeaf, payload).unwrap();
            written.push((id, payload.clone()));
        }
        db.commit().unwrap();
        db.checkpoint().unwrap();

        for (id, payload) in written {
            prop_assert_eq!(db.read_page(id).unwrap().1, payload);
        }
    }

    /// Node encoding must be lossless for any legal node.
    #[test]
    fn node_encoding_roundtrips(
        entries in vec((vec(any::<u8>(), 1..40), vec(any::<u8>(), 0..40)), 1..40)
    ) {
        let mut node = Node::new_leaf();
        let mut expected = BTreeMap::new();
        for (k, v) in &entries {
            if node.is_overfull() {
                break;
            }
            node.leaf_insert(k, v).unwrap();
            expected.insert(k.clone(), v.clone());
        }

        let decoded = Node::decode(&node.encode().unwrap()).unwrap();
        prop_assert_eq!(decoded.len(), expected.len());
        for (i, (k, v)) in expected.iter().enumerate() {
            prop_assert_eq!(&decoded.keys[i], k);
            prop_assert_eq!(&decoded.values[i], v);
        }
    }

    /// The node decoder must never panic, whatever bytes it is handed.
    ///
    /// Pages are authenticated before they reach it, so this should be
    /// unreachable in practice — but a decoder that panics turns a bug
    /// elsewhere into a crash in someone's process.
    #[test]
    fn node_decoder_never_panics(bytes in vec(any::<u8>(), 0..5000)) {
        let _ = Node::decode(&bytes);
    }

    /// Row encoding must be lossless.
    #[test]
    fn rows_roundtrip(values in vec(arb_value_enum(), 0..20)) {
        let encoded = encode_row(&values);
        let decoded = decode_row(&encoded).unwrap();
        prop_assert_eq!(decoded.len(), values.len());
        for (a, b) in decoded.iter().zip(&values) {
            match (a, b) {
                // NaN is never equal to itself, so compare bit patterns.
                (Value::Real(x), Value::Real(y)) => {
                    prop_assert_eq!(x.to_bits(), y.to_bits());
                }
                _ => prop_assert_eq!(a, b),
            }
        }
    }

    /// The row decoder must never panic on arbitrary bytes.
    #[test]
    fn row_decoder_never_panics(bytes in vec(any::<u8>(), 0..2000)) {
        let _ = decode_row(&bytes);
    }

    /// Integer key encoding must preserve numeric order as byte order. This
    /// is what makes integer primary keys sort correctly.
    #[test]
    fn integer_keys_preserve_order(mut ints in vec(any::<i64>(), 2..100)) {
        ints.sort();
        ints.dedup();
        let encoded: Vec<Vec<u8>> = ints
            .iter()
            .map(|i| Value::Integer(*i).encode_key().unwrap())
            .collect();
        for pair in encoded.windows(2) {
            prop_assert!(pair[0] < pair[1], "byte order diverged from numeric order");
        }
    }

    /// Arbitrary SQL must never panic the engine. It may be rejected — that
    /// is the point — but it must be rejected cleanly.
    #[test]
    fn sql_never_panics(statement in "\\PC{0,200}") {
        let (_dir, mut db) = db();
        let mut sql = Sql::create(&mut db).unwrap();
        sql.execute(&mut db, "CREATE TABLE t (id INTEGER PRIMARY KEY, name TEXT)").unwrap();
        let _ = sql.execute(&mut db, &statement);
    }

    /// A committed write is always readable afterwards; an uncommitted one
    /// never survives a reopen.
    #[test]
    fn commit_is_the_durability_boundary(
        committed in vec(any::<u8>(), 1..100),
        uncommitted in vec(any::<u8>(), 1..100),
    ) {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("t.db");
        let key = Key::from_bytes([7u8; 32]);

        let id = {
            let mut db = Db::create(&path, &key).unwrap();
            let id = db.alloc_page().unwrap();
            db.write_page(id, thalam::PageType::BTreeLeaf, &committed).unwrap();
            db.commit().unwrap();
            db.write_page(id, thalam::PageType::BTreeLeaf, &uncommitted).unwrap();
            id
        };

        let mut db = Db::open(&path, &key).unwrap();
        prop_assert_eq!(db.read_page(id).unwrap().1, committed);
    }
}

/// A `Value` of any variant.
fn arb_value_enum() -> impl Strategy<Value = Value> {
    prop_oneof![
        Just(Value::Null),
        any::<i64>().prop_map(Value::Integer),
        any::<f64>().prop_map(Value::Real),
        ".{0,50}".prop_map(Value::Text),
        vec(any::<u8>(), 0..50).prop_map(Value::Blob),
        any::<bool>().prop_map(Value::Boolean),
    ]
}
