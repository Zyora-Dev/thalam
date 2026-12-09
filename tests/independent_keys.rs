//! Independent scope keys: no single secret opens the database.
//!
//! The property under test is the one the design exists for — compromising
//! one tenant's credential exposes that tenant and nothing else. These tests
//! try every wrong secret against every scope, because an isolation claim
//! that is only tested in the happy direction is not tested.

use std::fs;

use tempfile::tempdir;
use thalam::{BTree, Db, KdfCost, Key, PageType};

fn db_key() -> Key {
    Key::from_bytes([77u8; 32])
}

/// Tests use the cheap KDF; production defaults to Argon2id at full cost.
fn make_scope(db: &mut Db, name: &str, secret: &[u8]) {
    db.create_scope_with_cost(name, secret, KdfCost::Fast)
        .unwrap();
}

#[test]
fn create_and_open_an_independent_scope() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("t.db");
    let mut db = Db::create(&path, &db_key()).unwrap();

    make_scope(&mut db, "tenant_a", b"A's secret");
    let mut a = db.open_scope("tenant_a", b"A's secret").unwrap();

    let id = a.alloc_page().unwrap();
    a.write_page(id, PageType::BTreeLeaf, b"tenant A data")
        .unwrap();
    a.commit().unwrap();
    a.checkpoint().unwrap();

    let mut reopened = db.open_scope("tenant_a", b"A's secret").unwrap();
    assert_eq!(reopened.read_page(id).unwrap().1, b"tenant A data");
}

/// The central claim: one tenant's secret opens exactly one tenant.
#[test]
fn a_compromised_secret_exposes_only_its_own_scope() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("t.db");
    let mut db = Db::create(&path, &db_key()).unwrap();

    let tenants = [
        ("tenant_a", &b"secret A"[..]),
        ("tenant_b", &b"secret B"[..]),
        ("tenant_c", &b"secret C"[..]),
    ];
    for (name, secret) in &tenants {
        make_scope(&mut db, name, secret);
    }

    let mut pages = Vec::new();
    for (name, secret) in &tenants {
        let mut s = db.open_scope(name, secret).unwrap();
        let id = s.alloc_page().unwrap();
        s.write_page(
            id,
            PageType::BTreeLeaf,
            format!("{name} private").as_bytes(),
        )
        .unwrap();
        s.commit().unwrap();
        s.checkpoint().unwrap();
        pages.push((*name, id));
    }

    // Every secret against every scope: only the diagonal may open.
    for (holder, held_secret) in &tenants {
        for (target, _) in &tenants {
            let opened = db.open_scope(target, held_secret);
            if holder == target {
                assert!(opened.is_ok(), "{holder} could not open its own scope");
            } else {
                assert!(
                    opened.is_err(),
                    "{holder}'s secret opened {target} — isolation broken"
                );
            }
        }
    }

    // And the data itself stays unreadable across scopes.
    let mut a = db.open_scope("tenant_a", b"secret A").unwrap();
    let (_, b_page) = pages[1];
    assert!(
        a.read_page(b_page).is_err(),
        "tenant A read tenant B's page"
    );
}

/// The database key must not be a backdoor into independently-keyed scopes.
#[test]
fn the_database_key_alone_cannot_open_a_scope() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("t.db");

    let id = {
        let mut db = Db::create(&path, &db_key()).unwrap();
        make_scope(&mut db, "tenant_a", b"A's own secret");
        let mut a = db.open_scope("tenant_a", b"A's own secret").unwrap();
        let id = a.alloc_page().unwrap();
        a.write_page(id, PageType::BTreeLeaf, b"not even the db key")
            .unwrap();
        a.commit().unwrap();
        a.checkpoint().unwrap();
        id
    };

    // Holding the database key, which opened the file, is not enough.
    let mut db = Db::open(&path, &db_key()).unwrap();
    assert!(db.read_page(id).is_err());
    assert!(db.open_scope("tenant_a", b"guessing").is_err());
    assert!(db.open_scope("tenant_a", b"").is_err());

    // Only the scope's own secret works.
    let mut a = db.open_scope("tenant_a", b"A's own secret").unwrap();
    assert_eq!(a.read_page(id).unwrap().1, b"not even the db key");
}

/// Two tenants choosing the same passphrase must still be isolated.
#[test]
fn identical_secrets_still_produce_independent_scopes() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("t.db");
    let mut db = Db::create(&path, &db_key()).unwrap();

    make_scope(&mut db, "tenant_a", b"password123");
    make_scope(&mut db, "tenant_b", b"password123");

    let mut a = db.open_scope("tenant_a", b"password123").unwrap();
    let id = a.alloc_page().unwrap();
    a.write_page(id, PageType::BTreeLeaf, b"A's data").unwrap();
    a.commit().unwrap();
    a.checkpoint().unwrap();

    // The shared passphrase opens B's scope, but B's key is a different key,
    // so A's pages stay closed to it.
    let mut b = db.open_scope("tenant_b", b"password123").unwrap();
    assert!(
        b.read_page(id).is_err(),
        "shared passphrase broke isolation"
    );
}

#[test]
fn rotating_a_secret_does_not_touch_the_data() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("t.db");
    let mut db = Db::create(&path, &db_key()).unwrap();

    make_scope(&mut db, "tenant_a", b"old secret");
    let id = {
        let mut a = db.open_scope("tenant_a", b"old secret").unwrap();
        let id = a.alloc_page().unwrap();
        a.write_page(id, PageType::BTreeLeaf, b"unchanged by rotation")
            .unwrap();
        a.commit().unwrap();
        a.checkpoint().unwrap();
        id
    };

    db.rotate_scope_secret("tenant_a", b"old secret", b"new secret")
        .unwrap();

    assert!(db.open_scope("tenant_a", b"old secret").is_err());
    let mut a = db.open_scope("tenant_a", b"new secret").unwrap();
    assert_eq!(
        a.read_page(id).unwrap().1,
        b"unchanged by rotation",
        "data should survive a secret rotation untouched"
    );
}

#[test]
fn rotation_rejects_a_wrong_old_secret() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("t.db");
    let mut db = Db::create(&path, &db_key()).unwrap();
    make_scope(&mut db, "tenant_a", b"right");
    assert!(db
        .rotate_scope_secret("tenant_a", b"wrong", b"new")
        .is_err());
    assert!(db.open_scope("tenant_a", b"right").is_ok());
}

/// Destroying the key makes the data unreadable to everyone, including
/// someone who still knows the secret.
#[test]
fn destroying_the_key_erases_the_scope() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("t.db");
    let mut db = Db::create(&path, &db_key()).unwrap();

    make_scope(&mut db, "departing", b"their secret");
    let id = {
        let mut s = db.open_scope("departing", b"their secret").unwrap();
        let id = s.alloc_page().unwrap();
        s.write_page(id, PageType::BTreeLeaf, b"to be forgotten")
            .unwrap();
        s.commit().unwrap();
        s.checkpoint().unwrap();
        id
    };

    assert!(db.destroy_scope_key("departing").unwrap());
    assert!(!db.destroy_scope_key("departing").unwrap());

    // The secret is still correct, and it no longer helps: the wrapped key
    // it would have unwrapped is gone.
    assert!(db.open_scope("departing", b"their secret").is_err());
    assert!(db.read_page(id).is_err());
    // Released before reopening: a handle holds an exclusive lock for its
    // whole lifetime.
    drop(db);

    // It stays gone across a reopen.
    let db = Db::open(&path, &db_key()).unwrap();
    assert!(db.open_scope("departing", b"their secret").is_err());
}

#[test]
fn keyring_survives_reopen() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("t.db");
    {
        let mut db = Db::create(&path, &db_key()).unwrap();
        for i in 0..10 {
            make_scope(
                &mut db,
                &format!("tenant_{i}"),
                format!("secret {i}").as_bytes(),
            );
        }
        assert_eq!(db.scope_count().unwrap(), 10);
    }

    let db = Db::open(&path, &db_key()).unwrap();
    assert_eq!(db.scope_count().unwrap(), 10);
    for i in 0..10 {
        assert!(db
            .open_scope(&format!("tenant_{i}"), format!("secret {i}").as_bytes())
            .is_ok());
    }
}

#[test]
fn duplicate_scope_is_rejected() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("t.db");
    let mut db = Db::create(&path, &db_key()).unwrap();
    make_scope(&mut db, "tenant_a", b"first");
    assert!(db
        .create_scope_with_cost("tenant_a", b"second", KdfCost::Fast)
        .is_err());
    // The original key must survive the rejected attempt.
    assert!(db.open_scope("tenant_a", b"first").is_ok());
}

#[test]
fn unknown_scope_is_reported() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("t.db");
    let db = Db::create(&path, &db_key()).unwrap();
    assert!(db.open_scope("never_created", b"secret").is_err());
}

/// Neither the secrets nor the unwrapped keys may appear in the file.
#[test]
fn no_secret_or_key_reaches_disk() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("t.db");
    let secret = b"TENANT_A_MASTER_PASSPHRASE_9f3b";

    let mut db = Db::create(&path, &db_key()).unwrap();
    make_scope(&mut db, "tenant_a", secret);
    let mut a = db.open_scope("tenant_a", secret).unwrap();
    let id = a.alloc_page().unwrap();
    a.write_page(id, PageType::BTreeLeaf, b"PAYLOAD_SECRET_VALUE")
        .unwrap();
    a.commit().unwrap();
    a.checkpoint().unwrap();

    let raw = fs::read(&path).unwrap();
    assert!(
        !raw.windows(secret.len()).any(|w| w == secret),
        "secret on disk"
    );
    assert!(
        !raw.windows(20).any(|w| w == b"PAYLOAD_SECRET_VALUE"),
        "data on disk"
    );
    assert!(
        !raw.windows(8).any(|w| w == b"tenant_a"),
        "scope name on disk"
    );
}

/// A full B-tree inside an independently-keyed scope.
#[test]
fn trees_inside_independent_scopes_are_isolated() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("t.db");
    let mut db = Db::create(&path, &db_key()).unwrap();

    make_scope(&mut db, "acme", b"acme secret");
    make_scope(&mut db, "globex", b"globex secret");

    let root = {
        let mut a = db.open_scope("acme", b"acme secret").unwrap();
        let mut tree = BTree::create(&mut a).unwrap();
        for i in 0..500u32 {
            tree.insert(
                &mut a,
                format!("row{i:04}").as_bytes(),
                b"acme confidential",
            )
            .unwrap();
        }
        a.commit().unwrap();
        a.checkpoint().unwrap();
        tree.root()
    };

    let mut acme = db.open_scope("acme", b"acme secret").unwrap();
    let tree = BTree::open(root);
    assert_eq!(tree.len(&mut acme).unwrap(), 500);

    let mut globex = db.open_scope("globex", b"globex secret").unwrap();
    assert!(
        tree.get(&mut globex, b"row0001").is_err(),
        "globex read acme's tree"
    );
}

/// Independent scopes must survive a crash like everything else.
#[test]
fn independent_scope_survives_crash() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("t.db");

    let id = {
        let mut db = Db::create(&path, &db_key()).unwrap();
        make_scope(&mut db, "tenant_a", b"A secret");
        let mut a = db.open_scope("tenant_a", b"A secret").unwrap();
        let id = a.alloc_page().unwrap();
        a.write_page(id, PageType::BTreeLeaf, b"survives").unwrap();
        a.commit().unwrap();
        // Crash: committed, never checkpointed.
        id
    };

    let db = Db::open(&path, &db_key()).unwrap();
    let mut a = db.open_scope("tenant_a", b"A secret").unwrap();
    assert_eq!(a.read_page(id).unwrap().1, b"survives");
}

/// Many tenants in one file, each independently keyed.
#[test]
fn many_independent_tenants_in_one_file() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("t.db");
    let mut db = Db::create(&path, &db_key()).unwrap();

    const N: usize = 30;
    for i in 0..N {
        make_scope(&mut db, &format!("t{i}"), format!("s{i}").as_bytes());
    }
    assert_eq!(db.scope_count().unwrap(), N);

    for i in 0..N {
        let mut s = db
            .open_scope(&format!("t{i}"), format!("s{i}").as_bytes())
            .unwrap();
        let id = s.alloc_page().unwrap();
        s.write_page(id, PageType::BTreeLeaf, format!("data {i}").as_bytes())
            .unwrap();
        s.commit().unwrap();
        s.checkpoint().unwrap();
    }

    // Spot-check that neighbouring secrets do not cross over.
    for i in 0..N {
        let wrong = format!("s{}", (i + 1) % N);
        assert!(
            db.open_scope(&format!("t{i}"), wrong.as_bytes()).is_err(),
            "tenant {i} opened with a neighbour's secret"
        );
    }
}

#[test]
fn read_only_independent_scope_cannot_write() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("t.db");
    let mut db = Db::create(&path, &db_key()).unwrap();
    make_scope(&mut db, "tenant_a", b"secret");

    let mut rw = db.open_scope("tenant_a", b"secret").unwrap();
    let id = rw.alloc_page().unwrap();
    rw.write_page(id, PageType::BTreeLeaf, b"written").unwrap();
    rw.commit().unwrap();
    rw.checkpoint().unwrap();

    let mut ro = db.open_scope_read_only("tenant_a", b"secret").unwrap();
    assert_eq!(ro.read_page(id).unwrap().1, b"written");
    assert!(ro.write_page(id, PageType::BTreeLeaf, b"denied").is_err());
}
