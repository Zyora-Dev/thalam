//! Scope isolation tests.
//!
//! These check the claim the whole design rests on: a handle for one scope
//! **cannot** read another scope's pages. Not "is refused" — cannot. The
//! tests go to the raw bytes where they can, because an assertion that an
//! API returned an error would only prove the API checks something.

use std::fs;

use tempfile::tempdir;
use thalam::{Db, Key, PageType};

fn master() -> Key {
    Key::from_bytes([200u8; 32])
}

/// The central property: one tenant's key does not open another's pages.
#[test]
fn a_scope_cannot_read_another_scopes_pages() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("t.db");

    let id = {
        let db = Db::create(&path, &master()).unwrap();
        let mut a = db.scope("tenant_a").unwrap();
        let id = a.alloc_page().unwrap();
        a.write_page(id, PageType::BTreeLeaf, b"tenant A private data")
            .unwrap();
        a.commit().unwrap();
        a.checkpoint().unwrap();
        id
    };

    let db = Db::open(&path, &master()).unwrap();

    // The owner reads it.
    let mut a = db.scope("tenant_a").unwrap();
    assert_eq!(a.read_page(id).unwrap().1, b"tenant A private data");

    // Another tenant cannot.
    let mut b = db.scope("tenant_b").unwrap();
    assert!(
        b.read_page(id).is_err(),
        "tenant B decrypted tenant A's page"
    );
}

/// Even the master key does not open scoped pages — it derives them, but a
/// root handle holds no scope keys until one is asked for.
#[test]
fn root_handle_cannot_read_scoped_pages_without_deriving() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("t.db");

    let id = {
        let db = Db::create(&path, &master()).unwrap();
        let mut a = db.scope("tenant_a").unwrap();
        let id = a.alloc_page().unwrap();
        a.write_page(id, PageType::BTreeLeaf, b"scoped").unwrap();
        a.commit().unwrap();
        a.checkpoint().unwrap();
        id
    };

    let mut root = Db::open(&path, &master()).unwrap();
    assert!(root.read_page(id).is_err());

    // But the master key can derive the scope and then read it.
    let mut a = root.scope("tenant_a").unwrap();
    assert_eq!(a.read_page(id).unwrap().1, b"scoped");
}

/// Many tenants, each isolated from all the others.
#[test]
fn tenants_are_mutually_isolated() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("t.db");

    let mut pages = Vec::new();
    {
        let db = Db::create(&path, &master()).unwrap();
        for t in 0..5 {
            let mut s = db.scope(&format!("tenant_{t}")).unwrap();
            let id = s.alloc_page().unwrap();
            s.write_page(id, PageType::BTreeLeaf, format!("secret of {t}").as_bytes())
                .unwrap();
            s.commit().unwrap();
            s.checkpoint().unwrap();
            pages.push((t, id));
        }
    }

    let db = Db::open(&path, &master()).unwrap();
    for (owner, id) in &pages {
        for reader in 0..5 {
            let mut s = db.scope(&format!("tenant_{reader}")).unwrap();
            let got = s.read_page(*id);
            if reader == *owner {
                assert_eq!(got.unwrap().1, format!("secret of {owner}").as_bytes());
            } else {
                assert!(got.is_err(), "tenant {reader} read tenant {owner}'s page");
            }
        }
    }
}

/// A read-only scope can read but not write.
#[test]
fn read_only_scope_cannot_write() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("t.db");
    let db = Db::create(&path, &master()).unwrap();

    let mut ro = db.scope_read_only("tenant_a").unwrap();
    let id = ro.alloc_page().unwrap();
    assert!(ro.write_page(id, PageType::BTreeLeaf, b"nope").is_err());
}

/// A read-only handle reads what the writer wrote — same key, restricted
/// API. Isolation between scopes is cryptographic; read-only is not.
#[test]
fn read_only_handle_reads_what_the_writer_wrote() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("t.db");

    let id = {
        let db = Db::create(&path, &master()).unwrap();
        let mut rw = db.scope("tenant_a").unwrap();
        let id = rw.alloc_page().unwrap();
        rw.write_page(id, PageType::BTreeLeaf, b"written by rw")
            .unwrap();
        rw.commit().unwrap();
        rw.checkpoint().unwrap();
        id
    };

    let db = Db::open(&path, &master()).unwrap();
    let mut rw = db.scope("tenant_a").unwrap();
    assert_eq!(rw.read_page(id).unwrap().1, b"written by rw");

    let mut ro = db.scope_read_only("tenant_a").unwrap();
    assert_eq!(ro.read_page(id).unwrap().1, b"written by rw");
    assert!(ro.write_page(id, PageType::BTreeLeaf, b"denied").is_err());
}

/// Zero configuration: a database with no scopes behaves exactly as before.
#[test]
fn unscoped_use_is_unchanged() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("t.db");

    let id = {
        let mut db = Db::create(&path, &master()).unwrap();
        let id = db.alloc_page().unwrap();
        db.write_page(id, PageType::BTreeLeaf, b"no scopes here")
            .unwrap();
        db.commit().unwrap();
        db.checkpoint().unwrap();
        id
    };

    let mut db = Db::open(&path, &master()).unwrap();
    assert_eq!(db.read_page(id).unwrap().1, b"no scopes here");
    assert!(db.current_scope().is_none());
}

/// Scope names must not appear in the file: a stolen database should not
/// reveal its tenants.
#[test]
fn scope_names_are_not_written_to_disk() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("t.db");
    let name = "acme_corporation_private";

    {
        let db = Db::create(&path, &master()).unwrap();
        let mut s = db.scope(name).unwrap();
        let id = s.alloc_page().unwrap();
        s.write_page(id, PageType::BTreeLeaf, b"data").unwrap();
        s.commit().unwrap();
        s.checkpoint().unwrap();
    }

    let raw = fs::read(&path).unwrap();
    assert!(
        !raw.windows(name.len()).any(|w| w == name.as_bytes()),
        "scope name leaked into the file"
    );
    let wal = fs::read(dir.path().join("t.db-wal")).unwrap();
    assert!(!wal.windows(name.len()).any(|w| w == name.as_bytes()));
}

/// Scoped data must be ciphertext on disk like everything else.
#[test]
fn scoped_data_is_encrypted_on_disk() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("t.db");
    let secret = b"TENANT_A_REVENUE_4_2_CRORE";

    {
        let db = Db::create(&path, &master()).unwrap();
        let mut s = db.scope("tenant_a").unwrap();
        for _ in 0..5 {
            let id = s.alloc_page().unwrap();
            s.write_page(id, PageType::BTreeLeaf, secret).unwrap();
        }
        s.commit().unwrap();
        s.checkpoint().unwrap();
    }

    let raw = fs::read(&path).unwrap();
    assert!(!raw.windows(secret.len()).any(|w| w == secret));
}

/// Destroying a scope makes its pages unreadable through this handle.
#[test]
fn destroying_a_scope_locks_its_data() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("t.db");

    let id = {
        let db = Db::create(&path, &master()).unwrap();
        let mut s = db.scope("departing_tenant").unwrap();
        let id = s.alloc_page().unwrap();
        s.write_page(id, PageType::BTreeLeaf, b"to be forgotten")
            .unwrap();
        s.commit().unwrap();
        s.checkpoint().unwrap();
        id
    };

    let mut db = Db::open(&path, &master()).unwrap();
    let mut s = db.scope("departing_tenant").unwrap();
    assert_eq!(s.read_page(id).unwrap().1, b"to be forgotten");
    drop(s);

    db.destroy_scope("departing_tenant").unwrap();
    // The page is still on disk, still ciphertext, and this handle no longer
    // holds the key for it.
    assert!(db.read_page(id).is_err());
}

/// Scopes must survive a crash like everything else.
#[test]
fn scoped_data_survives_crash() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("t.db");

    let id = {
        let db = Db::create(&path, &master()).unwrap();
        let mut s = db.scope("tenant_a").unwrap();
        let id = s.alloc_page().unwrap();
        s.write_page(id, PageType::BTreeLeaf, b"survives").unwrap();
        s.commit().unwrap();
        // Crash: committed, not checkpointed.
        id
    };

    let db = Db::open(&path, &master()).unwrap();
    let mut s = db.scope("tenant_a").unwrap();
    assert_eq!(s.read_page(id).unwrap().1, b"survives");
}

/// A wrong master key must not derive working scope keys.
#[test]
fn wrong_master_key_derives_useless_scopes() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("t.db");

    let id = {
        let db = Db::create(&path, &master()).unwrap();
        let mut s = db.scope("tenant_a").unwrap();
        let id = s.alloc_page().unwrap();
        s.write_page(id, PageType::BTreeLeaf, b"private").unwrap();
        s.commit().unwrap();
        s.checkpoint().unwrap();
        id
    };

    let db = Db::open(&path, &Key::from_bytes([1u8; 32])).unwrap();
    let mut s = db.scope("tenant_a").unwrap();
    assert!(s.read_page(id).is_err());
}

/// Scoped and unscoped pages coexist in one file.
#[test]
fn scoped_and_root_pages_coexist() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("t.db");

    let (root_id, scoped_id) = {
        let mut db = Db::create(&path, &master()).unwrap();
        let root_id = db.alloc_page().unwrap();
        db.write_page(root_id, PageType::BTreeLeaf, b"shared config")
            .unwrap();
        db.commit().unwrap();
        db.checkpoint().unwrap();

        let mut s = db.scope("tenant_a").unwrap();
        let scoped_id = s.alloc_page().unwrap();
        s.write_page(scoped_id, PageType::BTreeLeaf, b"tenant data")
            .unwrap();
        s.commit().unwrap();
        s.checkpoint().unwrap();
        (root_id, scoped_id)
    };

    let mut db = Db::open(&path, &master()).unwrap();
    assert_eq!(db.read_page(root_id).unwrap().1, b"shared config");
    assert!(db.read_page(scoped_id).is_err());

    let mut s = db.scope("tenant_a").unwrap();
    assert_eq!(s.read_page(scoped_id).unwrap().1, b"tenant data");
}
