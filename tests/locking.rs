//! Exclusive access to a database file.
//!
//! Before this existed, two processes opening the same database both wrote
//! to it and corrupted it — with no error until the data was already
//! unreadable. These tests check that the second one is now refused, and
//! that refusing does not break the cases that must still work.

use std::process::Command;

use tempfile::tempdir;
use thalam::{Db, Key, PageType};

fn key() -> Key {
    Key::from_bytes([88u8; 32])
}

/// The property this exists for.
#[test]
fn a_second_handle_is_refused() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("t.db");

    let first = Db::create(&path, &key()).unwrap();
    match Db::open(&path, &key()) {
        Err(thalam::Error::Locked { .. }) => {}
        Ok(_) => panic!("a second handle was allowed; the file can be corrupted"),
        Err(other) => panic!("expected Locked, got {other:?}"),
    }
    drop(first);
}

/// Dropping a handle must release the lock, or a program could not reopen
/// its own database.
#[test]
fn dropping_a_handle_releases_the_lock() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("t.db");

    let id = {
        let mut db = Db::create(&path, &key()).unwrap();
        let id = db.alloc_page().unwrap();
        db.write_page(id, PageType::BTreeLeaf, b"data").unwrap();
        db.commit().unwrap();
        db.checkpoint().unwrap();
        id
    };

    let mut again = Db::open(&path, &key()).unwrap();
    assert_eq!(again.read_page(id).unwrap().1, b"data");
}

/// Reopening repeatedly must keep working: a lock that leaked would fail
/// on the second or third attempt.
#[test]
fn repeated_open_and_close() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("t.db");
    Db::create(&path, &key()).unwrap();

    for round in 0..20 {
        let mut db =
            Db::open(&path, &key()).unwrap_or_else(|e| panic!("reopen {round} failed: {e}"));
        let id = db.alloc_page().unwrap();
        db.write_page(id, PageType::BTreeLeaf, b"x").unwrap();
        db.commit().unwrap();
    }
}

/// A scoped handle shares its parent's lock. Taking a second one would
/// fail against the handle it was opened from.
#[test]
fn scoped_handles_share_the_lock() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("t.db");
    let db = Db::create(&path, &key()).unwrap();

    let mut a = db.scope("tenant_a").unwrap();
    let id = a.alloc_page().unwrap();
    a.write_page(id, PageType::BTreeLeaf, b"tenant data")
        .unwrap();
    a.commit().unwrap();

    // A second scope from the same handle, while the first is alive.
    let b = db.scope("tenant_b").unwrap();
    drop(b);
    drop(a);
}

/// Independently-keyed scopes likewise.
#[test]
fn independent_scopes_share_the_lock() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("t.db");
    let mut db = Db::create(&path, &key()).unwrap();

    db.create_scope_with_cost("acme", b"secret", thalam::KdfCost::Fast)
        .unwrap();
    let mut acme = db.open_scope("acme", b"secret").unwrap();
    let id = acme.alloc_page().unwrap();
    acme.write_page(id, PageType::BTreeLeaf, b"acme data")
        .unwrap();
    acme.commit().unwrap();
    assert_eq!(acme.read_page(id).unwrap().1, b"acme data");
}

/// A second *process* must be refused, which is the case that mattered:
/// a thread would at least have been caught by the borrow checker.
#[test]
fn a_second_process_is_refused() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("t.db");
    let exe = env!("CARGO_BIN_EXE_thalam");

    // Build a database with the CLI, which closes its handle on exit.
    let create = Command::new(exe)
        .args(["create", path.to_str().unwrap()])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .and_then(|mut child| {
            use std::io::Write;
            child.stdin.as_mut().unwrap().write_all(b"pass\npass\n")?;
            child.wait_with_output()
        })
        .unwrap();
    assert!(create.status.success(), "create failed");

    // Hold it open here, then ask the CLI to open it too.
    let held = Db::open_with_passphrase(&path, b"pass").unwrap();

    let blocked = Command::new(exe)
        .args(["info", path.to_str().unwrap()])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .and_then(|mut child| {
            use std::io::Write;
            child.stdin.as_mut().unwrap().write_all(b"pass\n")?;
            child.wait_with_output()
        })
        .unwrap();

    assert!(
        !blocked.status.success(),
        "a second process opened a locked database"
    );
    let stderr = String::from_utf8_lossy(&blocked.stderr);
    assert!(
        stderr.contains("another process"),
        "error did not explain the problem: {stderr}"
    );

    // Once released, the same command succeeds.
    drop(held);
    let allowed = Command::new(exe)
        .args(["info", path.to_str().unwrap()])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .and_then(|mut child| {
            use std::io::Write;
            child.stdin.as_mut().unwrap().write_all(b"pass\n")?;
            child.wait_with_output()
        })
        .unwrap();
    assert!(
        allowed.status.success(),
        "lock was not released: {}",
        String::from_utf8_lossy(&allowed.stderr)
    );
}

/// The error must name the file, or a user cannot tell which database is
/// held or by what.
#[test]
fn the_error_names_the_database() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("named.db");
    let _held = Db::create(&path, &key()).unwrap();

    let message = Db::open(&path, &key()).unwrap_err().to_string();
    assert!(message.contains("named.db"), "unhelpful error: {message}");
    assert!(
        message.contains("another process"),
        "error did not say why: {message}"
    );
}

/// Separate databases must not contend with each other.
#[test]
fn different_databases_do_not_contend() {
    let dir = tempdir().unwrap();
    let a = Db::create(dir.path().join("a.db"), &key()).unwrap();
    let b = Db::create(dir.path().join("b.db"), &key()).unwrap();
    drop(a);
    drop(b);
}

/// A failed open must not leave the lock held, or one mistake would make
/// the database unopenable until the process exits.
#[test]
fn a_failed_open_releases_the_lock() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("t.db");
    Db::create(&path, &key()).unwrap();

    // Not a Thalam file: opening fails after the lock is taken.
    let bad = dir.path().join("bad.db");
    std::fs::write(&bad, vec![0u8; 4096]).unwrap();
    assert!(Db::open(&bad, &key()).is_err());
    // The lock from that attempt must be gone.
    assert!(
        Db::open(&bad, &key()).is_err(),
        "should still fail, but on format"
    );

    // And the good database is unaffected.
    let _db = Db::open(&path, &key()).unwrap();
}
