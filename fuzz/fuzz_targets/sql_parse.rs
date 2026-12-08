//! Arbitrary SQL against the engine.
//!
//! Rejecting a statement is correct and expected. Panicking is not, and
//! neither is accepting something the engine then mishandles -- the reason
//! this runs statements rather than only parsing them.
#![no_main]

use libfuzzer_sys::fuzz_target;
use thalam::{Db, Key, Sql};

fuzz_target!(|data: &[u8]| {
    let Ok(statement) = std::str::from_utf8(data) else {
        return;
    };
    // Keep inputs small: a megabyte of SQL tests the allocator, not the
    // parser, and slows the fuzzer down for no coverage.
    if statement.len() > 4096 {
        return;
    }

    let Ok(dir) = tempfile::TempDir::new() else {
        return;
    };
    let Ok(mut db) = Db::create(dir.path().join("f.db"), &Key::from_bytes([1u8; 32])) else {
        return;
    };
    let Ok(mut sql) = Sql::create(&mut db) else {
        return;
    };
    let _ = sql.execute(
        &mut db,
        "CREATE TABLE t (id INTEGER PRIMARY KEY, name TEXT NOT NULL, email TEXT UNIQUE)",
    );
    let _ = sql.execute(&mut db, "INSERT INTO t (id, name) VALUES (1, 'seed')");

    let _ = sql.execute(&mut db, statement);
});
