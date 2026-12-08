//! Differential testing against SQLite.
//!
//! The property tests use `BTreeMap` as an oracle for tree behaviour. This
//! uses SQLite as an oracle for *SQL semantics*, which is the part no
//! hand-written test can check honestly: a test asserts what its author
//! believed `WHERE age > 30` should return, and the author is the same
//! person who wrote the implementation.
//!
//! # Where Thalam deliberately differs
//!
//! A naive comparison would flag these as bugs. They are documented
//! choices, so the harness avoids generating queries that depend on them:
//!
//! - **NULL comparisons.** Thalam evaluates them to false rather than
//!   propagating three-valued logic. `WHERE x = NULL` matches nothing in
//!   both engines, but `NOT (x = NULL)` matches everything in Thalam and
//!   nothing in SQLite. Queries here use `IS NULL` instead.
//! - **Typing.** SQLite has dynamic typing with affinity; Thalam enforces
//!   declared column types. Only well-typed values are generated.
//! - **Row order without ORDER BY.** Both happen to return primary key
//!   order for these queries, and the harness sorts anyway rather than
//!   depending on it.
//!
//! Anything outside that list disagreeing is a bug in Thalam.

use rusqlite::Connection;
use tempfile::TempDir;
use thalam::{Db, Key, Outcome, Sql, Value};

const SCHEMA: &str = "CREATE TABLE items (
    id    INTEGER PRIMARY KEY,
    name  TEXT NOT NULL,
    email TEXT UNIQUE,
    score INTEGER,
    ratio REAL
)";

/// Both engines, holding identical data.
struct Pair {
    _dir: TempDir,
    db: Db,
    sql: Sql,
    sqlite: Connection,
}

/// A row rendered into a comparable form.
///
/// Values are compared as strings because the two engines return different
/// Rust types for the same SQL value. Reals are rounded: SQLite and Thalam
/// both store IEEE doubles, but formatting differs in the last digit, and
/// that is not a semantic disagreement.
type Row = Vec<String>;

fn render(v: &Value) -> String {
    match v {
        Value::Null => "NULL".into(),
        Value::Integer(i) => i.to_string(),
        Value::Real(f) => format!("{f:.6}"),
        Value::Text(s) => s.clone(),
        Value::Blob(b) => format!("blob:{}", b.len()),
        Value::Boolean(b) => b.to_string(),
        // SQLite has no vector type, so these never appear in a comparison
        // against it. Rendered for completeness rather than compared.
        Value::Vector(v) => format!("vector:{}", v.dimension()),
        // An internal reference. Reaching a caller would be a bug, so make
        // it loud rather than rendering something plausible.
        Value::Overflow(page, len) => {
            panic!("unresolved overflow reference leaked to a caller: {len} bytes at page {page}")
        }
    }
}

impl Pair {
    fn new() -> Pair {
        let dir = TempDir::new().unwrap();
        let mut db = Db::create(dir.path().join("t.db"), &Key::from_bytes([21u8; 32])).unwrap();
        let mut sql = Sql::create(&mut db).unwrap();
        sql.execute(&mut db, SCHEMA).unwrap();

        let sqlite = Connection::open_in_memory().unwrap();
        sqlite.execute_batch(SCHEMA).unwrap();

        Pair {
            _dir: dir,
            db,
            sql,
            sqlite,
        }
    }

    /// Run a statement on both, asserting they agree on success or failure.
    fn exec_both(&mut self, statement: &str) {
        let thalam = self.sql.execute(&mut self.db, statement);
        let sqlite = self.sqlite.execute_batch(statement);
        assert_eq!(
            thalam.is_ok(),
            sqlite.is_ok(),
            "engines disagreed on whether this is valid: {statement}\n  \
             thalam: {thalam:?}\n  sqlite: {:?}",
            sqlite.err()
        );
    }

    /// Run a query on both and compare the rows.
    fn query_both(&mut self, query: &str) {
        let thalam_rows = match self.sql.execute(&mut self.db, query) {
            Ok(Outcome::Rows { rows, .. }) => {
                let mut out: Vec<Row> = rows
                    .iter()
                    .map(|r| r.iter().map(render).collect())
                    .collect();
                out.sort();
                out
            }
            Ok(other) => panic!("expected rows from `{query}`, got {other:?}"),
            Err(e) => panic!("thalam rejected `{query}`: {e}"),
        };

        let mut stmt = self
            .sqlite
            .prepare(query)
            .unwrap_or_else(|e| panic!("sqlite rejected `{query}`: {e}"));
        let column_count = stmt.column_count();
        let mut sqlite_rows: Vec<Row> = stmt
            .query_map([], |row| {
                let mut cells = Vec::with_capacity(column_count);
                for i in 0..column_count {
                    cells.push(match row.get_ref(i).unwrap() {
                        rusqlite::types::ValueRef::Null => "NULL".to_string(),
                        rusqlite::types::ValueRef::Integer(v) => v.to_string(),
                        rusqlite::types::ValueRef::Real(v) => format!("{v:.6}"),
                        rusqlite::types::ValueRef::Text(v) => {
                            String::from_utf8_lossy(v).into_owned()
                        }
                        rusqlite::types::ValueRef::Blob(v) => format!("blob:{}", v.len()),
                    });
                }
                Ok(cells)
            })
            .unwrap()
            .map(|r| r.unwrap())
            .collect();
        sqlite_rows.sort();

        assert_eq!(
            thalam_rows, sqlite_rows,
            "\nengines disagreed on: {query}\n  thalam: {thalam_rows:?}\n  sqlite: {sqlite_rows:?}"
        );
    }

    /// Fill both engines with the same deterministic data.
    fn seed(&mut self, n: u32) {
        for i in 1..=n {
            let score = if i % 7 == 0 {
                "NULL".to_string()
            } else {
                ((i * 13) % 100).to_string()
            };
            let ratio = format!("{}.5", i % 20);
            let email = if i % 11 == 0 {
                "NULL".to_string()
            } else {
                format!("'user{i}@example.in'")
            };
            self.exec_both(&format!(
                "INSERT INTO items (id, name, email, score, ratio) \
                 VALUES ({i}, 'name {i}', {email}, {score}, {ratio})"
            ));
        }
    }
}

#[test]
fn select_all_matches() {
    let mut p = Pair::new();
    p.seed(100);
    p.query_both("SELECT * FROM items");
    p.query_both("SELECT id FROM items");
    p.query_both("SELECT name, score FROM items");
}

#[test]
fn primary_key_lookups_match() {
    let mut p = Pair::new();
    p.seed(200);
    for id in [1, 2, 57, 100, 199, 200, 201, 9999] {
        p.query_both(&format!("SELECT * FROM items WHERE id = {id}"));
    }
}

#[test]
fn unique_column_lookups_match() {
    let mut p = Pair::new();
    p.seed(100);
    for i in [1, 13, 50, 99] {
        p.query_both(&format!(
            "SELECT id, name FROM items WHERE email = 'user{i}@example.in'"
        ));
    }
    p.query_both("SELECT id FROM items WHERE email = 'nobody@example.in'");
}

#[test]
fn comparison_operators_match() {
    let mut p = Pair::new();
    p.seed(150);
    for op in ["=", "!=", "<", "<=", ">", ">="] {
        for value in [0, 1, 50, 99, 100] {
            p.query_both(&format!("SELECT id FROM items WHERE score {op} {value}"));
        }
    }
}

#[test]
fn integer_boundaries_match() {
    let mut p = Pair::new();
    p.exec_both("INSERT INTO items (id, name, score) VALUES (-9223372036854775808, 'min', 1)");
    p.exec_both("INSERT INTO items (id, name, score) VALUES (-1, 'neg', 2)");
    p.exec_both("INSERT INTO items (id, name, score) VALUES (0, 'zero', 3)");
    p.exec_both("INSERT INTO items (id, name, score) VALUES (9223372036854775807, 'max', 4)");

    p.query_both("SELECT id, name FROM items");
    p.query_both("SELECT id FROM items WHERE id < 0");
    p.query_both("SELECT id FROM items WHERE id = -1");
    p.query_both("SELECT name FROM items WHERE id = -9223372036854775808");
    p.query_both("SELECT name FROM items WHERE id = 9223372036854775807");
}

#[test]
fn and_or_not_match() {
    let mut p = Pair::new();
    p.seed(150);
    p.query_both("SELECT id FROM items WHERE score > 20 AND score < 60");
    p.query_both("SELECT id FROM items WHERE score < 10 OR score > 90");
    p.query_both("SELECT id FROM items WHERE NOT (score > 50)");
    p.query_both("SELECT id FROM items WHERE id > 10 AND id < 20 AND score > 30");
    p.query_both("SELECT id FROM items WHERE (id = 5 OR id = 10) AND score > 0");
}

/// NULL handling via IS NULL, which both engines agree on. Equality against
/// NULL is a documented divergence and is not tested here.
#[test]
fn is_null_matches() {
    let mut p = Pair::new();
    p.seed(100);
    p.query_both("SELECT id FROM items WHERE score IS NULL");
    p.query_both("SELECT id FROM items WHERE score IS NOT NULL");
    p.query_both("SELECT id FROM items WHERE email IS NULL");
    p.query_both("SELECT id, score FROM items WHERE email IS NULL AND score IS NOT NULL");
}

#[test]
fn text_comparisons_match() {
    let mut p = Pair::new();
    for (i, name) in ["apple", "banana", "cherry", "date", "Apple", "BANANA"]
        .iter()
        .enumerate()
    {
        p.exec_both(&format!(
            "INSERT INTO items (id, name, score) VALUES ({}, '{name}', {i})",
            i + 1
        ));
    }
    p.query_both("SELECT name FROM items WHERE name = 'apple'");
    p.query_both("SELECT name FROM items WHERE name > 'banana'");
    p.query_both("SELECT name FROM items WHERE name < 'cherry'");
    // Case sensitivity: both compare bytes, so 'Apple' < 'apple'.
    p.query_both("SELECT name FROM items WHERE name = 'Apple'");
}

#[test]
fn unicode_text_matches() {
    let mut p = Pair::new();
    for (i, name) in ["ராஜேஷ்", "प्रिया", "李明", "Ωμέγα", "emoji 🎉"]
        .iter()
        .enumerate()
    {
        p.exec_both(&format!(
            "INSERT INTO items (id, name, score) VALUES ({}, '{name}', {i})",
            i + 1
        ));
    }
    p.query_both("SELECT name FROM items");
    p.query_both("SELECT id FROM items WHERE name = 'प्रिया'");
    p.query_both("SELECT name FROM items WHERE name > 'A'");
}

#[test]
fn real_values_match() {
    let mut p = Pair::new();
    p.seed(50);
    p.query_both("SELECT id, ratio FROM items WHERE ratio > 10.0");
    p.query_both("SELECT id FROM items WHERE ratio = 5.5");
    p.query_both("SELECT id FROM items WHERE ratio < 2.5");
}

#[test]
fn updates_match() {
    let mut p = Pair::new();
    p.seed(100);
    p.exec_both("UPDATE items SET score = 999 WHERE id = 50");
    p.query_both("SELECT id, score FROM items WHERE score = 999");

    p.exec_both("UPDATE items SET name = 'renamed' WHERE id > 90");
    p.query_both("SELECT id, name FROM items WHERE name = 'renamed'");

    // Updating an indexed column must move the index entry in both.
    p.exec_both("UPDATE items SET email = 'moved@example.in' WHERE id = 1");
    p.query_both("SELECT id FROM items WHERE email = 'moved@example.in'");
    p.query_both("SELECT id FROM items WHERE email = 'user1@example.in'");
}

#[test]
fn deletes_match() {
    let mut p = Pair::new();
    p.seed(100);
    p.exec_both("DELETE FROM items WHERE id = 50");
    p.query_both("SELECT id FROM items WHERE id = 50");
    p.query_both("SELECT id FROM items");

    p.exec_both("DELETE FROM items WHERE score > 80");
    p.query_both("SELECT id, score FROM items");
}

#[test]
fn delete_all_then_reinsert_matches() {
    let mut p = Pair::new();
    p.seed(50);
    p.exec_both("DELETE FROM items");
    p.query_both("SELECT * FROM items");

    p.seed(30);
    p.query_both("SELECT id FROM items");
}

/// Both engines must reject the same constraint violations.
#[test]
fn constraint_violations_match() {
    let mut p = Pair::new();
    p.seed(10);

    // Duplicate primary key.
    p.exec_both("INSERT INTO items (id, name) VALUES (5, 'duplicate')");
    // Duplicate unique value.
    p.exec_both("INSERT INTO items (id, name, email) VALUES (500, 'x', 'user1@example.in')");
    // NOT NULL violation.
    p.exec_both("INSERT INTO items (id, name) VALUES (501, NULL)");

    // And the table must be unchanged by the rejections.
    p.query_both("SELECT id, name FROM items");
}

#[test]
fn limit_matches() {
    let mut p = Pair::new();
    p.seed(100);
    // Both return primary key order for a bare scan, and the harness sorts,
    // so comparing counts is the meaningful part.
    for n in [0, 1, 10, 99, 100, 200] {
        let t = match p
            .sql
            .execute(&mut p.db, &format!("SELECT id FROM items LIMIT {n}"))
        {
            Ok(Outcome::Rows { rows, .. }) => rows.len(),
            other => panic!("unexpected: {other:?}"),
        };
        let s: i64 = p
            .sqlite
            .query_row(
                &format!("SELECT COUNT(*) FROM (SELECT id FROM items LIMIT {n})"),
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(t as i64, s, "LIMIT {n} returned different row counts");
    }
}

#[test]
fn many_rows_match() {
    let mut p = Pair::new();
    p.seed(2000);
    p.query_both("SELECT id FROM items WHERE score = 42");
    p.query_both("SELECT id FROM items WHERE id > 1990");
    p.query_both("SELECT id, score FROM items WHERE score IS NULL");
}

/// A pseudo-random mix of operations, compared throughout. This is where a
/// disagreement neither engine's authors anticipated would surface.
#[test]
fn randomized_operation_sequence() {
    let mut p = Pair::new();

    // Deterministic: multiply by a coprime stride to shuffle without a
    // dependency on a random number generator.
    const N: u32 = 400;
    const STRIDE: u32 = 137;
    let mut live = std::collections::BTreeSet::new();

    for round in 0..N {
        let k = (round * STRIDE) % N + 1;
        if live.contains(&k) {
            p.exec_both(&format!("DELETE FROM items WHERE id = {k}"));
            live.remove(&k);
        } else {
            let score = (k * 17) % 100;
            p.exec_both(&format!(
                "INSERT INTO items (id, name, score) VALUES ({k}, 'row {k}', {score})"
            ));
            live.insert(k);
        }

        if round % 50 == 0 {
            p.query_both("SELECT id FROM items");
            p.query_both("SELECT id FROM items WHERE score > 50");
        }
    }

    p.query_both("SELECT id, name, score FROM items");
    p.query_both("SELECT id FROM items WHERE score < 25");
}
