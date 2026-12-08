//! SQL layer tests.

use tempfile::tempdir;
use thalam::{Db, Key, Sql, Value};

fn key() -> Key {
    Key::from_bytes([55u8; 32])
}

fn fresh() -> (tempfile::TempDir, Db, Sql) {
    let dir = tempdir().unwrap();
    let mut db = Db::create(dir.path().join("t.db"), &key()).unwrap();
    let sql = Sql::create(&mut db).unwrap();
    (dir, db, sql)
}

fn users(db: &mut Db, sql: &mut Sql) {
    sql.execute(
        db,
        "CREATE TABLE users (
            id INTEGER PRIMARY KEY,
            name TEXT NOT NULL,
            email TEXT UNIQUE,
            age INTEGER,
            active BOOLEAN
        )",
    )
    .unwrap();
}

#[test]
fn create_insert_select() {
    let (_d, mut db, mut sql) = fresh();
    users(&mut db, &mut sql);

    let n = sql
        .execute(
            &mut db,
            "INSERT INTO users (id, name, email, age, active)
             VALUES (1, 'Rajesh', 'rajesh@example.in', 34, true)",
        )
        .unwrap();
    assert_eq!(n.affected(), 1);

    let out = sql.execute(&mut db, "SELECT * FROM users").unwrap();
    assert_eq!(out.rows().len(), 1);
    assert_eq!(out.rows()[0][1], Value::Text("Rajesh".into()));
    assert_eq!(out.rows()[0][3], Value::Integer(34));
}

#[test]
fn multi_row_insert() {
    let (_d, mut db, mut sql) = fresh();
    users(&mut db, &mut sql);
    let n = sql
        .execute(
            &mut db,
            "INSERT INTO users (id, name) VALUES (1, 'A'), (2, 'B'), (3, 'C')",
        )
        .unwrap();
    assert_eq!(n.affected(), 3);
    assert_eq!(
        sql.execute(&mut db, "SELECT * FROM users")
            .unwrap()
            .rows()
            .len(),
        3
    );
}

/// Rows must come back ordered by primary key, which is what the integer
/// key encoding exists for.
#[test]
fn rows_are_returned_in_primary_key_order() {
    let (_d, mut db, mut sql) = fresh();
    users(&mut db, &mut sql);
    for id in [300, -5, 1, 20, -100] {
        sql.execute(
            &mut db,
            &format!("INSERT INTO users (id, name) VALUES ({id}, 'x')"),
        )
        .unwrap();
    }
    let out = sql.execute(&mut db, "SELECT id FROM users").unwrap();
    let ids: Vec<i64> = out
        .rows()
        .iter()
        .map(|r| match r[0] {
            Value::Integer(i) => i,
            _ => panic!("expected integer"),
        })
        .collect();
    assert_eq!(ids, vec![-100, -5, 1, 20, 300]);
}

#[test]
fn where_on_primary_key_uses_point_lookup() {
    let (_d, mut db, mut sql) = fresh();
    users(&mut db, &mut sql);
    for i in 1..=100 {
        sql.execute(
            &mut db,
            &format!("INSERT INTO users (id, name) VALUES ({i}, 'user{i}')"),
        )
        .unwrap();
    }
    let out = sql
        .execute(&mut db, "SELECT name FROM users WHERE id = 42")
        .unwrap();
    assert_eq!(out.rows().len(), 1);
    assert_eq!(out.rows()[0][0], Value::Text("user42".into()));
}

#[test]
fn where_on_unique_column_uses_index() {
    let (_d, mut db, mut sql) = fresh();
    users(&mut db, &mut sql);
    for i in 1..=50 {
        sql.execute(
            &mut db,
            &format!("INSERT INTO users (id, name, email) VALUES ({i}, 'u{i}', 'u{i}@x.in')"),
        )
        .unwrap();
    }
    let out = sql
        .execute(
            &mut db,
            "SELECT id, name FROM users WHERE email = 'u33@x.in'",
        )
        .unwrap();
    assert_eq!(out.rows().len(), 1);
    assert_eq!(out.rows()[0][0], Value::Integer(33));
}

#[test]
fn where_on_plain_column_scans() {
    let (_d, mut db, mut sql) = fresh();
    users(&mut db, &mut sql);
    for i in 1..=20 {
        let age = 20 + (i % 5);
        sql.execute(
            &mut db,
            &format!("INSERT INTO users (id, name, age) VALUES ({i}, 'u{i}', {age})"),
        )
        .unwrap();
    }
    let out = sql
        .execute(&mut db, "SELECT id FROM users WHERE age = 22")
        .unwrap();
    assert_eq!(out.rows().len(), 4);
}

#[test]
fn comparison_operators() {
    let (_d, mut db, mut sql) = fresh();
    users(&mut db, &mut sql);
    for i in 1..=10 {
        sql.execute(
            &mut db,
            &format!(
                "INSERT INTO users (id, name, age) VALUES ({i}, 'u', {})",
                i * 10
            ),
        )
        .unwrap();
    }
    let gt = sql
        .execute(&mut db, "SELECT id FROM users WHERE age > 50")
        .unwrap();
    assert_eq!(gt.rows().len(), 5);
    let lte = sql
        .execute(&mut db, "SELECT id FROM users WHERE age <= 30")
        .unwrap();
    assert_eq!(lte.rows().len(), 3);
    let ne = sql
        .execute(&mut db, "SELECT id FROM users WHERE age != 50")
        .unwrap();
    assert_eq!(ne.rows().len(), 9);
}

#[test]
fn and_or_and_not() {
    let (_d, mut db, mut sql) = fresh();
    users(&mut db, &mut sql);
    for i in 1..=20 {
        sql.execute(
            &mut db,
            &format!("INSERT INTO users (id, name, age) VALUES ({i}, 'u{i}', {i})"),
        )
        .unwrap();
    }
    let and = sql
        .execute(&mut db, "SELECT id FROM users WHERE age > 5 AND age < 10")
        .unwrap();
    assert_eq!(and.rows().len(), 4);

    let or = sql
        .execute(&mut db, "SELECT id FROM users WHERE age = 1 OR age = 20")
        .unwrap();
    assert_eq!(or.rows().len(), 2);

    let not = sql
        .execute(&mut db, "SELECT id FROM users WHERE NOT (age > 5)")
        .unwrap();
    assert_eq!(not.rows().len(), 5);
}

#[test]
fn is_null_and_is_not_null() {
    let (_d, mut db, mut sql) = fresh();
    users(&mut db, &mut sql);
    sql.execute(
        &mut db,
        "INSERT INTO users (id, name, age) VALUES (1, 'a', 30)",
    )
    .unwrap();
    sql.execute(&mut db, "INSERT INTO users (id, name) VALUES (2, 'b')")
        .unwrap();

    let null = sql
        .execute(&mut db, "SELECT id FROM users WHERE age IS NULL")
        .unwrap();
    assert_eq!(null.rows().len(), 1);
    assert_eq!(null.rows()[0][0], Value::Integer(2));

    let not_null = sql
        .execute(&mut db, "SELECT id FROM users WHERE age IS NOT NULL")
        .unwrap();
    assert_eq!(not_null.rows().len(), 1);
}

#[test]
fn projection_and_aliases() {
    let (_d, mut db, mut sql) = fresh();
    users(&mut db, &mut sql);
    sql.execute(&mut db, "INSERT INTO users (id, name) VALUES (1, 'Priya')")
        .unwrap();

    let out = sql
        .execute(&mut db, "SELECT name AS full_name, id FROM users")
        .unwrap();
    match out {
        thalam::Outcome::Rows { columns, rows } => {
            assert_eq!(columns, vec!["full_name", "id"]);
            assert_eq!(rows[0][0], Value::Text("Priya".into()));
            assert_eq!(rows[0][1], Value::Integer(1));
        }
        other => panic!("expected rows, got {other:?}"),
    }
}

#[test]
fn limit_truncates() {
    let (_d, mut db, mut sql) = fresh();
    users(&mut db, &mut sql);
    for i in 1..=50 {
        sql.execute(
            &mut db,
            &format!("INSERT INTO users (id, name) VALUES ({i}, 'u')"),
        )
        .unwrap();
    }
    let out = sql.execute(&mut db, "SELECT * FROM users LIMIT 7").unwrap();
    assert_eq!(out.rows().len(), 7);
}

#[test]
fn update_changes_rows() {
    let (_d, mut db, mut sql) = fresh();
    users(&mut db, &mut sql);
    for i in 1..=10 {
        sql.execute(
            &mut db,
            &format!("INSERT INTO users (id, name, age) VALUES ({i}, 'u', 20)"),
        )
        .unwrap();
    }
    let n = sql
        .execute(&mut db, "UPDATE users SET age = 99 WHERE id = 5")
        .unwrap();
    assert_eq!(n.affected(), 1);

    let out = sql
        .execute(&mut db, "SELECT age FROM users WHERE id = 5")
        .unwrap();
    assert_eq!(out.rows()[0][0], Value::Integer(99));
    let others = sql
        .execute(&mut db, "SELECT id FROM users WHERE age = 20")
        .unwrap();
    assert_eq!(others.rows().len(), 9);
}

/// Updating an indexed column must move its index entry.
#[test]
fn update_maintains_the_index() {
    let (_d, mut db, mut sql) = fresh();
    users(&mut db, &mut sql);
    sql.execute(
        &mut db,
        "INSERT INTO users (id, name, email) VALUES (1, 'a', 'old@x.in')",
    )
    .unwrap();

    sql.execute(&mut db, "UPDATE users SET email = 'new@x.in' WHERE id = 1")
        .unwrap();

    let found = sql
        .execute(&mut db, "SELECT id FROM users WHERE email = 'new@x.in'")
        .unwrap();
    assert_eq!(found.rows().len(), 1);

    let stale = sql
        .execute(&mut db, "SELECT id FROM users WHERE email = 'old@x.in'")
        .unwrap();
    assert_eq!(stale.rows().len(), 0, "stale index entry survived");
}

#[test]
fn delete_removes_rows_and_index_entries() {
    let (_d, mut db, mut sql) = fresh();
    users(&mut db, &mut sql);
    for i in 1..=10 {
        sql.execute(
            &mut db,
            &format!("INSERT INTO users (id, name, email) VALUES ({i}, 'u', 'u{i}@x.in')"),
        )
        .unwrap();
    }
    let n = sql
        .execute(&mut db, "DELETE FROM users WHERE id = 5")
        .unwrap();
    assert_eq!(n.affected(), 1);
    assert_eq!(
        sql.execute(&mut db, "SELECT * FROM users")
            .unwrap()
            .rows()
            .len(),
        9
    );

    // The index entry must be gone, and its email reusable.
    let gone = sql
        .execute(&mut db, "SELECT id FROM users WHERE email = 'u5@x.in'")
        .unwrap();
    assert_eq!(gone.rows().len(), 0);
    sql.execute(
        &mut db,
        "INSERT INTO users (id, name, email) VALUES (99, 'new', 'u5@x.in')",
    )
    .unwrap();
}

#[test]
fn delete_all_rows() {
    let (_d, mut db, mut sql) = fresh();
    users(&mut db, &mut sql);
    for i in 1..=20 {
        sql.execute(
            &mut db,
            &format!("INSERT INTO users (id, name) VALUES ({i}, 'u')"),
        )
        .unwrap();
    }
    sql.execute(&mut db, "DELETE FROM users").unwrap();
    assert_eq!(
        sql.execute(&mut db, "SELECT * FROM users")
            .unwrap()
            .rows()
            .len(),
        0
    );
}

// ---- constraints ----

#[test]
fn not_null_is_enforced() {
    let (_d, mut db, mut sql) = fresh();
    users(&mut db, &mut sql);
    assert!(sql
        .execute(&mut db, "INSERT INTO users (id, name) VALUES (1, NULL)")
        .is_err());
}

#[test]
fn duplicate_primary_key_is_rejected() {
    let (_d, mut db, mut sql) = fresh();
    users(&mut db, &mut sql);
    sql.execute(&mut db, "INSERT INTO users (id, name) VALUES (1, 'a')")
        .unwrap();
    assert!(sql
        .execute(&mut db, "INSERT INTO users (id, name) VALUES (1, 'b')")
        .is_err());
}

#[test]
fn duplicate_unique_value_is_rejected() {
    let (_d, mut db, mut sql) = fresh();
    users(&mut db, &mut sql);
    sql.execute(
        &mut db,
        "INSERT INTO users (id, name, email) VALUES (1, 'a', 'x@y.in')",
    )
    .unwrap();
    let dup = sql.execute(
        &mut db,
        "INSERT INTO users (id, name, email) VALUES (2, 'b', 'x@y.in')",
    );
    assert!(dup.is_err());

    // The rejected insert must leave nothing behind.
    assert_eq!(
        sql.execute(&mut db, "SELECT * FROM users")
            .unwrap()
            .rows()
            .len(),
        1
    );
}

#[test]
fn type_mismatch_is_rejected() {
    let (_d, mut db, mut sql) = fresh();
    users(&mut db, &mut sql);
    assert!(sql
        .execute(
            &mut db,
            "INSERT INTO users (id, name, age) VALUES (1, 'a', 'not a number')"
        )
        .is_err());
}

#[test]
fn autoincrement_fills_a_missing_id() {
    let (_d, mut db, mut sql) = fresh();
    users(&mut db, &mut sql);
    sql.execute(&mut db, "INSERT INTO users (name) VALUES ('first')")
        .unwrap();
    sql.execute(&mut db, "INSERT INTO users (name) VALUES ('second')")
        .unwrap();

    let out = sql.execute(&mut db, "SELECT id, name FROM users").unwrap();
    assert_eq!(out.rows().len(), 2);
    assert_eq!(out.rows()[0][0], Value::Integer(1));
    assert_eq!(out.rows()[1][0], Value::Integer(2));
}

#[test]
fn unknown_table_and_column_are_reported() {
    let (_d, mut db, mut sql) = fresh();
    users(&mut db, &mut sql);
    assert!(sql.execute(&mut db, "SELECT * FROM nonexistent").is_err());
    assert!(sql.execute(&mut db, "SELECT nope FROM users").is_err());
}

#[test]
fn unsupported_sql_is_rejected_clearly() {
    let (_d, mut db, mut sql) = fresh();
    users(&mut db, &mut sql);
    // Features that are genuinely not implemented must say so, not silently
    // return wrong answers.
    assert!(sql.execute(&mut db, "SELECT COUNT(*) FROM users").is_err());
    assert!(sql
        .execute(&mut db, "SELECT * FROM users u JOIN users v ON u.id = v.id")
        .is_err());
    assert!(sql
        .execute(&mut db, "SELECT age, COUNT(*) FROM users GROUP BY age")
        .is_err());
}

/// Regression: a JOIN parses as one FROM item with a `joins` list, so a
/// `from.len() == 1` check let it through and returned the left table's
/// rows as though the join had been applied. Silently wrong answers are the
/// worst failure a database can have, so every statement type is checked.
#[test]
fn joins_are_rejected_not_silently_ignored() {
    let (_d, mut db, mut sql) = fresh();
    users(&mut db, &mut sql);
    sql.execute(&mut db, "INSERT INTO users (id, name) VALUES (1, 'a')")
        .unwrap();

    for statement in [
        "SELECT * FROM users u JOIN users v ON u.id = v.id",
        "SELECT * FROM users u LEFT JOIN users v ON u.id = v.id",
        "SELECT * FROM users u CROSS JOIN users v",
        "DELETE FROM users WHERE id IN (SELECT id FROM users)",
    ] {
        assert!(
            sql.execute(&mut db, statement).is_err(),
            "silently accepted: {statement}"
        );
    }
    // The rejected statements must not have changed anything.
    assert_eq!(
        sql.execute(&mut db, "SELECT * FROM users")
            .unwrap()
            .rows()
            .len(),
        1
    );
}

// ---- durability and isolation ----

#[test]
fn schema_and_data_survive_a_crash() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("t.db");

    let root = {
        let mut db = Db::create(&path, &key()).unwrap();
        let mut sql = Sql::create(&mut db).unwrap();
        users(&mut db, &mut sql);
        for i in 1..=200 {
            sql.execute(
                &mut db,
                &format!("INSERT INTO users (id, name, email) VALUES ({i}, 'u{i}', 'u{i}@x.in')"),
            )
            .unwrap();
        }
        db.commit().unwrap();
        // Crash: committed, never checkpointed.
        sql.root()
    };

    let mut db = Db::open(&path, &key()).unwrap();
    let mut sql = Sql::open(root);
    let out = sql.execute(&mut db, "SELECT * FROM users").unwrap();
    assert_eq!(out.rows().len(), 200);

    let one = sql
        .execute(&mut db, "SELECT name FROM users WHERE email = 'u77@x.in'")
        .unwrap();
    assert_eq!(one.rows()[0][0], Value::Text("u77".into()));
}

#[test]
fn uncommitted_sql_is_discarded() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("t.db");

    let root = {
        let mut db = Db::create(&path, &key()).unwrap();
        let mut sql = Sql::create(&mut db).unwrap();
        users(&mut db, &mut sql);
        sql.execute(
            &mut db,
            "INSERT INTO users (id, name) VALUES (1, 'committed')",
        )
        .unwrap();
        db.commit().unwrap();

        sql.execute(&mut db, "INSERT INTO users (id, name) VALUES (2, 'GHOST')")
            .unwrap();
        sql.root()
    };

    let mut db = Db::open(&path, &key()).unwrap();
    let mut sql = Sql::open(root);
    let out = sql.execute(&mut db, "SELECT * FROM users").unwrap();
    assert_eq!(out.rows().len(), 1);
    assert_eq!(out.rows()[0][1], Value::Text("committed".into()));
}

/// SQL inherits scope isolation because it runs over a scoped handle.
#[test]
fn sql_respects_scope_isolation() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("t.db");

    let root = {
        let db = Db::create(&path, &key()).unwrap();
        let mut a = db.scope("tenant_a").unwrap();
        let mut sql = Sql::create(&mut a).unwrap();
        users(&mut a, &mut sql);
        sql.execute(
            &mut a,
            "INSERT INTO users (id, name) VALUES (1, 'A private')",
        )
        .unwrap();
        a.commit().unwrap();
        a.checkpoint().unwrap();
        sql.root()
    };

    let db = Db::open(&path, &key()).unwrap();

    let mut a = db.scope("tenant_a").unwrap();
    let mut sql_a = Sql::open(root);
    assert_eq!(
        sql_a
            .execute(&mut a, "SELECT * FROM users")
            .unwrap()
            .rows()
            .len(),
        1
    );

    let mut b = db.scope("tenant_b").unwrap();
    let mut sql_b = Sql::open(root);
    assert!(
        sql_b.execute(&mut b, "SELECT * FROM users").is_err(),
        "tenant B read tenant A's table"
    );
}

#[test]
fn sql_data_is_encrypted_on_disk() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("t.db");

    let mut db = Db::create(&path, &key()).unwrap();
    let mut sql = Sql::create(&mut db).unwrap();
    users(&mut db, &mut sql);
    for i in 1..=50 {
        sql.execute(
            &mut db,
            &format!("INSERT INTO users (id, name) VALUES ({i}, 'CONFIDENTIAL_NAME_{i}')"),
        )
        .unwrap();
    }
    db.commit().unwrap();
    db.checkpoint().unwrap();

    let raw = std::fs::read(&path).unwrap();
    assert!(!raw.windows(18).any(|w| w == b"CONFIDENTIAL_NAME_"));
    // Not even the table or column names.
    assert!(!raw.windows(5).any(|w| w == b"users"));
}

#[test]
fn drop_table_removes_everything() {
    let (_d, mut db, mut sql) = fresh();
    users(&mut db, &mut sql);
    for i in 1..=20 {
        sql.execute(
            &mut db,
            &format!("INSERT INTO users (id, name, email) VALUES ({i}, 'u', 'u{i}@x.in')"),
        )
        .unwrap();
    }
    sql.execute(&mut db, "DROP TABLE users").unwrap();
    assert!(sql.execute(&mut db, "SELECT * FROM users").is_err());
    assert_eq!(sql.tables(&mut db).unwrap().len(), 0);
}

#[test]
fn several_tables_coexist() {
    let (_d, mut db, mut sql) = fresh();
    users(&mut db, &mut sql);
    sql.execute(
        &mut db,
        "CREATE TABLE orders (id INTEGER PRIMARY KEY, user_id INTEGER, amount INTEGER)",
    )
    .unwrap();

    sql.execute(&mut db, "INSERT INTO users (id, name) VALUES (1, 'Rajesh')")
        .unwrap();
    sql.execute(
        &mut db,
        "INSERT INTO orders (id, user_id, amount) VALUES (1, 1, 4999)",
    )
    .unwrap();
    sql.execute(
        &mut db,
        "INSERT INTO orders (id, user_id, amount) VALUES (2, 1, 1200)",
    )
    .unwrap();

    assert_eq!(
        sql.execute(&mut db, "SELECT * FROM users")
            .unwrap()
            .rows()
            .len(),
        1
    );
    assert_eq!(
        sql.execute(&mut db, "SELECT * FROM orders")
            .unwrap()
            .rows()
            .len(),
        2
    );
    assert_eq!(sql.tables(&mut db).unwrap().len(), 2);
}

#[test]
fn unicode_text_roundtrips() {
    let (_d, mut db, mut sql) = fresh();
    users(&mut db, &mut sql);
    sql.execute(&mut db, "INSERT INTO users (id, name) VALUES (1, 'ராஜேஷ்')")
        .unwrap();
    sql.execute(&mut db, "INSERT INTO users (id, name) VALUES (2, 'प्रिया')")
        .unwrap();

    let out = sql.execute(&mut db, "SELECT name FROM users").unwrap();
    assert_eq!(out.rows()[0][0], Value::Text("ராஜேஷ்".into()));
    assert_eq!(out.rows()[1][0], Value::Text("प्रिया".into()));
}

#[test]
fn many_rows() {
    let (_d, mut db, mut sql) = fresh();
    users(&mut db, &mut sql);
    for i in 1..=2000 {
        sql.execute(
            &mut db,
            &format!(
                "INSERT INTO users (id, name, age) VALUES ({i}, 'user{i}', {})",
                i % 80
            ),
        )
        .unwrap();
    }
    assert_eq!(
        sql.execute(&mut db, "SELECT * FROM users")
            .unwrap()
            .rows()
            .len(),
        2000
    );

    let one = sql
        .execute(&mut db, "SELECT name FROM users WHERE id = 1337")
        .unwrap();
    assert_eq!(one.rows()[0][0], Value::Text("user1337".into()));

    let filtered = sql
        .execute(&mut db, "SELECT id FROM users WHERE age = 7")
        .unwrap();
    assert_eq!(filtered.rows().len(), 25);
}

/// Regression: `-9223372036854775808` parsed as a float and came back as
/// -9223372036854776000. The digits alone overflow i64, so the literal
/// parser fell through to f64 and lost precision.
#[test]
fn i64_min_survives_parsing() {
    let (_d, mut db, mut sql) = fresh();
    sql.execute(
        &mut db,
        "CREATE TABLE edge (id INTEGER PRIMARY KEY, label TEXT NOT NULL)",
    )
    .unwrap();

    for (id, label) in [
        (i64::MIN, "min"),
        (i64::MIN + 1, "min+1"),
        (-1, "neg one"),
        (0, "zero"),
        (i64::MAX, "max"),
    ] {
        sql.execute(
            &mut db,
            &format!("INSERT INTO edge (id, label) VALUES ({id}, '{label}')"),
        )
        .unwrap();
    }

    let out = sql
        .execute(
            &mut db,
            "SELECT label FROM edge WHERE id = -9223372036854775808",
        )
        .unwrap();
    assert_eq!(out.rows().len(), 1, "i64::MIN did not round-trip");
    assert_eq!(out.rows()[0][0], Value::Text("min".into()));

    // And ordering across the whole range stays numeric.
    let all = sql.execute(&mut db, "SELECT id FROM edge").unwrap();
    let ids: Vec<i64> = all
        .rows()
        .iter()
        .map(|r| match r[0] {
            Value::Integer(i) => i,
            _ => panic!("expected integer"),
        })
        .collect();
    assert_eq!(ids, vec![i64::MIN, i64::MIN + 1, -1, 0, i64::MAX]);
}

/// Regression: NULL comparisons collapsed to false, so `NOT (x > n)`
/// matched rows where x was NULL. SQL requires three-valued logic — the
/// comparison is *unknown*, and `NOT unknown` is unknown, which does not
/// select. Found by differential testing against SQLite.
#[test]
fn null_comparisons_use_three_valued_logic() {
    let (_d, mut db, mut sql) = fresh();
    users(&mut db, &mut sql);

    sql.execute(
        &mut db,
        "INSERT INTO users (id, name, age) VALUES (1, 'has age', 30)",
    )
    .unwrap();
    sql.execute(&mut db, "INSERT INTO users (id, name) VALUES (2, 'no age')")
        .unwrap();

    // The row with a NULL age must not appear in any of these.
    for predicate in [
        "age > 50",
        "NOT (age > 50)",
        "age = 30",
        "NOT (age = 30)",
        "age != 30",
        "NOT (age != 30)",
    ] {
        let out = sql
            .execute(&mut db, &format!("SELECT id FROM users WHERE {predicate}"))
            .unwrap();
        assert!(
            !out.rows().iter().any(|r| r[0] == Value::Integer(2)),
            "NULL row selected by `{predicate}`"
        );
    }

    // IS NULL is definite, so it is the way to find them.
    let nulls = sql
        .execute(&mut db, "SELECT id FROM users WHERE age IS NULL")
        .unwrap();
    assert_eq!(nulls.rows().len(), 1);
    assert_eq!(nulls.rows()[0][0], Value::Integer(2));

    // AND/OR propagate unknown correctly: false AND unknown is false, and
    // true OR unknown is true.
    let and_false = sql
        .execute(&mut db, "SELECT id FROM users WHERE id = 99 AND age > 10")
        .unwrap();
    assert_eq!(and_false.rows().len(), 0);

    let or_true = sql
        .execute(&mut db, "SELECT id FROM users WHERE id = 2 OR age > 10")
        .unwrap();
    assert_eq!(or_true.rows().len(), 2, "true OR unknown must be true");
}

/// Regression: `ORDER BY` parses into the `Query`, not the `Select`, so
/// checking the `Select` alone let it through — and rows came back in
/// primary key order as though the clause had been applied. Same shape as
/// the JOIN bug: a clause silently ignored is worse than one rejected.
#[test]
fn unsupported_query_clauses_are_rejected() {
    let (_d, mut db, mut sql) = fresh();
    users(&mut db, &mut sql);
    sql.execute(
        &mut db,
        "INSERT INTO users (id, name) VALUES (1, 'b'), (2, 'a')",
    )
    .unwrap();

    for statement in [
        "SELECT * FROM users ORDER BY name",
        "SELECT * FROM users ORDER BY name DESC",
        "SELECT DISTINCT name FROM users",
        "SELECT * FROM users LIMIT 1 OFFSET 1",
    ] {
        assert!(
            sql.execute(&mut db, statement).is_err(),
            "silently accepted: {statement}"
        );
    }

    // LIMIT on its own is supported and must still work.
    let out = sql
        .execute(&mut db, "SELECT id FROM users LIMIT 1")
        .unwrap();
    assert_eq!(out.rows().len(), 1);
}
