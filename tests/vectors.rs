//! Vector storage and search.
//!
//! The test that matters most is `filtering_happens_before_ranking`: it is
//! the mistake that makes filtered vector search useless, and the reason
//! this feature exists at all.

use tempfile::tempdir;
use thalam::{Db, Key, Sql, Value};

fn key() -> Key {
    Key::from_bytes([71u8; 32])
}

fn fresh() -> (tempfile::TempDir, Db, Sql) {
    let dir = tempdir().unwrap();
    let mut db = Db::create(dir.path().join("t.db"), &key()).unwrap();
    let sql = Sql::create(&mut db).unwrap();
    (dir, db, sql)
}

/// A vector literal as SQL text.
fn vec_literal(values: &[f32]) -> String {
    let parts: Vec<String> = values.iter().map(|v| v.to_string()).collect();
    format!("'[{}]'", parts.join(", "))
}

#[test]
fn create_insert_and_read_back() {
    let (_d, mut db, mut sql) = fresh();
    sql.execute(
        &mut db,
        "CREATE TABLE docs (id INTEGER PRIMARY KEY, body TEXT NOT NULL, embedding VECTOR(4))",
    )
    .unwrap();

    sql.execute(
        &mut db,
        &format!(
            "INSERT INTO docs (body, embedding) VALUES ('first', {})",
            vec_literal(&[1.0, 2.0, 3.0, 4.0])
        ),
    )
    .unwrap();

    let out = sql.execute(&mut db, "SELECT embedding FROM docs").unwrap();
    match &out.rows()[0][0] {
        Value::Vector(v) => assert_eq!(v.as_slice(), &[1.0, 2.0, 3.0, 4.0]),
        other => panic!("expected a vector, got {other:?}"),
    }
}

#[test]
fn wrong_dimension_is_rejected() {
    let (_d, mut db, mut sql) = fresh();
    sql.execute(
        &mut db,
        "CREATE TABLE docs (id INTEGER PRIMARY KEY, embedding VECTOR(4))",
    )
    .unwrap();

    assert!(sql
        .execute(
            &mut db,
            &format!(
                "INSERT INTO docs (embedding) VALUES ({})",
                vec_literal(&[1.0, 2.0])
            )
        )
        .is_err());
    assert!(sql
        .execute(
            &mut db,
            &format!(
                "INSERT INTO docs (embedding) VALUES ({})",
                vec_literal(&[1.0, 2.0, 3.0, 4.0, 5.0])
            )
        )
        .is_err());
}

#[test]
fn malformed_literals_are_rejected() {
    let (_d, mut db, mut sql) = fresh();
    sql.execute(
        &mut db,
        "CREATE TABLE docs (id INTEGER PRIMARY KEY, embedding VECTOR(2))",
    )
    .unwrap();

    for literal in ["'not a vector'", "'[1, oops]'", "'[]'", "'[1, 2'"] {
        assert!(
            sql.execute(
                &mut db,
                &format!("INSERT INTO docs (embedding) VALUES ({literal})")
            )
            .is_err(),
            "accepted malformed literal: {literal}"
        );
    }
}

/// Nearest-neighbour search with each metric.
#[test]
fn nearest_neighbour_search() {
    let (_d, mut db, mut sql) = fresh();
    sql.execute(
        &mut db,
        "CREATE TABLE docs (id INTEGER PRIMARY KEY, label TEXT NOT NULL, embedding VECTOR(3))",
    )
    .unwrap();

    let points = [
        (1, "exact", [1.0, 0.0, 0.0]),
        (2, "near", [0.9, 0.1, 0.0]),
        (3, "orthogonal", [0.0, 1.0, 0.0]),
        (4, "opposite", [-1.0, 0.0, 0.0]),
    ];
    for (id, label, v) in &points {
        sql.execute(
            &mut db,
            &format!(
                "INSERT INTO docs (id, label, embedding) VALUES ({id}, '{label}', {})",
                vec_literal(v)
            ),
        )
        .unwrap();
    }

    for operator in ["<->", "<=>", "<#>"] {
        let out = sql
            .execute(
                &mut db,
                &format!(
                    "SELECT label FROM docs ORDER BY embedding {operator} {} LIMIT 2",
                    vec_literal(&[1.0, 0.0, 0.0])
                ),
            )
            .unwrap();
        assert_eq!(out.rows().len(), 2, "{operator} returned the wrong count");
        assert_eq!(
            out.rows()[0][0],
            Value::Text("exact".into()),
            "{operator} did not rank the identical vector first"
        );
        assert_eq!(
            out.rows()[1][0],
            Value::Text("near".into()),
            "{operator} did not rank the nearest second"
        );
    }
}

/// The central property: a `WHERE` clause must narrow the candidates
/// *before* ranking, so `LIMIT k` returns k matching rows rather than
/// however many of the global nearest happen to match.
#[test]
fn filtering_happens_before_ranking() {
    let (_d, mut db, mut sql) = fresh();
    sql.execute(
        &mut db,
        "CREATE TABLE docs (
            id       INTEGER PRIMARY KEY,
            tenant   TEXT NOT NULL,
            embedding VECTOR(2)
        )",
    )
    .unwrap();

    // 100 rows belonging to 'other', all very close to the query, and 10
    // belonging to 'acme', all far from it. Ranking before filtering would
    // return nothing for acme, because every nearest neighbour is 'other'.
    for i in 0..100 {
        let x = 1.0 + (i as f32) * 0.0001;
        sql.execute(
            &mut db,
            &format!(
                "INSERT INTO docs (tenant, embedding) VALUES ('other', {})",
                vec_literal(&[x, 0.0])
            ),
        )
        .unwrap();
    }
    for i in 0..10 {
        let y = 50.0 + i as f32;
        sql.execute(
            &mut db,
            &format!(
                "INSERT INTO docs (tenant, embedding) VALUES ('acme', {})",
                vec_literal(&[0.0, y])
            ),
        )
        .unwrap();
    }

    let out = sql
        .execute(
            &mut db,
            &format!(
                "SELECT tenant FROM docs WHERE tenant = 'acme' \
                 ORDER BY embedding <-> {} LIMIT 5",
                vec_literal(&[1.0, 0.0])
            ),
        )
        .unwrap();

    assert_eq!(
        out.rows().len(),
        5,
        "asked for 5 matching rows and got {} — filtering ran after ranking",
        out.rows().len()
    );
    assert!(out
        .rows()
        .iter()
        .all(|r| r[0] == Value::Text("acme".into())));
}

/// A row with no embedding has no distance, so it must not be ranked.
#[test]
fn null_vectors_are_excluded_from_ranking() {
    let (_d, mut db, mut sql) = fresh();
    sql.execute(
        &mut db,
        "CREATE TABLE docs (id INTEGER PRIMARY KEY, label TEXT NOT NULL, embedding VECTOR(2))",
    )
    .unwrap();

    sql.execute(
        &mut db,
        &format!(
            "INSERT INTO docs (id, label, embedding) VALUES (1, 'has', {})",
            vec_literal(&[1.0, 0.0])
        ),
    )
    .unwrap();
    sql.execute(&mut db, "INSERT INTO docs (id, label) VALUES (2, 'none')")
        .unwrap();

    let out = sql
        .execute(
            &mut db,
            &format!(
                "SELECT label FROM docs ORDER BY embedding <-> {}",
                vec_literal(&[1.0, 0.0])
            ),
        )
        .unwrap();
    assert_eq!(out.rows().len(), 1, "a NULL embedding was ranked");
    assert_eq!(out.rows()[0][0], Value::Text("has".into()));

    // Without the ordering, both rows are still there.
    let all = sql.execute(&mut db, "SELECT label FROM docs").unwrap();
    assert_eq!(all.rows().len(), 2);
}

/// A realistic embedding is larger than a page, so this exercises the
/// overflow chain end to end.
#[test]
fn large_embeddings_use_overflow_pages() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("t.db");

    let root = {
        let mut db = Db::create(&path, &key()).unwrap();
        let mut sql = Sql::create(&mut db).unwrap();
        sql.execute(
            &mut db,
            "CREATE TABLE docs (id INTEGER PRIMARY KEY, embedding VECTOR(1536))",
        )
        .unwrap();

        // 1536 floats is 6 KiB — larger than a whole 4 KiB page.
        for i in 0..20 {
            let values: Vec<f32> = (0..1536).map(|j| ((i * 1536 + j) as f32) * 0.001).collect();
            sql.execute(
                &mut db,
                &format!(
                    "INSERT INTO docs (id, embedding) VALUES ({i}, {})",
                    vec_literal(&values)
                ),
            )
            .unwrap();
        }
        db.commit().unwrap();
        db.checkpoint().unwrap();
        sql.root()
    };

    // Reopen, so the values come off disk rather than out of memory.
    let mut db = Db::open(&path, &key()).unwrap();
    let mut sql = Sql::open(root);
    let out = sql
        .execute(&mut db, "SELECT id, embedding FROM docs")
        .unwrap();
    assert_eq!(out.rows().len(), 20);

    for (i, row) in out.rows().iter().enumerate() {
        match &row[1] {
            Value::Vector(v) => {
                assert_eq!(v.dimension(), 1536);
                let expected = ((i * 1536) as f32) * 0.001;
                assert!(
                    (v.as_slice()[0] - expected).abs() < 1e-3,
                    "row {i} first element was {}, expected {expected}",
                    v.as_slice()[0]
                );
            }
            other => panic!("expected a vector, got {other:?}"),
        }
    }
}

#[test]
fn vectors_are_encrypted_on_disk() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("t.db");

    let mut db = Db::create(&path, &key()).unwrap();
    let mut sql = Sql::create(&mut db).unwrap();
    sql.execute(
        &mut db,
        "CREATE TABLE docs (id INTEGER PRIMARY KEY, embedding VECTOR(8))",
    )
    .unwrap();

    // A recognisable bit pattern: 1.5 is 0x3FC00000.
    let values = vec![1.5f32; 8];
    for i in 0..30 {
        sql.execute(
            &mut db,
            &format!(
                "INSERT INTO docs (id, embedding) VALUES ({i}, {})",
                vec_literal(&values)
            ),
        )
        .unwrap();
    }
    db.commit().unwrap();
    db.checkpoint().unwrap();

    // An embedding is derived from its source text and leaks a great deal
    // about it, so it must be ciphertext like everything else.
    let raw = std::fs::read(&path).unwrap();
    let pattern: Vec<u8> = values.iter().flat_map(|v| v.to_le_bytes()).collect();
    assert!(
        !raw.windows(pattern.len()).any(|w| w == pattern),
        "vector bytes found in plaintext on disk"
    );
}

#[test]
fn vectors_cannot_be_primary_keys_or_indexed() {
    let (_d, mut db, mut sql) = fresh();
    // There is no total order on vectors, so a key or a B-tree index over
    // one is meaningless.
    assert!(sql
        .execute(&mut db, "CREATE TABLE a (e VECTOR(4) PRIMARY KEY)")
        .is_err());

    // UNIQUE on a vector column is accepted but creates no index; the point
    // is that it must not break.
    sql.execute(
        &mut db,
        "CREATE TABLE b (id INTEGER PRIMARY KEY, e VECTOR(4) UNIQUE)",
    )
    .unwrap();
    sql.execute(
        &mut db,
        &format!(
            "INSERT INTO b (e) VALUES ({})",
            vec_literal(&[1.0, 2.0, 3.0, 4.0])
        ),
    )
    .unwrap();
    assert_eq!(
        sql.execute(&mut db, "SELECT * FROM b")
            .unwrap()
            .rows()
            .len(),
        1
    );
}

#[test]
fn mismatched_query_dimension_is_rejected() {
    let (_d, mut db, mut sql) = fresh();
    sql.execute(
        &mut db,
        "CREATE TABLE docs (id INTEGER PRIMARY KEY, embedding VECTOR(4))",
    )
    .unwrap();
    sql.execute(
        &mut db,
        &format!(
            "INSERT INTO docs (embedding) VALUES ({})",
            vec_literal(&[1.0, 2.0, 3.0, 4.0])
        ),
    )
    .unwrap();

    assert!(sql
        .execute(
            &mut db,
            &format!(
                "SELECT id FROM docs ORDER BY embedding <-> {}",
                vec_literal(&[1.0, 2.0])
            )
        )
        .is_err());
}

#[test]
fn ordering_by_a_non_vector_column_is_rejected() {
    let (_d, mut db, mut sql) = fresh();
    sql.execute(
        &mut db,
        "CREATE TABLE docs (id INTEGER PRIMARY KEY, name TEXT NOT NULL)",
    )
    .unwrap();
    assert!(sql
        .execute(&mut db, "SELECT id FROM docs ORDER BY name <-> '[1,2]'")
        .is_err());
    assert!(sql
        .execute(&mut db, "SELECT id FROM docs ORDER BY name")
        .is_err());
}

/// Vectors must survive a crash like any other value.
#[test]
fn vectors_survive_a_crash() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("t.db");

    let root = {
        let mut db = Db::create(&path, &key()).unwrap();
        let mut sql = Sql::create(&mut db).unwrap();
        sql.execute(
            &mut db,
            "CREATE TABLE docs (id INTEGER PRIMARY KEY, embedding VECTOR(128))",
        )
        .unwrap();
        for i in 0..50 {
            let values: Vec<f32> = (0..128).map(|j| (i + j) as f32).collect();
            sql.execute(
                &mut db,
                &format!(
                    "INSERT INTO docs (id, embedding) VALUES ({i}, {})",
                    vec_literal(&values)
                ),
            )
            .unwrap();
        }
        db.commit().unwrap();
        // Crash: committed, never checkpointed.
        sql.root()
    };

    let mut db = Db::open(&path, &key()).unwrap();
    let mut sql = Sql::open(root);
    let out = sql.execute(&mut db, "SELECT id FROM docs").unwrap();
    assert_eq!(out.rows().len(), 50);

    let nearest = sql
        .execute(
            &mut db,
            &format!(
                "SELECT id FROM docs ORDER BY embedding <-> {} LIMIT 1",
                vec_literal(&(0..128).map(|j| j as f32).collect::<Vec<f32>>())
            ),
        )
        .unwrap();
    assert_eq!(nearest.rows()[0][0], Value::Integer(0));
}

/// Vector search inside a scope must stay inside that scope.
#[test]
fn vector_search_respects_scope_isolation() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("t.db");

    let root = {
        let db = Db::create(&path, &key()).unwrap();
        let mut a = db.scope("tenant_a").unwrap();
        let mut sql = Sql::create(&mut a).unwrap();
        sql.execute(
            &mut a,
            "CREATE TABLE docs (id INTEGER PRIMARY KEY, embedding VECTOR(2))",
        )
        .unwrap();
        sql.execute(
            &mut a,
            &format!(
                "INSERT INTO docs (id, embedding) VALUES (1, {})",
                vec_literal(&[1.0, 0.0])
            ),
        )
        .unwrap();
        a.commit().unwrap();
        a.checkpoint().unwrap();
        sql.root()
    };

    let db = Db::open(&path, &key()).unwrap();
    let mut b = db.scope("tenant_b").unwrap();
    let mut sql = Sql::open(root);
    assert!(
        sql.execute(
            &mut b,
            &format!(
                "SELECT id FROM docs ORDER BY embedding <-> {}",
                vec_literal(&[1.0, 0.0])
            )
        )
        .is_err(),
        "tenant B searched tenant A's vectors"
    );
}

#[test]
fn many_vectors_rank_correctly() {
    let (_d, mut db, mut sql) = fresh();
    sql.execute(
        &mut db,
        "CREATE TABLE docs (id INTEGER PRIMARY KEY, embedding VECTOR(16))",
    )
    .unwrap();

    // Each vector is a distinct point along one axis, so the ranking is
    // known in advance.
    const N: usize = 500;
    for i in 0..N {
        let mut values = vec![0.0f32; 16];
        values[0] = i as f32;
        sql.execute(
            &mut db,
            &format!(
                "INSERT INTO docs (id, embedding) VALUES ({i}, {})",
                vec_literal(&values)
            ),
        )
        .unwrap();
    }

    let mut query = vec![0.0f32; 16];
    query[0] = 250.0;
    let out = sql
        .execute(
            &mut db,
            &format!(
                "SELECT id FROM docs ORDER BY embedding <-> {} LIMIT 5",
                vec_literal(&query)
            ),
        )
        .unwrap();

    let ids: Vec<i64> = out
        .rows()
        .iter()
        .map(|r| match r[0] {
            Value::Integer(i) => i,
            _ => panic!("expected integer"),
        })
        .collect();
    assert_eq!(ids[0], 250, "nearest should be the exact match");
    // The next four are 249 and 251, then 248 and 252, in some order.
    assert!(ids[1..3].contains(&249) && ids[1..3].contains(&251));
}

/// Queries large enough to use the HNSW index must agree with the exact
/// scan they replace. An index that quietly returns different rows is
/// worse than no index.
mod indexed {
    use super::*;

    /// Above the index threshold, so the planner uses the graph.
    fn large_table(sql: &mut Sql, db: &mut Db, rows: usize) {
        sql.execute(
            db,
            "CREATE TABLE docs (
                id       INTEGER PRIMARY KEY,
                bucket   TEXT NOT NULL,
                embedding VECTOR(8)
            )",
        )
        .unwrap();

        for i in 0..rows {
            // Spread along one axis so expected ranking is predictable.
            let mut values = vec![0.0f32; 8];
            values[0] = i as f32;
            values[1] = (i % 7) as f32;
            let bucket = if i % 4 == 0 { "keep" } else { "drop" };
            sql.execute(
                db,
                &format!(
                    "INSERT INTO docs (id, bucket, embedding) VALUES ({i}, '{bucket}', {})",
                    vec_literal(&values)
                ),
            )
            .unwrap();
        }
    }

    #[test]
    fn indexed_results_match_the_exact_scan() {
        let (_d, mut db, mut sql) = fresh();
        large_table(&mut sql, &mut db, 3_000);

        let mut query = vec![0.0f32; 8];
        query[0] = 1500.0;
        query[1] = 3.0;

        // With LIMIT the planner may use the index; without it, it ranks
        // exactly. The top rows must agree either way.
        let indexed = sql
            .execute(
                &mut db,
                &format!(
                    "SELECT id FROM docs ORDER BY embedding <-> {} LIMIT 10",
                    vec_literal(&query)
                ),
            )
            .unwrap();
        let exact = sql
            .execute(
                &mut db,
                &format!(
                    "SELECT id FROM docs ORDER BY embedding <-> {}",
                    vec_literal(&query)
                ),
            )
            .unwrap();

        assert_eq!(indexed.rows().len(), 10);
        let exact_top: Vec<&Value> = exact.rows().iter().take(10).map(|r| &r[0]).collect();
        let indexed_ids: Vec<&Value> = indexed.rows().iter().map(|r| &r[0]).collect();

        // Rows 1500 and 1501 are both at distance 1 from the query, so
        // asserting a specific id would be asserting a tie-break rather
        // than a result. What must hold is that both paths agree, which
        // they do because ties break on the primary key.
        assert_eq!(
            indexed_ids[0], exact_top[0],
            "paths disagreed on the nearest row"
        );
        let overlap = indexed_ids
            .iter()
            .filter(|id| exact_top.contains(id))
            .count();
        assert!(
            overlap >= 8,
            "indexed query agreed on only {overlap}/10 rows with the exact scan"
        );
    }

    /// A filtered query must honour the predicate even when it goes through
    /// the index, which covers the whole table.
    #[test]
    fn indexed_filtered_query_honours_the_predicate() {
        let (_d, mut db, mut sql) = fresh();
        large_table(&mut sql, &mut db, 3_000);

        let mut query = vec![0.0f32; 8];
        query[0] = 1500.0;

        let out = sql
            .execute(
                &mut db,
                &format!(
                    "SELECT id, bucket FROM docs WHERE bucket = 'keep' \
                     ORDER BY embedding <-> {} LIMIT 10",
                    vec_literal(&query)
                ),
            )
            .unwrap();

        assert_eq!(
            out.rows().len(),
            10,
            "asked for 10 matching rows, got {}",
            out.rows().len()
        );
        for row in out.rows() {
            assert_eq!(
                row[1],
                Value::Text("keep".into()),
                "index returned a row the WHERE clause excluded"
            );
        }
    }

    /// Inserting more rows must invalidate the index rather than serve a
    /// stale graph.
    #[test]
    fn index_reflects_later_inserts() {
        let (_d, mut db, mut sql) = fresh();
        large_table(&mut sql, &mut db, 2_500);

        let mut query = vec![0.0f32; 8];
        query[0] = 9_999.0;

        // Nothing is near the query yet.
        let before = sql
            .execute(
                &mut db,
                &format!(
                    "SELECT id FROM docs ORDER BY embedding <-> {} LIMIT 1",
                    vec_literal(&query)
                ),
            )
            .unwrap();
        assert_ne!(before.rows()[0][0], Value::Integer(99_999));

        // Insert an exact match and ask again.
        let mut exact = vec![0.0f32; 8];
        exact[0] = 9_999.0;
        sql.execute(
            &mut db,
            &format!(
                "INSERT INTO docs (id, bucket, embedding) VALUES (99999, 'keep', {})",
                vec_literal(&exact)
            ),
        )
        .unwrap();

        let after = sql
            .execute(
                &mut db,
                &format!(
                    "SELECT id FROM docs ORDER BY embedding <-> {} LIMIT 1",
                    vec_literal(&query)
                ),
            )
            .unwrap();
        assert_eq!(
            after.rows()[0][0],
            Value::Integer(99_999),
            "a stale index hid a newly inserted exact match"
        );
    }

    /// Deleting rows must not leave them reachable through the index.
    #[test]
    fn index_reflects_deletions() {
        let (_d, mut db, mut sql) = fresh();
        large_table(&mut sql, &mut db, 2_500);

        let mut query = vec![0.0f32; 8];
        query[0] = 1_000.0;
        query[1] = 6.0;

        let before = sql
            .execute(
                &mut db,
                &format!(
                    "SELECT id FROM docs ORDER BY embedding <-> {} LIMIT 1",
                    vec_literal(&query)
                ),
            )
            .unwrap();
        let nearest = before.rows()[0][0].clone();

        let id = match nearest {
            Value::Integer(i) => i,
            other => panic!("expected an integer id, got {other:?}"),
        };
        sql.execute(&mut db, &format!("DELETE FROM docs WHERE id = {id}"))
            .unwrap();

        let after = sql
            .execute(
                &mut db,
                &format!(
                    "SELECT id FROM docs ORDER BY embedding <-> {} LIMIT 5",
                    vec_literal(&query)
                ),
            )
            .unwrap();
        assert!(
            !after.rows().iter().any(|r| r[0] == Value::Integer(id)),
            "a deleted row was returned from the index"
        );
    }
}

/// The lazy ranking path blanks the vector cell in the values it carries,
/// because the embedding is held separately. A predicate that reads the
/// vector column must still see the real value, not the placeholder.
#[test]
fn predicate_on_the_vector_column_itself() {
    let (_d, mut db, mut sql) = fresh();
    sql.execute(
        &mut db,
        "CREATE TABLE docs (id INTEGER PRIMARY KEY, label TEXT NOT NULL, embedding VECTOR(2))",
    )
    .unwrap();

    sql.execute(
        &mut db,
        &format!(
            "INSERT INTO docs (id, label, embedding) VALUES (1, 'has', {})",
            vec_literal(&[1.0, 0.0])
        ),
    )
    .unwrap();
    sql.execute(&mut db, "INSERT INTO docs (id, label) VALUES (2, 'none')")
        .unwrap();

    // IS NOT NULL on the vector column: row 1 qualifies, row 2 does not.
    // A blanked placeholder would make row 1 look NULL and return nothing.
    let out = sql
        .execute(
            &mut db,
            &format!(
                "SELECT label FROM docs WHERE embedding IS NOT NULL \
                 ORDER BY embedding <-> {} LIMIT 5",
                vec_literal(&[1.0, 0.0])
            ),
        )
        .unwrap();
    assert_eq!(
        out.rows().len(),
        1,
        "predicate on the vector column was wrong"
    );
    assert_eq!(out.rows()[0][0], Value::Text("has".into()));

    // And the inverse must match nothing, since the only ranked row has
    // an embedding.
    let inverse = sql
        .execute(
            &mut db,
            &format!(
                "SELECT label FROM docs WHERE embedding IS NULL \
                 ORDER BY embedding <-> {} LIMIT 5",
                vec_literal(&[1.0, 0.0])
            ),
        )
        .unwrap();
    assert_eq!(inverse.rows().len(), 0);
}

/// Filtered and unfiltered paths must agree on the rows they share.
#[test]
fn filtered_and_unfiltered_agree() {
    let (_d, mut db, mut sql) = fresh();
    sql.execute(
        &mut db,
        "CREATE TABLE docs (id INTEGER PRIMARY KEY, keep INTEGER, e VECTOR(4))",
    )
    .unwrap();

    for i in 0..500u32 {
        let values = [i as f32, (i % 11) as f32, (i % 7) as f32, 1.0];
        sql.execute(
            &mut db,
            &format!(
                "INSERT INTO docs (id, keep, e) VALUES ({i}, {}, {})",
                i % 2,
                vec_literal(&values)
            ),
        )
        .unwrap();
    }

    let query = vec_literal(&[250.0, 5.0, 3.0, 1.0]);

    // Every row matches, so the filtered result must equal the unfiltered.
    let all = sql
        .execute(
            &mut db,
            &format!("SELECT id FROM docs ORDER BY e <-> {query} LIMIT 10"),
        )
        .unwrap();
    let trivially_filtered = sql
        .execute(
            &mut db,
            &format!("SELECT id FROM docs WHERE keep >= 0 ORDER BY e <-> {query} LIMIT 10"),
        )
        .unwrap();
    assert_eq!(
        all.rows(),
        trivially_filtered.rows(),
        "an always-true predicate changed the result"
    );

    // A real filter must be a subset of the full ranking, in the same order.
    let odd_only = sql
        .execute(
            &mut db,
            &format!("SELECT id FROM docs WHERE keep = 1 ORDER BY e <-> {query} LIMIT 10"),
        )
        .unwrap();
    let full = sql
        .execute(
            &mut db,
            &format!("SELECT id FROM docs ORDER BY e <-> {query}"),
        )
        .unwrap();
    let expected: Vec<&Vec<Value>> = full
        .rows()
        .iter()
        .filter(|r| matches!(r[0], Value::Integer(i) if i % 2 == 1))
        .take(10)
        .collect();
    let got: Vec<&Vec<Value>> = odd_only.rows().iter().collect();
    assert_eq!(got, expected, "filtered ranking diverged from the full one");
}
