//! Thalam against SQLite and SQLCipher.
//!
//! # Reading these numbers honestly
//!
//! Thalam is an early engine. Some of what is measured here is the cost of
//! its design; some is the cost of features it does not have yet. Those are
//! different things, and conflating them would make the benchmark
//! flattering rather than useful:
//!
//! - **No page cache.** Every B-tree descent re-reads and re-decrypts pages
//!   from the file. SQLite keeps a shared page cache. This is the single
//!   largest gap and it is a missing feature, not a design cost.
//! - **No node rebalancing on delete.** Heavy deletion leaves sparse nodes,
//!   so scans walk more pages than they should.
//! - **One statement per call.** No prepared statements, so every query
//!   re-parses its SQL. SQLite's prepared-statement path skips that.
//! - **Encryption is not optional.** Thalam always encrypts; plain SQLite
//!   never does. SQLCipher is the fair comparison, and plain SQLite is
//!   included to show what the encryption itself costs.
//!
//! Where Thalam should be genuinely competitive: write throughput under a
//! WAL, and anything dominated by the AES-GCM path, since both engines use
//! hardware AES.
//!
//! Run with: `cargo bench`

use criterion::{criterion_group, criterion_main, BatchSize, BenchmarkId, Criterion, Throughput};
use rusqlite::Connection;
use tempfile::TempDir;
use thalam::{Db, Key, Sql};

const KEY: [u8; 32] = [0x5Au8; 32];
const SQLCIPHER_KEY: &str = "x'5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a'";

const SCHEMA: &str = "CREATE TABLE items (
    id    INTEGER PRIMARY KEY,
    name  TEXT NOT NULL,
    email TEXT UNIQUE,
    score INTEGER
)";

// ---- harnesses ----

struct Thalam {
    _dir: TempDir,
    db: Db,
    sql: Sql,
}

impl Thalam {
    fn new() -> Thalam {
        let dir = TempDir::new().unwrap();
        let mut db = Db::create(dir.path().join("bench.db"), &Key::from_bytes(KEY)).unwrap();
        let mut sql = Sql::create(&mut db).unwrap();
        sql.execute(&mut db, SCHEMA).unwrap();
        Thalam { _dir: dir, db, sql }
    }

    fn exec(&mut self, statement: &str) {
        self.sql.execute(&mut self.db, statement).unwrap();
    }

    fn fill(&mut self, n: usize) {
        for i in 0..n {
            self.exec(&insert(i));
        }
        self.db.commit().unwrap();
        self.db.checkpoint().unwrap();
    }
}

struct Sqlite {
    _dir: TempDir,
    conn: Connection,
}

impl Sqlite {
    /// `encrypted` selects SQLCipher page encryption; without it this is
    /// plain SQLite, included to isolate what encryption costs.
    fn new(encrypted: bool) -> Sqlite {
        let dir = TempDir::new().unwrap();
        let conn = Connection::open(dir.path().join("bench.db")).unwrap();
        if encrypted {
            conn.pragma_update(None, "key", SQLCIPHER_KEY).unwrap();
        }
        // WAL on both sides, so the comparison is like for like.
        conn.pragma_update(None, "journal_mode", "WAL").unwrap();
        conn.execute_batch(SCHEMA).unwrap();
        Sqlite { _dir: dir, conn }
    }

    /// Re-parses every statement, matching what Thalam does today.
    fn fill(&mut self, n: usize) {
        let tx = self.conn.transaction().unwrap();
        for i in 0..n {
            tx.execute_batch(&insert(i)).unwrap();
        }
        tx.commit().unwrap();
    }

    /// Parses once and binds parameters, which Thalam cannot do yet.
    fn fill_prepared(&mut self, n: usize) {
        let tx = self.conn.transaction().unwrap();
        {
            let mut stmt = tx
                .prepare("INSERT INTO items (id, name, email, score) VALUES (?1, ?2, ?3, ?4)")
                .unwrap();
            for i in 0..n {
                stmt.execute(rusqlite::params![
                    i as i64,
                    format!("name {i}"),
                    format!("user{i}@example.in"),
                    (i % 1000) as i64
                ])
                .unwrap();
            }
        }
        tx.commit().unwrap();
    }
}

fn insert(i: usize) -> String {
    format!(
        "INSERT INTO items (id, name, email, score) \
         VALUES ({i}, 'name {i}', 'user{i}@example.in', {})",
        i % 1000
    )
}

// ---- benchmarks ----

/// Inserts, with the parsing path made comparable on both sides.
///
/// SQLite's figure here comes from `execute_batch` inside one transaction,
/// which re-parses each statement exactly as Thalam does. The
/// `*_prepared` variants show what SQLite gains from prepared statements —
/// an optimisation Thalam does not have yet, so counting it against
/// Thalam's engine would be measuring the wrong thing.
fn inserts(c: &mut Criterion) {
    let mut group = c.benchmark_group("insert_1k_rows");
    group.throughput(Throughput::Elements(1000));
    group.sample_size(10);

    group.bench_function("thalam", |b| {
        b.iter_batched(
            Thalam::new,
            |mut t| {
                for i in 0..1000 {
                    t.exec(&insert(i));
                }
                t.db.commit().unwrap();
            },
            BatchSize::PerIteration,
        )
    });

    group.bench_function("sqlcipher", |b| {
        b.iter_batched(
            || Sqlite::new(true),
            |mut s| s.fill(1000),
            BatchSize::PerIteration,
        )
    });

    group.bench_function("sqlite_plaintext", |b| {
        b.iter_batched(
            || Sqlite::new(false),
            |mut s| s.fill(1000),
            BatchSize::PerIteration,
        )
    });

    group.bench_function("sqlcipher_prepared", |b| {
        b.iter_batched(
            || Sqlite::new(true),
            |mut s| s.fill_prepared(1000),
            BatchSize::PerIteration,
        )
    });

    group.bench_function("sqlite_plaintext_prepared", |b| {
        b.iter_batched(
            || Sqlite::new(false),
            |mut s| s.fill_prepared(1000),
            BatchSize::PerIteration,
        )
    });

    group.finish();
}

/// Primary key point lookups: a B-tree descent on both sides.
fn point_lookups(c: &mut Criterion) {
    for rows in [1_000usize, 10_000] {
        let mut group = c.benchmark_group(format!("point_lookup_{rows}_rows"));
        group.throughput(Throughput::Elements(100));

        let mut t = Thalam::new();
        t.fill(rows);
        group.bench_with_input(BenchmarkId::new("thalam", rows), &rows, |b, &rows| {
            b.iter(|| {
                for i in (0..100).map(|k| k * (rows / 100)) {
                    let out = t
                        .sql
                        .execute(&mut t.db, &format!("SELECT name FROM items WHERE id = {i}"))
                        .unwrap();
                    assert_eq!(out.rows().len(), 1);
                }
            })
        });

        let mut sc = Sqlite::new(true);
        sc.fill(rows);
        group.bench_with_input(BenchmarkId::new("sqlcipher", rows), &rows, |b, &rows| {
            b.iter(|| {
                for i in (0..100).map(|k| k * (rows / 100)) {
                    let name: String = sc
                        .conn
                        .query_row("SELECT name FROM items WHERE id = ?1", [i], |r| r.get(0))
                        .unwrap();
                    assert!(!name.is_empty());
                }
            })
        });

        let mut sl = Sqlite::new(false);
        sl.fill(rows);
        group.bench_with_input(
            BenchmarkId::new("sqlite_plaintext", rows),
            &rows,
            |b, &rows| {
                b.iter(|| {
                    for i in (0..100).map(|k| k * (rows / 100)) {
                        let name: String = sl
                            .conn
                            .query_row("SELECT name FROM items WHERE id = ?1", [i], |r| r.get(0))
                            .unwrap();
                        assert!(!name.is_empty());
                    }
                })
            },
        );

        group.finish();
    }
}

/// Lookups through a secondary index on a UNIQUE column.
fn index_lookups(c: &mut Criterion) {
    const ROWS: usize = 10_000;
    let mut group = c.benchmark_group("index_lookup_10k_rows");
    group.throughput(Throughput::Elements(100));

    let mut t = Thalam::new();
    t.fill(ROWS);
    group.bench_function("thalam", |b| {
        b.iter(|| {
            for i in (0..100).map(|k| k * 100) {
                let out = t
                    .sql
                    .execute(
                        &mut t.db,
                        &format!("SELECT id FROM items WHERE email = 'user{i}@example.in'"),
                    )
                    .unwrap();
                assert_eq!(out.rows().len(), 1);
            }
        })
    });

    let mut sc = Sqlite::new(true);
    sc.fill(ROWS);
    group.bench_function("sqlcipher", |b| {
        b.iter(|| {
            for i in (0..100).map(|k| k * 100) {
                let id: i64 = sc
                    .conn
                    .query_row(
                        "SELECT id FROM items WHERE email = ?1",
                        [format!("user{i}@example.in")],
                        |r| r.get(0),
                    )
                    .unwrap();
                assert_eq!(id, i as i64);
            }
        })
    });

    let mut sl = Sqlite::new(false);
    sl.fill(ROWS);
    group.bench_function("sqlite_plaintext", |b| {
        b.iter(|| {
            for i in (0..100).map(|k| k * 100) {
                let id: i64 = sl
                    .conn
                    .query_row(
                        "SELECT id FROM items WHERE email = ?1",
                        [format!("user{i}@example.in")],
                        |r| r.get(0),
                    )
                    .unwrap();
                assert_eq!(id, i as i64);
            }
        })
    });

    group.finish();
}

/// Full table scans.
fn scans(c: &mut Criterion) {
    const ROWS: usize = 10_000;
    let mut group = c.benchmark_group("full_scan_10k_rows");
    group.throughput(Throughput::Elements(ROWS as u64));
    group.sample_size(20);

    let mut t = Thalam::new();
    t.fill(ROWS);
    group.bench_function("thalam", |b| {
        b.iter(|| {
            let out = t.sql.execute(&mut t.db, "SELECT * FROM items").unwrap();
            assert_eq!(out.rows().len(), ROWS);
        })
    });

    let mut sc = Sqlite::new(true);
    sc.fill(ROWS);
    group.bench_function("sqlcipher", |b| {
        b.iter(|| {
            let mut stmt = sc.conn.prepare("SELECT * FROM items").unwrap();
            let count = stmt.query_map([], |r| r.get::<_, i64>(0)).unwrap().count();
            assert_eq!(count, ROWS);
        })
    });

    let mut sl = Sqlite::new(false);
    sl.fill(ROWS);
    group.bench_function("sqlite_plaintext", |b| {
        b.iter(|| {
            let mut stmt = sl.conn.prepare("SELECT * FROM items").unwrap();
            let count = stmt.query_map([], |r| r.get::<_, i64>(0)).unwrap().count();
            assert_eq!(count, ROWS);
        })
    });

    group.finish();
}

/// Filtered scans, where both engines must examine every row.
fn filtered_scans(c: &mut Criterion) {
    const ROWS: usize = 10_000;
    let mut group = c.benchmark_group("filtered_scan_10k_rows");
    group.sample_size(20);

    let mut t = Thalam::new();
    t.fill(ROWS);
    group.bench_function("thalam", |b| {
        b.iter(|| {
            t.sql
                .execute(&mut t.db, "SELECT id FROM items WHERE score = 42")
                .unwrap();
        })
    });

    let mut sc = Sqlite::new(true);
    sc.fill(ROWS);
    group.bench_function("sqlcipher", |b| {
        b.iter(|| {
            let mut stmt = sc
                .conn
                .prepare("SELECT id FROM items WHERE score = 42")
                .unwrap();
            stmt.query_map([], |r| r.get::<_, i64>(0)).unwrap().count();
        })
    });

    group.finish();
}

/// Thalam's own layers, to locate where its time goes.
fn thalam_internals(c: &mut Criterion) {
    use thalam::{BTree, PageType};

    let mut group = c.benchmark_group("thalam_layers");

    // Raw encrypted page writes, no tree and no SQL.
    group.bench_function("page_write_encrypted", |b| {
        let dir = TempDir::new().unwrap();
        let mut db = Db::create(dir.path().join("p.db"), &Key::from_bytes(KEY)).unwrap();
        let page = db.alloc_page().unwrap();
        let payload = vec![0xABu8; 1024];
        b.iter(|| {
            db.write_page(page, PageType::BTreeLeaf, &payload).unwrap();
        })
    });

    group.bench_function("page_read_encrypted", |b| {
        let dir = TempDir::new().unwrap();
        let mut db = Db::create(dir.path().join("p.db"), &Key::from_bytes(KEY)).unwrap();
        let page = db.alloc_page().unwrap();
        db.write_page(page, PageType::BTreeLeaf, &vec![0xABu8; 1024])
            .unwrap();
        db.commit().unwrap();
        db.checkpoint().unwrap();
        b.iter(|| {
            db.read_page(page).unwrap();
        })
    });

    // The B-tree without the SQL layer on top, so parsing is excluded.
    group.bench_function("btree_insert", |b| {
        b.iter_batched(
            || {
                let dir = TempDir::new().unwrap();
                let mut db = Db::create(dir.path().join("t.db"), &Key::from_bytes(KEY)).unwrap();
                let tree = BTree::create(&mut db).unwrap();
                (dir, db, tree)
            },
            |(_dir, mut db, mut tree)| {
                for i in 0..1000u32 {
                    tree.insert(&mut db, format!("k{i:06}").as_bytes(), b"value")
                        .unwrap();
                }
            },
            BatchSize::PerIteration,
        )
    });

    group.bench_function("btree_get", |b| {
        let dir = TempDir::new().unwrap();
        let mut db = Db::create(dir.path().join("t.db"), &Key::from_bytes(KEY)).unwrap();
        let mut tree = BTree::create(&mut db).unwrap();
        for i in 0..10_000u32 {
            tree.insert(&mut db, format!("k{i:06}").as_bytes(), b"value")
                .unwrap();
        }
        db.commit().unwrap();
        db.checkpoint().unwrap();
        b.iter(|| {
            tree.get(&mut db, b"k005000").unwrap();
        })
    });

    // SQL parse cost alone: a statement that touches no rows.
    group.bench_function("sql_parse_only", |b| {
        let dir = TempDir::new().unwrap();
        let mut db = Db::create(dir.path().join("s.db"), &Key::from_bytes(KEY)).unwrap();
        let mut sql = Sql::create(&mut db).unwrap();
        sql.execute(&mut db, SCHEMA).unwrap();
        b.iter(|| {
            sql.execute(&mut db, "SELECT id FROM items WHERE id = 999999")
                .unwrap();
        })
    });

    group.finish();
}

/// What opening an independently-keyed scope costs.
///
/// This is Argon2id, and it is meant to be slow: it is what makes a stolen
/// file expensive to attack offline. Measured so the cost is known rather
/// than discovered in production.
fn scope_open(c: &mut Criterion) {
    use thalam::KdfCost;

    let mut group = c.benchmark_group("scope_open");
    group.sample_size(10);

    for (label, cost) in [
        ("standard_argon2id", KdfCost::Standard),
        ("fast_insecure", KdfCost::Fast),
    ] {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("s.db");
        let mut db = Db::create(&path, &Key::from_bytes(KEY)).unwrap();
        db.create_scope_with_cost("tenant", b"the tenant secret", cost)
            .unwrap();

        group.bench_function(label, |b| {
            b.iter(|| {
                db.open_scope("tenant", b"the tenant secret").unwrap();
            })
        });
    }
    group.finish();
}

/// Vector search against what SQLite users actually do without an
/// extension: store embeddings as BLOBs, read every row, and compute
/// distance in application code.
///
/// This is not a comparison against a vector database. SQLite has no vector
/// type, so the SQLite side here is a hand-written scan -- which is exactly
/// the alternative Thalam's `VECTOR(n)` replaces, and the honest thing to
/// measure it against. A dedicated extension such as sqlite-vec would be a
/// different and also brute-force comparison.
fn vector_search(c: &mut Criterion) {
    const DIMENSION: usize = 32;

    for rows in [1_000usize, 10_000] {
        let mut group = c.benchmark_group(format!("vector_top10_{rows}_rows"));
        group.sample_size(20);

        // Deterministic vectors, identical on both sides.
        let mut seed = 42u64;
        let mut next = move || {
            seed ^= seed >> 12;
            seed ^= seed << 25;
            seed ^= seed >> 27;
            ((seed.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 40) as f32 / (1u32 << 24) as f32) - 0.5
        };
        let vectors: Vec<Vec<f32>> = (0..rows)
            .map(|_| (0..DIMENSION).map(|_| next()).collect())
            .collect();
        let query: Vec<f32> = (0..DIMENSION).map(|_| next()).collect();
        let query_literal = format!(
            "'[{}]'",
            query
                .iter()
                .map(|v| format!("{v:.4}"))
                .collect::<Vec<_>>()
                .join(",")
        );

        // --- Thalam: VECTOR(n) with ORDER BY ... LIMIT ---
        let dir = TempDir::new().unwrap();
        let mut db = Db::create(dir.path().join("v.db"), &Key::from_bytes(KEY)).unwrap();
        let mut sql = Sql::create(&mut db).unwrap();
        sql.execute(
            &mut db,
            "CREATE TABLE docs (id INTEGER PRIMARY KEY, e VECTOR(32))",
        )
        .unwrap();
        for (i, v) in vectors.iter().enumerate() {
            let parts: Vec<String> = v.iter().map(|x| format!("{x:.4}")).collect();
            sql.execute(
                &mut db,
                &format!(
                    "INSERT INTO docs (id, e) VALUES ({i}, '[{}]')",
                    parts.join(",")
                ),
            )
            .unwrap();
        }
        db.commit().unwrap();
        db.checkpoint().unwrap();

        let statement = format!("SELECT id FROM docs ORDER BY e <-> {query_literal} LIMIT 10");
        group.bench_function("thalam", |b| {
            b.iter(|| {
                let out = sql.execute(&mut db, &statement).unwrap();
                assert_eq!(out.rows().len(), 10);
            })
        });

        // --- SQLite: BLOBs, scanned and scored in application code ---
        for encrypted in [true, false] {
            let dir = TempDir::new().unwrap();
            let conn = Connection::open(dir.path().join("v.db")).unwrap();
            if encrypted {
                conn.pragma_update(None, "key", SQLCIPHER_KEY).unwrap();
            }
            conn.pragma_update(None, "journal_mode", "WAL").unwrap();
            conn.execute_batch("CREATE TABLE docs (id INTEGER PRIMARY KEY, e BLOB)")
                .unwrap();
            {
                let tx = conn.unchecked_transaction().unwrap();
                let mut stmt = tx
                    .prepare("INSERT INTO docs (id, e) VALUES (?1, ?2)")
                    .unwrap();
                for (i, v) in vectors.iter().enumerate() {
                    let bytes: Vec<u8> = v.iter().flat_map(|x| x.to_le_bytes()).collect();
                    stmt.execute(rusqlite::params![i as i64, bytes]).unwrap();
                }
                drop(stmt);
                tx.commit().unwrap();
            }

            let label = if encrypted {
                "sqlcipher_blob"
            } else {
                "sqlite_blob"
            };
            group.bench_function(label, |b| {
                b.iter(|| {
                    let mut stmt = conn.prepare("SELECT id, e FROM docs").unwrap();
                    let mut scored: Vec<(f32, i64)> = stmt
                        .query_map([], |row| {
                            let id: i64 = row.get(0)?;
                            let bytes: Vec<u8> = row.get(1)?;
                            // Squared L2, matching Thalam's <-> operator.
                            let distance: f32 = bytes
                                .chunks_exact(4)
                                .map(|c| f32::from_le_bytes(c.try_into().unwrap()))
                                .zip(&query)
                                .map(|(a, b)| {
                                    let d = a - b;
                                    d * d
                                })
                                .sum();
                            Ok((distance, id))
                        })
                        .unwrap()
                        .map(|r| r.unwrap())
                        .collect();
                    scored.sort_by(|a, b| a.0.partial_cmp(&b.0).unwrap());
                    scored.truncate(10);
                    assert_eq!(scored.len(), 10);
                })
            });
        }

        group.finish();
    }
}

/// Filtered vector search: the case a plain scan handles badly and a naive
/// index handles worse.
fn filtered_vector_search(c: &mut Criterion) {
    const ROWS: usize = 10_000;
    const DIMENSION: usize = 32;

    let mut group = c.benchmark_group("vector_filtered_top10_10k");
    group.sample_size(20);

    let mut seed = 99u64;
    let mut next = move || {
        seed ^= seed >> 12;
        seed ^= seed << 25;
        seed ^= seed >> 27;
        ((seed.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 40) as f32 / (1u32 << 24) as f32) - 0.5
    };
    let vectors: Vec<Vec<f32>> = (0..ROWS)
        .map(|_| (0..DIMENSION).map(|_| next()).collect())
        .collect();
    let query: Vec<f32> = (0..DIMENSION).map(|_| next()).collect();
    let query_literal = format!(
        "'[{}]'",
        query
            .iter()
            .map(|v| format!("{v:.4}"))
            .collect::<Vec<_>>()
            .join(",")
    );

    // One row in ten matches the predicate.
    let dir = TempDir::new().unwrap();
    let mut db = Db::create(dir.path().join("v.db"), &Key::from_bytes(KEY)).unwrap();
    let mut sql = Sql::create(&mut db).unwrap();
    sql.execute(
        &mut db,
        "CREATE TABLE docs (id INTEGER PRIMARY KEY, bucket TEXT NOT NULL, e VECTOR(32))",
    )
    .unwrap();
    for (i, v) in vectors.iter().enumerate() {
        let parts: Vec<String> = v.iter().map(|x| format!("{x:.4}")).collect();
        let bucket = if i % 10 == 0 { "keep" } else { "drop" };
        sql.execute(
            &mut db,
            &format!(
                "INSERT INTO docs (id, bucket, e) VALUES ({i}, '{bucket}', '[{}]')",
                parts.join(",")
            ),
        )
        .unwrap();
    }
    db.commit().unwrap();
    db.checkpoint().unwrap();

    let statement = format!(
        "SELECT id FROM docs WHERE bucket = 'keep' ORDER BY e <-> {query_literal} LIMIT 10"
    );
    group.bench_function("thalam", |b| {
        b.iter(|| {
            let out = sql.execute(&mut db, &statement).unwrap();
            assert_eq!(out.rows().len(), 10);
        })
    });

    let dir = TempDir::new().unwrap();
    let conn = Connection::open(dir.path().join("v.db")).unwrap();
    conn.pragma_update(None, "key", SQLCIPHER_KEY).unwrap();
    conn.pragma_update(None, "journal_mode", "WAL").unwrap();
    conn.execute_batch("CREATE TABLE docs (id INTEGER PRIMARY KEY, bucket TEXT NOT NULL, e BLOB)")
        .unwrap();
    {
        let tx = conn.unchecked_transaction().unwrap();
        let mut stmt = tx
            .prepare("INSERT INTO docs (id, bucket, e) VALUES (?1, ?2, ?3)")
            .unwrap();
        for (i, v) in vectors.iter().enumerate() {
            let bytes: Vec<u8> = v.iter().flat_map(|x| x.to_le_bytes()).collect();
            let bucket = if i % 10 == 0 { "keep" } else { "drop" };
            stmt.execute(rusqlite::params![i as i64, bucket, bytes])
                .unwrap();
        }
        drop(stmt);
        tx.commit().unwrap();
    }

    group.bench_function("sqlcipher_blob", |b| {
        b.iter(|| {
            let mut stmt = conn
                .prepare("SELECT id, e FROM docs WHERE bucket = 'keep'")
                .unwrap();
            let mut scored: Vec<(f32, i64)> = stmt
                .query_map([], |row| {
                    let id: i64 = row.get(0)?;
                    let bytes: Vec<u8> = row.get(1)?;
                    let distance: f32 = bytes
                        .chunks_exact(4)
                        .map(|c| f32::from_le_bytes(c.try_into().unwrap()))
                        .zip(&query)
                        .map(|(a, b)| {
                            let d = a - b;
                            d * d
                        })
                        .sum();
                    Ok((distance, id))
                })
                .unwrap()
                .map(|r| r.unwrap())
                .collect();
            scored.sort_by(|a, b| a.0.partial_cmp(&b.0).unwrap());
            scored.truncate(10);
            assert_eq!(scored.len(), 10);
        })
    });

    group.finish();
}

/// The HNSW graph on its own, against brute force over the same vectors.
///
/// Neither touches storage, so this isolates the search itself -- which is
/// why the graph is not in the query path: it wins here and the win is
/// swamped by the cost of reading the vectors.
fn hnsw_graph(c: &mut Criterion) {
    use thalam::hnsw::Hnsw;
    use thalam::vector::{Metric, Vector};

    const ROWS: usize = 20_000;
    const DIMENSION: usize = 32;

    let mut group = c.benchmark_group("hnsw_graph_20k");
    group.sample_size(50);

    let mut seed = 7u64;
    let mut next = move || {
        seed ^= seed >> 12;
        seed ^= seed << 25;
        seed ^= seed >> 27;
        ((seed.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 40) as f32 / (1u32 << 24) as f32) - 0.5
    };
    let vectors: Vec<Vector> = (0..ROWS)
        .map(|_| Vector::new((0..DIMENSION).map(|_| next()).collect()).unwrap())
        .collect();
    let query = Vector::new((0..DIMENSION).map(|_| next()).collect()).unwrap();

    let mut index = Hnsw::new(Metric::L2, DIMENSION);
    for (i, v) in vectors.iter().enumerate() {
        index.insert(i as u64, v.clone()).unwrap();
    }

    group.bench_function("hnsw_search", |b| {
        b.iter(|| {
            let found = index.search(&query, 10).unwrap();
            assert_eq!(found.len(), 10);
        })
    });

    group.bench_function("brute_force_in_memory", |b| {
        b.iter(|| {
            let mut scored: Vec<(f32, usize)> = vectors
                .iter()
                .enumerate()
                .map(|(i, v)| (v.distance(&query, Metric::L2).unwrap(), i))
                .collect();
            scored.sort_by(|a, b| a.0.partial_cmp(&b.0).unwrap());
            scored.truncate(10);
        })
    });

    group.finish();
}

criterion_group!(
    benches,
    inserts,
    point_lookups,
    index_lookups,
    scans,
    filtered_scans,
    vector_search,
    filtered_vector_search,
    hnsw_graph,
    thalam_internals,
    scope_open,
);
criterion_main!(benches);
