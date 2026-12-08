//! Vector search cost, and what it is bounded by.
//!
//! Run with: `cargo run --release --example hnsw_speed`

use std::time::Instant;
use thalam::{Db, Key, Sql};

fn main() -> thalam::Result<()> {
    let dir = std::env::temp_dir().join("thalam_vector_speed");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir)?;

    println!(
        "{:>7}  {:>12}  {:>12}  {:>12}  {:>12}",
        "rows", "read rows", "+ vectors", "LIMIT 10", "full sort"
    );
    println!("{}", "-".repeat(66));

    for rows in [1_000usize, 5_000, 20_000, 50_000] {
        let mut db = Db::create(dir.join(format!("{rows}.db")), &Key::from_bytes([3u8; 32]))?;
        let mut sql = Sql::create(&mut db)?;
        sql.execute(
            &mut db,
            "CREATE TABLE docs (id INTEGER PRIMARY KEY, e VECTOR(32))",
        )?;

        let mut seed = 12_345u64;
        let mut next = || {
            seed ^= seed >> 12;
            seed ^= seed << 25;
            seed ^= seed >> 27;
            ((seed.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 40) as f32 / (1u32 << 24) as f32) - 0.5
        };
        for i in 0..rows {
            let v: Vec<String> = (0..32).map(|_| format!("{:.4}", next())).collect();
            sql.execute(
                &mut db,
                &format!("INSERT INTO docs (id, e) VALUES ({i}, '[{}]')", v.join(",")),
            )?;
        }
        db.commit()?;
        db.checkpoint()?;

        let q: Vec<String> = (0..32).map(|_| format!("{:.4}", next())).collect();
        let query = format!("'[{}]'", q.join(","));

        let time = |sql: &mut Sql, db: &mut Db, statement: &str| -> thalam::Result<f64> {
            let runs = 10;
            let t = Instant::now();
            for _ in 0..runs {
                sql.execute(db, statement)?;
            }
            Ok(t.elapsed().as_secs_f64() * 1000.0 / runs as f64)
        };

        let plain = time(&mut sql, &mut db, "SELECT id FROM docs")?;
        let with_vectors = time(&mut sql, &mut db, "SELECT id, e FROM docs")?;
        let limited = time(
            &mut sql,
            &mut db,
            &format!("SELECT id FROM docs ORDER BY e <-> {query} LIMIT 10"),
        )?;
        let full = time(
            &mut sql,
            &mut db,
            &format!("SELECT id FROM docs ORDER BY e <-> {query}"),
        )?;

        println!(
            "{rows:>7}  {plain:>9.2} ms  {with_vectors:>9.2} ms  \
             {limited:>9.2} ms  {full:>9.2} ms"
        );
    }

    println!(
        "\nA bounded query reads each row's vector, scores it, and materialises\n\
         whole rows only for the ten winners -- so it costs about what reading\n\
         the rows costs, and distance computation is not the bottleneck."
    );

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}
