//! Does the index actually beat the scan? Run with --release.
use std::time::Instant;
use thalam::{Db, Key, Sql};

fn main() -> thalam::Result<()> {
    let dir = std::env::temp_dir().join("thalam_hnsw_speed");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir)?;

    for rows in [1_000usize, 5_000, 20_000] {
        let mut db = Db::create(dir.join(format!("{rows}.db")), &Key::from_bytes([3u8; 32]))?;
        let mut sql = Sql::create(&mut db)?;
        sql.execute(
            &mut db,
            "CREATE TABLE docs (id INTEGER PRIMARY KEY, e VECTOR(32))",
        )?;

        let mut seed = 12345u64;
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

        let q: Vec<String> = (0..32).map(|_| format!("{:.4}", next())).collect();
        let query = format!("'[{}]'", q.join(","));

        // Warm the index, since the first query builds it.
        let _ = sql.execute(
            &mut db,
            &format!("SELECT id FROM docs ORDER BY e <-> {query} LIMIT 10"),
        )?;

        let t = Instant::now();
        for _ in 0..20 {
            sql.execute(
                &mut db,
                &format!("SELECT id FROM docs ORDER BY e <-> {query} LIMIT 10"),
            )?;
        }
        let limited = t.elapsed().as_secs_f64() * 1000.0 / 20.0;

        let t = Instant::now();
        for _ in 0..20 {
            sql.execute(
                &mut db,
                &format!("SELECT id FROM docs ORDER BY e <-> {query}"),
            )?;
        }
        let full = t.elapsed().as_secs_f64() * 1000.0 / 20.0;

        println!(
            "{rows:>6} rows   LIMIT 10 {limited:>7.2} ms   full sort {full:>7.2} ms   {:.1}x",
            full / limited
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}
