//! How many bytes reach the WAL per logical insert.
use std::time::Instant;
use thalam::{BTree, Db, Key};

fn main() -> thalam::Result<()> {
    let dir = std::env::temp_dir().join("thalam_wal_vol");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir)?;
    let path = dir.join("t.db");
    let wal = dir.join("t.db-wal");

    let mut db = Db::create(&path, &Key::from_bytes([1u8; 32]))?;
    let mut tree = BTree::create(&mut db)?;

    const N: u32 = 1000;
    let t = Instant::now();
    for i in 0..N {
        tree.insert(&mut db, format!("k{i:06}").as_bytes(), b"value")?;
    }
    let elapsed = t.elapsed();
    db.commit()?;

    let wal_bytes = std::fs::metadata(&wal)?.len();
    let logical = N as u64 * (7 + 5); // key + value bytes

    println!("inserts:            {N}");
    println!("logical data:       {logical} bytes");
    println!("WAL size:           {wal_bytes} bytes");
    println!(
        "write amplification {:.0}x",
        wal_bytes as f64 / logical as f64
    );
    println!("WAL bytes/insert:   {:.0}", wal_bytes as f64 / N as f64);
    println!(
        "time/insert:        {:.1} us",
        elapsed.as_secs_f64() * 1e6 / N as f64
    );

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}
