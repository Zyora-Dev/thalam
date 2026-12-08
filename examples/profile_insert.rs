//! Where insert time actually goes. Run: cargo run --release --example profile_insert
use std::time::Instant;
use thalam::{BTree, Db, Key, PageType, Sql};

fn main() -> thalam::Result<()> {
    let dir = std::env::temp_dir().join("thalam_profile");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir)?;
    let key = Key::from_bytes([1u8; 32]);
    const N: u32 = 1000;

    // 1. alloc_page alone
    let mut db = Db::create(dir.join("a.db"), &key)?;
    let t = Instant::now();
    for _ in 0..N {
        db.alloc_page()?;
    }
    let alloc = t.elapsed();

    // 2. write_page alone (pages pre-allocated)
    let mut db = Db::create(dir.join("b.db"), &key)?;
    let ids: Vec<u32> = (0..N).map(|_| db.alloc_page().unwrap()).collect();
    let t = Instant::now();
    for id in &ids {
        db.write_page(*id, PageType::BTreeLeaf, b"payload here")?;
    }
    let write = t.elapsed();

    // 3. commit
    let t = Instant::now();
    db.commit()?;
    let commit = t.elapsed();

    // 4. checkpoint
    let t = Instant::now();
    db.checkpoint()?;
    let checkpoint = t.elapsed();

    // 5. btree insert
    let mut db = Db::create(dir.join("c.db"), &key)?;
    let mut tree = BTree::create(&mut db)?;
    let t = Instant::now();
    for i in 0..N {
        tree.insert(&mut db, format!("k{i:06}").as_bytes(), b"value")?;
    }
    let btree = t.elapsed();

    // 6. full SQL insert
    let mut db = Db::create(dir.join("d.db"), &key)?;
    let mut sql = Sql::create(&mut db)?;
    sql.execute(
        &mut db,
        "CREATE TABLE t (id INTEGER PRIMARY KEY, name TEXT NOT NULL, email TEXT UNIQUE)",
    )?;
    let t = Instant::now();
    for i in 0..N {
        sql.execute(
            &mut db,
            &format!("INSERT INTO t (id, name, email) VALUES ({i}, 'n{i}', 'e{i}@x.in')"),
        )?;
    }
    let sql_insert = t.elapsed();

    let per = |d: std::time::Duration| d.as_secs_f64() * 1e6 / N as f64;
    println!("{:<28} {:>10} {:>12}", "operation", "total", "per op");
    println!("{}", "-".repeat(52));
    println!(
        "{:<28} {:>9.2?} {:>9.2} us",
        "alloc_page x1000",
        alloc,
        per(alloc)
    );
    println!(
        "{:<28} {:>9.2?} {:>9.2} us",
        "write_page x1000",
        write,
        per(write)
    );
    println!("{:<28} {:>9.2?} {:>9.2} us", "commit", commit, per(commit));
    println!(
        "{:<28} {:>9.2?} {:>9.2} us",
        "checkpoint",
        checkpoint,
        per(checkpoint)
    );
    println!(
        "{:<28} {:>9.2?} {:>9.2} us",
        "btree.insert x1000",
        btree,
        per(btree)
    );
    println!(
        "{:<28} {:>9.2?} {:>9.2} us",
        "SQL INSERT x1000",
        sql_insert,
        per(sql_insert)
    );

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}
