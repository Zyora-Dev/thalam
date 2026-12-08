//! How tables, collections and indexes live in one B+tree.
//!
//! Run with: `cargo run --example tables`

use thalam::{BTree, Db};

fn main() -> thalam::Result<()> {
    let path = std::env::temp_dir().join("thalam_tables.db");
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(format!("{}-wal", path.display()));

    let (mut db, _salt) = Db::create_with_passphrase(&path, b"demo passphrase")?;
    let mut tree = BTree::create(&mut db)?;

    // One ordered key space. A "table" is a key prefix.
    tree.insert(
        &mut db,
        b"schema:users",
        b"id INTEGER, name TEXT, email TEXT",
    )?;
    tree.insert(
        &mut db,
        b"schema:orders",
        b"id INTEGER, user INTEGER, amount INTEGER",
    )?;

    tree.insert(
        &mut db,
        b"users:0001",
        b"(1, 'Rajesh', 'rajesh@example.in')",
    )?;
    tree.insert(&mut db, b"users:0002", b"(2, 'Priya', 'priya@example.in')")?;
    tree.insert(&mut db, b"users:0003", b"(3, 'Anand', 'anand@example.in')")?;

    tree.insert(&mut db, b"orders:0001", b"(1, user=2, 4999)")?;
    tree.insert(&mut db, b"orders:0002", b"(2, user=1, 1200)")?;

    // A secondary index is just another prefix: indexed value -> row key.
    tree.insert(&mut db, b"idx:users.email:anand@example.in", b"users:0003")?;
    tree.insert(&mut db, b"idx:users.email:priya@example.in", b"users:0002")?;
    tree.insert(&mut db, b"idx:users.email:rajesh@example.in", b"users:0001")?;

    // A schemaless collection coexists with the tables above.
    tree.insert(&mut db, b"docs:a1", br#"{"kind":"note","status":"open"}"#)?;
    tree.insert(&mut db, b"docs:a2", br#"{"kind":"task","status":"done"}"#)?;

    db.commit()?;
    db.checkpoint()?;

    println!("SELECT * FROM users          -- prefix scan over users:");
    for (k, v) in tree.prefix(&mut db, b"users:")? {
        println!(
            "  {:<12} {}",
            String::from_utf8_lossy(&k),
            String::from_utf8_lossy(&v)
        );
    }

    println!("\nSELECT * FROM orders");
    for (k, v) in tree.prefix(&mut db, b"orders:")? {
        println!(
            "  {:<12} {}",
            String::from_utf8_lossy(&k),
            String::from_utf8_lossy(&v)
        );
    }

    println!("\nWHERE email = 'priya@example.in'   -- index lookup, then row fetch");
    if let Some(row_key) = tree.get(&mut db, b"idx:users.email:priya@example.in")? {
        let row = tree.get(&mut db, &row_key)?.unwrap();
        println!(
            "  {} -> {}",
            String::from_utf8_lossy(&row_key),
            String::from_utf8_lossy(&row)
        );
    }

    println!("\nCollection (schemaless, same tree)");
    for (k, v) in tree.prefix(&mut db, b"docs:")? {
        println!(
            "  {:<10} {}",
            String::from_utf8_lossy(&k),
            String::from_utf8_lossy(&v)
        );
    }

    let stats = tree.verify(&mut db)?;
    println!(
        "\ntree: {} entries, {} leaves, {} nodes, depth {}",
        stats.entries, stats.leaves, stats.nodes, stats.depth
    );

    // And it is all ciphertext on disk.
    let raw = std::fs::read(&path)?;
    let leaked = raw.windows(6).any(|w| w == b"Rajesh");
    println!("plaintext 'Rajesh' present in file: {leaked}");

    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(format!("{}-wal", path.display()));
    Ok(())
}
