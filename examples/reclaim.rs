//! Page reclamation after deletion. Run with --release.
use thalam::{BTree, Db, Key};

fn main() -> thalam::Result<()> {
    let dir = std::env::temp_dir().join("thalam_reclaim");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir)?;
    let mut db = Db::create(dir.join("t.db"), &Key::from_bytes([1u8; 32]))?;
    let mut tree = BTree::create(&mut db)?;
    let value = vec![0xAB; 900];

    const N: u32 = 5000;
    for i in 0..N {
        tree.insert(&mut db, format!("k{i:06}").as_bytes(), &value)?;
    }
    let full = tree.verify(&mut db)?;
    println!(
        "{:<30} {:>8} {:>8} {:>7}",
        "state", "leaves", "nodes", "depth"
    );
    println!("{}", "-".repeat(56));
    println!(
        "{:<30} {:>8} {:>8} {:>7}",
        "after 5000 inserts", full.leaves, full.nodes, full.depth
    );

    for pct in [50u32, 90, 99, 100] {
        let keep = 100 - pct;
        for i in 0..N {
            if keep == 0 || i % 100 >= keep {
                let _ = tree.remove(&mut db, format!("k{i:06}").as_bytes())?;
            }
        }
        let s = tree.verify(&mut db)?;
        println!(
            "{:<30} {:>8} {:>8} {:>7}",
            format!("after deleting {pct}%"),
            s.leaves,
            s.nodes,
            s.depth
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}
