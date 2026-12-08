fn main() {
    let path = std::env::temp_dir().join("thalam_demo.db");
    let _ = std::fs::remove_file(&path);
    let salt = thalam::random_salt();
    let key = thalam::Key::derive(b"demo passphrase", &salt).unwrap();
    let mut p = thalam::Pager::create(&path, &key, salt).unwrap();
    for i in 0..3 {
        let id = p.alloc_page().unwrap();
        p.write_page(
            id,
            thalam::PageType::BTreeLeaf,
            format!("ACCOUNT_BALANCE_SECRET_{i}").as_bytes(),
        )
        .unwrap();
    }
    p.sync().unwrap();
    drop(p);
    let raw = std::fs::read(&path).unwrap();
    println!(
        "file size: {} bytes ({} pages)",
        raw.len(),
        raw.len() / 4096
    );
    println!(
        "searching for 'SECRET' in raw file: {}",
        if raw.windows(6).any(|w| w == b"SECRET") {
            "FOUND (BAD)"
        } else {
            "not found"
        }
    );
    println!("\npage 1 header (plaintext, 48 bytes):");
    print!("  ");
    for b in &raw[4096..4096 + 48] {
        print!("{b:02x}");
    }
    println!("\n\npage 1 body, first 48 bytes (should be ciphertext):");
    print!("  ");
    for b in &raw[4096 + 48..4096 + 96] {
        print!("{b:02x}");
    }
    println!();
    let _ = std::fs::remove_file(&path);
}
