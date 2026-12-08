//! Semantic search over encrypted, multi-tenant data.
//!
//! Run with: `cargo run --example vectors`

use thalam::{Db, KdfCost, Outcome, Sql};

/// Stand-in for an embedding model: a deterministic vector per topic, so
/// the example needs no model and still ranks meaningfully.
fn embed(topic: f32, detail: f32) -> String {
    let values = [topic, detail, topic * detail, 1.0 - topic];
    let parts: Vec<String> = values.iter().map(|v| format!("{v:.3}")).collect();
    format!("'[{}]'", parts.join(", "))
}

fn show(label: &str, outcome: &Outcome) {
    println!("\n{label}");
    if let Outcome::Rows { rows, .. } = outcome {
        for row in rows {
            let cells: Vec<String> = row.iter().map(|v| v.to_string()).collect();
            println!("  {}", cells.join("  |  "));
        }
        println!("  ({} rows)", rows.len());
    }
}

fn main() -> thalam::Result<()> {
    let path = std::env::temp_dir().join("thalam_vectors.db");
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(format!("{}-wal", path.display()));

    let (mut db, _salt) = Db::create_with_passphrase(&path, b"database passphrase")?;
    db.create_scope_with_cost("acme", b"acme secret", KdfCost::Fast)?;
    db.create_scope_with_cost("globex", b"globex secret", KdfCost::Fast)?;

    let acme_root = {
        let mut acme = db.open_scope("acme", b"acme secret")?;
        let mut sql = Sql::open_or_create(&mut acme)?;

        sql.execute(
            &mut acme,
            "CREATE TABLE docs (
                id        INTEGER PRIMARY KEY,
                title     TEXT NOT NULL,
                category  TEXT NOT NULL,
                embedding VECTOR(4)
            )",
        )?;

        let docs = [
            ("Quarterly revenue report", "finance", 0.9, 0.8),
            ("Expense policy update", "finance", 0.85, 0.3),
            ("Database migration plan", "engineering", 0.1, 0.9),
            ("Incident postmortem", "engineering", 0.15, 0.7),
            ("Hiring plan 2027", "people", 0.5, 0.4),
        ];
        for (title, category, topic, detail) in docs {
            sql.execute(
                &mut acme,
                &format!(
                    "INSERT INTO docs (title, category, embedding) \
                     VALUES ('{title}', '{category}', {})",
                    embed(topic, detail)
                ),
            )?;
        }

        show(
            "Nearest to a finance-like query (L2)",
            &sql.execute(
                &mut acme,
                &format!(
                    "SELECT title, category FROM docs \
                     ORDER BY embedding <-> {} LIMIT 3",
                    embed(0.88, 0.75)
                ),
            )?,
        );

        // The point of filtered search: the predicate narrows candidates
        // *before* ranking, so LIMIT 2 returns two engineering documents
        // rather than however many engineering docs happened to rank highly.
        show(
            "Same query, restricted to engineering",
            &sql.execute(
                &mut acme,
                &format!(
                    "SELECT title, category FROM docs WHERE category = 'engineering' \
                     ORDER BY embedding <-> {} LIMIT 2",
                    embed(0.88, 0.75)
                ),
            )?,
        );

        show(
            "Cosine instead of L2",
            &sql.execute(
                &mut acme,
                &format!(
                    "SELECT title FROM docs ORDER BY embedding <=> {} LIMIT 2",
                    embed(0.1, 0.85)
                ),
            )?,
        );

        acme.commit()?;
        acme.checkpoint()?;
        sql.root()
    };

    // Globex holds a different key, so acme's vectors are ciphertext to it.
    {
        let mut globex = db.open_scope("globex", b"globex secret")?;
        let mut sql = Sql::open(acme_root);
        let query = embed(0.9, 0.8);
        match sql.execute(
            &mut globex,
            &format!("SELECT title FROM docs ORDER BY embedding <-> {query} LIMIT 1"),
        ) {
            Ok(out) => println!(
                "\nglobex searched acme's vectors: {} rows (BAD)",
                out.rows().len()
            ),
            Err(_) => println!("\nglobex searching acme's vectors: cannot decrypt (correct)"),
        }
    }

    // An embedding is derived from its source text and leaks a great deal
    // about it, so it has to be ciphertext like everything else.
    let raw = std::fs::read(&path)?;
    for needle in [&b"Quarterly"[..], b"finance", b"embedding"] {
        let found = raw.windows(needle.len()).any(|w| w == needle);
        println!(
            "plaintext {:<12} on disk: {found}",
            String::from_utf8_lossy(needle)
        );
    }

    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(format!("{}-wal", path.display()));
    Ok(())
}
