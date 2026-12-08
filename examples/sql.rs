//! SQL over an encrypted, multi-tenant database.
//!
//! Run with: `cargo run --example sql`

use thalam::{Db, KdfCost, Outcome, Sql};

fn show(label: &str, outcome: &Outcome) {
    println!("\n{label}");
    match outcome {
        Outcome::Rows { columns, rows } => {
            println!("  {}", columns.join(" | "));
            println!("  {}", "-".repeat(columns.join(" | ").len()));
            for row in rows {
                let cells: Vec<String> = row.iter().map(|v| v.to_string()).collect();
                println!("  {}", cells.join(" | "));
            }
            println!("  ({} rows)", rows.len());
        }
        Outcome::Affected(n) => println!("  {n} rows affected"),
        Outcome::Done => println!("  ok"),
    }
}

fn main() -> thalam::Result<()> {
    let path = std::env::temp_dir().join("thalam_sql.db");
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(format!("{}-wal", path.display()));

    let (mut db, _salt) = Db::create_with_passphrase(&path, b"database passphrase")?;

    // Two tenants, each with an independently generated key. Neither
    // secret can unwrap the other's.
    db.create_scope_with_cost("acme", b"acme secret", KdfCost::Fast)?;
    db.create_scope_with_cost("globex", b"globex secret", KdfCost::Fast)?;

    let acme_root = {
        let mut acme = db.open_scope("acme", b"acme secret")?;
        let mut sql = Sql::create(&mut acme)?;

        sql.execute(
            &mut acme,
            "CREATE TABLE employees (
                id INTEGER PRIMARY KEY,
                name TEXT NOT NULL,
                email TEXT UNIQUE,
                salary INTEGER
            )",
        )?;

        let inserted = sql.execute(
            &mut acme,
            "INSERT INTO employees (name, email, salary) VALUES
                ('Rajesh Kumar',  'rajesh@acme.in',  1200000),
                ('Priya Sharma',  'priya@acme.in',   1450000),
                ('Anand Iyer',    'anand@acme.in',    980000),
                ('Meera Nair',    'meera@acme.in',   1750000)",
        )?;
        show("INSERT 4 employees", &inserted);

        show(
            "SELECT * FROM employees",
            &sql.execute(&mut acme, "SELECT * FROM employees")?,
        );

        show(
            "WHERE id = 2            -- primary key point lookup",
            &sql.execute(&mut acme, "SELECT name, salary FROM employees WHERE id = 2")?,
        );

        show(
            "WHERE email = '...'     -- index lookup, then row fetch",
            &sql.execute(
                &mut acme,
                "SELECT id, name FROM employees WHERE email = 'anand@acme.in'",
            )?,
        );

        show(
            "WHERE salary > 1000000  -- scan and filter",
            &sql.execute(
                &mut acme,
                "SELECT name, salary FROM employees WHERE salary > 1000000",
            )?,
        );

        show(
            "UPDATE",
            &sql.execute(
                &mut acme,
                "UPDATE employees SET salary = 1300000 WHERE id = 1",
            )?,
        );

        acme.commit()?;
        acme.checkpoint()?;
        sql.root()
    };

    // Globex holds a different key, so acme's table is ciphertext to it.
    {
        let mut globex = db.open_scope("globex", b"globex secret")?;
        let mut sql = Sql::open(acme_root);
        match sql.execute(&mut globex, "SELECT * FROM employees") {
            Ok(out) => println!(
                "\nglobex read acme's table: {} rows (BAD)",
                out.rows().len()
            ),
            Err(_) => println!("\nglobex reading acme's table: cannot decrypt (correct)"),
        }
    }

    // And nothing is in the clear on disk.
    let raw = std::fs::read(&path)?;
    for needle in [&b"Rajesh"[..], b"acme.in", b"employees", b"salary"] {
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
