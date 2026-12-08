//! CLI tests.
//!
//! These drive the binary the way a user does — through stdin and stdout —
//! so they catch the class of bug that unit tests miss entirely: a working
//! library behind an interface nobody can actually use. The per-scope
//! catalog bug was exactly that, and it only appeared when the CLI tried
//! to open a scoped session.

use std::io::Write;
use std::process::{Command, Stdio};

use tempfile::TempDir;

/// Run the CLI with `input` on stdin, returning (stdout, stderr, success).
fn run(args: &[&str], input: &str) -> (String, String, bool) {
    let exe = env!("CARGO_BIN_EXE_thalam");
    let mut child = Command::new(exe)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to run thalam");
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    (
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
        out.status.success(),
    )
}

struct Fixture {
    _dir: TempDir,
    path: String,
}

impl Fixture {
    /// A database with a table and three rows.
    fn new() -> Fixture {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("t.db").to_string_lossy().into_owned();

        let (_, err, ok) = run(&["create", &path], "pass\npass\n");
        assert!(ok, "create failed: {err}");

        let (_, err, ok) = run(
            &[
                "exec",
                &path,
                "CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT NOT NULL, \
                 email TEXT UNIQUE, score INTEGER)",
            ],
            "pass\n",
        );
        assert!(ok, "create table failed: {err}");

        let (_, err, ok) = run(
            &[
                "exec",
                &path,
                "INSERT INTO items (name, email, score) VALUES \
                 ('Rajesh','rajesh@x.in',10),('Priya','priya@x.in',20),('Anand','anand@x.in',30)",
            ],
            "pass\n",
        );
        assert!(ok, "insert failed: {err}");

        Fixture { _dir: dir, path }
    }
}

#[test]
fn create_and_query() {
    let f = Fixture::new();
    let (out, err, ok) = run(&["exec", &f.path, "SELECT * FROM items"], "pass\n");
    assert!(ok, "{err}");
    assert!(out.contains("Rajesh"), "missing row: {out}");
    assert!(out.contains("(3 rows)"), "wrong count: {out}");
}

#[test]
fn where_clause_filters() {
    let f = Fixture::new();
    let (out, _, ok) = run(
        &["exec", &f.path, "SELECT name FROM items WHERE score > 15"],
        "pass\n",
    );
    assert!(ok);
    assert!(out.contains("Priya") && out.contains("Anand"));
    assert!(!out.contains("Rajesh"), "filter let the wrong row through");
    assert!(out.contains("(2 rows)"));
}

#[test]
fn data_persists_across_invocations() {
    let f = Fixture::new();
    // The fixture already wrote in a separate process; reading it back in
    // another proves the commit reached disk.
    let (out, _, ok) = run(
        &["exec", &f.path, "SELECT name FROM items WHERE id = 2"],
        "pass\n",
    );
    assert!(ok);
    assert!(out.contains("Priya"));
}

#[test]
fn wrong_passphrase_is_rejected() {
    let f = Fixture::new();
    let (_, err, ok) = run(&["exec", &f.path, "SELECT * FROM items"], "wrong\n");
    assert!(!ok, "wrong passphrase was accepted");
    assert!(err.contains("thalam:"), "no error reported: {err}");
}

#[test]
fn tables_and_schema() {
    let f = Fixture::new();
    let (out, _, ok) = run(&["tables", &f.path], "pass\n");
    assert!(ok);
    assert!(out.contains("items"));

    let (out, _, ok) = run(&["schema", &f.path, "items"], "pass\n");
    assert!(ok);
    assert!(
        out.contains("PRIMARY KEY"),
        "schema lacks constraints: {out}"
    );
    assert!(out.contains("UNIQUE"));
    assert!(out.contains("NOT NULL"));
}

#[test]
fn info_reports_without_reading_rows() {
    let f = Fixture::new();
    let (out, _, ok) = run(&["info", &f.path], "pass\n");
    assert!(ok);
    assert!(out.contains("AES-256-GCM"));
    assert!(out.contains("Argon2id"));
    // It must not leak row contents.
    assert!(!out.contains("Rajesh"));
}

#[test]
fn multiple_statements_in_one_exec() {
    let f = Fixture::new();
    let (_, err, ok) = run(
        &[
            "exec",
            &f.path,
            "INSERT INTO items (name, score) VALUES ('A', 1); \
             INSERT INTO items (name, score) VALUES ('B', 2)",
        ],
        "pass\n",
    );
    assert!(ok, "{err}");
    let (out, _, _) = run(&["exec", &f.path, "SELECT * FROM items"], "pass\n");
    assert!(
        out.contains("(5 rows)"),
        "statements did not both run: {out}"
    );
}

/// A semicolon inside a string must not split the statement.
#[test]
fn semicolons_inside_strings_are_safe() {
    let f = Fixture::new();
    let (_, err, ok) = run(
        &[
            "exec",
            &f.path,
            "INSERT INTO items (name, score) VALUES ('a;b;c', 1)",
        ],
        "pass\n",
    );
    assert!(ok, "{err}");
    let (out, _, _) = run(
        &["exec", &f.path, "SELECT name FROM items WHERE score = 1"],
        "pass\n",
    );
    assert!(
        out.contains("a;b;c"),
        "string was split on its semicolons: {out}"
    );
}

#[test]
fn constraint_violations_are_reported() {
    let f = Fixture::new();
    let (_, err, ok) = run(
        &[
            "exec",
            &f.path,
            "INSERT INTO items (id, name, email) VALUES (1, 'dup', 'new@x.in')",
        ],
        "pass\n",
    );
    assert!(!ok, "duplicate primary key was accepted");
    assert!(err.contains("thalam:"));
}

/// Two tenants, identically-named tables, no leakage either way.
#[test]
fn scopes_are_isolated_through_the_cli() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("t.db").to_string_lossy().into_owned();
    run(&["create", &path], "db\ndb\n");

    for (name, secret) in [("acme", "acme secret"), ("globex", "globex secret")] {
        let (_, err, ok) = run(
            &["scope", "create", &path, name, "--fast"],
            &format!("db\n{secret}\n{secret}\n"),
        );
        assert!(ok, "scope create failed: {err}");
    }

    // Each tenant creates a table with the same name.
    for (name, secret, client) in [
        ("acme", "acme secret", "ACME_CLIENT"),
        ("globex", "globex secret", "GLOBEX_CLIENT"),
    ] {
        let (_, err, ok) = run(
            &[
                "exec",
                &path,
                "--scope",
                name,
                "CREATE TABLE deals (id INTEGER PRIMARY KEY, client TEXT NOT NULL)",
            ],
            &format!("db\n{secret}\n"),
        );
        assert!(ok, "{name} create failed: {err}");

        let (_, err, ok) = run(
            &[
                "exec",
                &path,
                "--scope",
                name,
                &format!("INSERT INTO deals (client) VALUES ('{client}')"),
            ],
            &format!("db\n{secret}\n"),
        );
        assert!(ok, "{name} insert failed: {err}");
    }

    // Each sees only its own row.
    let (out, _, ok) = run(
        &["exec", &path, "--scope", "acme", "SELECT client FROM deals"],
        "db\nacme secret\n",
    );
    assert!(ok);
    assert!(out.contains("ACME_CLIENT"));
    assert!(!out.contains("GLOBEX_CLIENT"), "acme saw globex's data");

    let (out, _, ok) = run(
        &[
            "exec",
            &path,
            "--scope",
            "globex",
            "SELECT client FROM deals",
        ],
        "db\nglobex secret\n",
    );
    assert!(ok);
    assert!(out.contains("GLOBEX_CLIENT"));
    assert!(!out.contains("ACME_CLIENT"), "globex saw acme's data");

    // The root handle sees neither.
    let (out, _, _) = run(&["tables", &path], "db\n");
    assert!(out.contains("no tables"), "root saw tenant tables: {out}");

    // A wrong tenant secret fails.
    let (_, _, ok) = run(
        &["exec", &path, "--scope", "acme", "SELECT * FROM deals"],
        "db\nwrong secret\n",
    );
    assert!(!ok, "wrong scope secret was accepted");

    // And nothing is plaintext on disk.
    let raw = std::fs::read(&path).unwrap();
    for needle in [&b"ACME_CLIENT"[..], b"GLOBEX_CLIENT", b"deals"] {
        assert!(
            !raw.windows(needle.len()).any(|w| w == needle),
            "plaintext {} found on disk",
            String::from_utf8_lossy(needle)
        );
    }
}

#[test]
fn scope_count_reports_correctly() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("t.db").to_string_lossy().into_owned();
    run(&["create", &path], "db\ndb\n");

    let (out, _, _) = run(&["scope", "count", &path], "db\n");
    assert_eq!(out.trim(), "0");

    run(&["scope", "create", &path, "a", "--fast"], "db\nsa\nsa\n");
    run(&["scope", "create", &path, "b", "--fast"], "db\nsb\nsb\n");

    let (out, _, _) = run(&["scope", "count", &path], "db\n");
    assert_eq!(out.trim(), "2");
}

#[test]
fn creating_over_an_existing_file_is_refused() {
    let f = Fixture::new();
    let (_, err, ok) = run(&["create", &f.path], "pass\npass\n");
    assert!(!ok, "create clobbered an existing database");
    assert!(err.contains("already exists"));
}

#[test]
fn unsupported_sql_fails_loudly() {
    let f = Fixture::new();
    for statement in [
        "SELECT * FROM items a JOIN items b ON a.id = b.id",
        "SELECT COUNT(*) FROM items",
        "SELECT * FROM nonexistent",
    ] {
        let (_, _, ok) = run(&["exec", &f.path, statement], "pass\n");
        assert!(!ok, "silently accepted: {statement}");
    }
}

/// Regression: `exec <db> -` read all of stdin as the statement, swallowing
/// the passphrase line that the session prompt needed. The documented
/// pipe-a-statement flow did not work at all.
#[test]
fn statement_can_be_read_from_stdin() {
    let f = Fixture::new();
    let (out, err, ok) = run(
        &["exec", &f.path, "-"],
        "pass\nSELECT name FROM items WHERE id = 1\n",
    );
    assert!(ok, "stdin statement failed: {err}");
    assert!(out.contains("Rajesh"), "wrong output: {out}");
}

#[test]
fn order_by_is_rejected_through_the_cli() {
    let f = Fixture::new();
    let (_, _, ok) = run(
        &["exec", &f.path, "SELECT * FROM items ORDER BY name"],
        "pass\n",
    );
    assert!(!ok, "ORDER BY was silently accepted");
}
