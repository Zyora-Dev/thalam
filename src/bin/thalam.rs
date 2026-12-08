//! The `thalam` command-line interface.
//!
//! A database nobody can open without writing Rust is a library, not a
//! database. This is the tool for creating a file, running statements
//! against it, and inspecting what is inside — including the scopes, which
//! are the part most worth being able to see.

use std::io::{self, IsTerminal, Read, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use rustyline::error::ReadlineError;
use rustyline::DefaultEditor;
use thalam::{Db, KdfCost, Outcome, Sql, Value};

#[derive(Parser)]
#[command(
    name = "thalam",
    version,
    about = "Embedded SQL database, encrypted by default",
    long_about = "Thalam is a lightweight embedded SQL database where every page is \
                  encrypted with AES-256-GCM and tenants are isolated by key rather \
                  than by permission.\n\n\
                  A database is always opened with a passphrase. There is no \
                  unencrypted mode."
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Create a new database.
    Create {
        /// Path for the database file.
        path: PathBuf,
    },

    /// Run a single SQL statement.
    Exec {
        path: PathBuf,
        /// The statement. Use `-` to read it from stdin.
        statement: String,
        /// Open this scope instead of the root, with its own secret.
        #[arg(long, value_name = "NAME")]
        scope: Option<String>,
    },

    /// Open an interactive SQL shell.
    Shell {
        path: PathBuf,
        #[arg(long, value_name = "NAME")]
        scope: Option<String>,
    },

    /// Show what a database contains, without reading any row.
    Info { path: PathBuf },

    /// List the tables.
    Tables {
        path: PathBuf,
        #[arg(long, value_name = "NAME")]
        scope: Option<String>,
    },

    /// Show a table's columns.
    Schema {
        path: PathBuf,
        table: String,
        #[arg(long, value_name = "NAME")]
        scope: Option<String>,
    },

    /// Manage independently-keyed scopes.
    #[command(subcommand)]
    Scope(ScopeCommand),
}

#[derive(Subcommand)]
enum ScopeCommand {
    /// Create a scope with its own key, wrapped under its own secret.
    ///
    /// The key is random and the only copy is sealed under that secret, so
    /// no other secret in the database can unwrap it.
    Create {
        path: PathBuf,
        name: String,
        /// Use fast, INSECURE key derivation. For testing only.
        #[arg(long)]
        fast: bool,
    },

    /// Change a scope's secret without re-encrypting its data.
    Rotate { path: PathBuf, name: String },

    /// Destroy a scope's key, making its data permanently unreadable.
    Destroy { path: PathBuf, name: String },

    /// Count the independently-keyed scopes.
    Count { path: PathBuf },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("thalam: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> Result<(), Box<dyn std::error::Error>> {
    match cli.command {
        Command::Create { path } => {
            if path.exists() {
                return Err(format!("{} already exists", path.display()).into());
            }
            let passphrase = prompt_new_passphrase()?;
            let (mut db, _salt) = Db::create_with_passphrase(&path, passphrase.as_bytes())?;
            Sql::open_or_create(&mut db)?;
            println!("created {}", path.display());
            println!("\nEncrypted with AES-256-GCM. Without this passphrase the file");
            println!("cannot be read, and there is no recovery path. Store it somewhere.");
            Ok(())
        }

        Command::Exec {
            path,
            statement,
            scope,
        } => {
            // Order matters: the session prompts read from stdin too, so
            // the statement must be read *after* them or it would swallow
            // the passphrase.
            let (mut db, mut sql) = open_session(&path, scope.as_deref())?;
            let statement = if statement == "-" {
                let mut buf = String::new();
                io::stdin().read_to_string(&mut buf)?;
                buf
            } else {
                statement
            };
            for part in split_statements(&statement) {
                let outcome = sql.execute(&mut db, &part)?;
                print_outcome(&outcome);
            }
            db.commit()?;
            db.checkpoint()?;
            Ok(())
        }

        Command::Shell { path, scope } => shell(&path, scope.as_deref()),

        Command::Info { path } => {
            let passphrase = prompt("Passphrase: ")?;
            let db = Db::open_with_passphrase(&path, passphrase.as_bytes())?;
            let bytes = std::fs::metadata(&path)?.len();
            println!("{:<18} {}", "path", path.display());
            println!("{:<18} {} bytes", "size", bytes);
            println!("{:<18} {}", "pages", db.page_count());
            println!("{:<18} {}", "page size", thalam::PAGE_SIZE);
            println!("{:<18} {}", "scopes", db.scope_count()?);
            println!("{:<18} AES-256-GCM, every page", "encryption");
            println!("{:<18} Argon2id", "key derivation");
            Ok(())
        }

        Command::Tables { path, scope } => {
            let (mut db, sql) = open_session(&path, scope.as_deref())?;
            let tables = sql.tables(&mut db)?;
            if tables.is_empty() {
                println!("no tables");
                return Ok(());
            }
            for table in tables {
                let columns: Vec<String> = table.columns.iter().map(|c| c.name.clone()).collect();
                println!("{} ({})", table.name, columns.join(", "));
            }
            Ok(())
        }

        Command::Schema { path, table, scope } => {
            let (mut db, sql) = open_session(&path, scope.as_deref())?;
            let def = sql
                .tables(&mut db)?
                .into_iter()
                .find(|t| t.name.eq_ignore_ascii_case(&table))
                .ok_or_else(|| format!("no such table: {table}"))?;

            println!("{:<20} {:<10} constraints", "column", "type");
            println!("{}", "-".repeat(52));
            for column in &def.columns {
                let mut flags = Vec::new();
                if column.primary_key {
                    flags.push("PRIMARY KEY");
                } else if column.unique {
                    flags.push("UNIQUE");
                }
                if !column.nullable {
                    flags.push("NOT NULL");
                }
                println!(
                    "{:<20} {:<10} {}",
                    column.name,
                    column.data_type.name(),
                    flags.join(", ")
                );
            }
            Ok(())
        }

        Command::Scope(cmd) => scope_command(cmd),
    }
}

fn scope_command(cmd: ScopeCommand) -> Result<(), Box<dyn std::error::Error>> {
    match cmd {
        ScopeCommand::Create { path, name, fast } => {
            let passphrase = prompt("Database passphrase: ")?;
            let mut db = Db::open_with_passphrase(&path, passphrase.as_bytes())?;
            println!("Secret for scope '{name}' — this is the only thing that will");
            println!("unlock it, and nothing else in the database can.");
            let secret = prompt_new_passphrase()?;
            let cost = if fast {
                eprintln!("warning: --fast uses insecure key derivation");
                KdfCost::Fast
            } else {
                KdfCost::Standard
            };
            db.create_scope_with_cost(&name, secret.as_bytes(), cost)?;
            println!("created scope '{name}'");
            Ok(())
        }

        ScopeCommand::Rotate { path, name } => {
            let passphrase = prompt("Database passphrase: ")?;
            let mut db = Db::open_with_passphrase(&path, passphrase.as_bytes())?;
            let old = prompt(&format!("Current secret for '{name}': "))?;
            let new = prompt_new_passphrase()?;
            db.rotate_scope_secret(&name, old.as_bytes(), new.as_bytes())?;
            println!("rotated '{name}' — no data was re-encrypted");
            Ok(())
        }

        ScopeCommand::Destroy { path, name } => {
            let passphrase = prompt("Database passphrase: ")?;
            let mut db = Db::open_with_passphrase(&path, passphrase.as_bytes())?;
            eprintln!("This deletes the only copy of scope '{name}'s key.");
            eprintln!("Its data becomes permanently unreadable, including to you.");
            let confirm = prompt("Type the scope name to confirm: ")?;
            if confirm.trim() != name {
                return Err("not confirmed".into());
            }
            if db.destroy_scope_key(&name)? {
                println!("destroyed '{name}'");
            } else {
                println!("no such scope: {name}");
            }
            Ok(())
        }

        ScopeCommand::Count { path } => {
            let passphrase = prompt("Passphrase: ")?;
            let db = Db::open_with_passphrase(&path, passphrase.as_bytes())?;
            println!("{}", db.scope_count()?);
            Ok(())
        }
    }
}

/// Open a database and its SQL session, in a scope when one is named.
fn open_session(
    path: &PathBuf,
    scope: Option<&str>,
) -> Result<(Db, Sql), Box<dyn std::error::Error>> {
    let passphrase = prompt("Passphrase: ")?;
    let db = Db::open_with_passphrase(path, passphrase.as_bytes())?;

    let mut db = match scope {
        Some(name) => {
            let secret = prompt(&format!("Secret for scope '{name}': "))?;
            db.open_scope(name, secret.as_bytes())?
        }
        None => db,
    };
    let sql = Sql::open_or_create(&mut db)?;
    Ok((db, sql))
}

fn shell(path: &PathBuf, scope: Option<&str>) -> Result<(), Box<dyn std::error::Error>> {
    let (mut db, mut sql) = open_session(path, scope)?;

    println!(
        "thalam {} — encrypted embedded SQL",
        env!("CARGO_PKG_VERSION")
    );
    println!("Type .help for commands, .quit to exit.\n");

    let mut editor = DefaultEditor::new()?;
    let prompt_text = match scope {
        Some(name) => format!("{name}> "),
        None => "thalam> ".to_string(),
    };

    loop {
        match editor.readline(&prompt_text) {
            Ok(line) => {
                let line = line.trim();
                if line.is_empty() {
                    continue;
                }
                let _ = editor.add_history_entry(line);

                if let Some(rest) = line.strip_prefix('.') {
                    match rest.split_whitespace().next().unwrap_or("") {
                        "quit" | "exit" | "q" => break,
                        "help" | "h" => print_shell_help(),
                        "tables" => match sql.tables(&mut db) {
                            Ok(tables) if tables.is_empty() => println!("no tables"),
                            Ok(tables) => {
                                for t in tables {
                                    println!("{}", t.name);
                                }
                            }
                            Err(e) => eprintln!("error: {e}"),
                        },
                        "schema" => {
                            let want = rest.split_whitespace().nth(1);
                            match sql.tables(&mut db) {
                                Ok(tables) => {
                                    for t in tables {
                                        if want.is_some_and(|w| !t.name.eq_ignore_ascii_case(w)) {
                                            continue;
                                        }
                                        println!("{}:", t.name);
                                        for c in &t.columns {
                                            println!(
                                                "  {:<18} {}{}",
                                                c.name,
                                                c.data_type.name(),
                                                if c.primary_key { "  PRIMARY KEY" } else { "" }
                                            );
                                        }
                                    }
                                }
                                Err(e) => eprintln!("error: {e}"),
                            }
                        }
                        "commit" => match db.commit().and_then(|_| db.checkpoint()) {
                            Ok(()) => println!("committed"),
                            Err(e) => eprintln!("error: {e}"),
                        },
                        other => eprintln!("unknown command: .{other} (try .help)"),
                    }
                    continue;
                }

                match sql.execute(&mut db, line) {
                    Ok(outcome) => print_outcome(&outcome),
                    Err(e) => eprintln!("error: {e}"),
                }
            }
            // Ctrl-C abandons the line; Ctrl-D ends the session.
            Err(ReadlineError::Interrupted) => continue,
            Err(ReadlineError::Eof) => break,
            Err(e) => return Err(e.into()),
        }
    }

    // Uncommitted work would be silently discarded otherwise.
    db.commit()?;
    db.checkpoint()?;
    println!("committed and closed");
    Ok(())
}

fn print_shell_help() {
    println!("  .tables           list tables");
    println!("  .schema [table]   show columns");
    println!("  .commit           commit and checkpoint now");
    println!("  .quit             commit and exit");
    println!();
    println!("Anything else is run as SQL. Work is committed when you exit.");
}

fn print_outcome(outcome: &Outcome) {
    match outcome {
        Outcome::Rows { columns, rows } => {
            if rows.is_empty() {
                println!("(0 rows)");
                return;
            }
            // Width each column to its widest cell, so output lines up.
            let mut widths: Vec<usize> = columns.iter().map(|c| c.len()).collect();
            let rendered: Vec<Vec<String>> = rows
                .iter()
                .map(|row| row.iter().map(render).collect())
                .collect();
            for row in &rendered {
                for (i, cell) in row.iter().enumerate() {
                    if i < widths.len() {
                        widths[i] = widths[i].max(cell.chars().count());
                    }
                }
            }

            let header: Vec<String> = columns
                .iter()
                .enumerate()
                .map(|(i, c)| format!("{:width$}", c, width = widths[i]))
                .collect();
            println!("{}", header.join("  "));
            println!(
                "{}",
                widths
                    .iter()
                    .map(|w| "-".repeat(*w))
                    .collect::<Vec<_>>()
                    .join("  ")
            );

            for row in &rendered {
                let cells: Vec<String> = row
                    .iter()
                    .enumerate()
                    .map(|(i, c)| {
                        format!("{:width$}", c, width = widths.get(i).copied().unwrap_or(0))
                    })
                    .collect();
                println!("{}", cells.join("  "));
            }
            println!(
                "({} row{})",
                rows.len(),
                if rows.len() == 1 { "" } else { "s" }
            );
        }
        Outcome::Affected(n) => println!("{n} row{} affected", if *n == 1 { "" } else { "s" }),
        Outcome::Done => println!("ok"),
    }
}

fn render(v: &Value) -> String {
    match v {
        Value::Null => "NULL".into(),
        Value::Blob(b) => format!("<{} bytes>", b.len()),
        other => other.to_string(),
    }
}

/// Split a script into statements on semicolons, respecting quotes.
///
/// A semicolon inside a string literal does not end a statement, and
/// splitting naively would corrupt data containing one.
fn split_statements(script: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut in_single = false;
    let mut in_double = false;

    for ch in script.chars() {
        match ch {
            '\'' if !in_double => {
                in_single = !in_single;
                current.push(ch);
            }
            '"' if !in_single => {
                in_double = !in_double;
                current.push(ch);
            }
            ';' if !in_single && !in_double => {
                if !current.trim().is_empty() {
                    out.push(current.trim().to_string());
                }
                current.clear();
            }
            _ => current.push(ch),
        }
    }
    if !current.trim().is_empty() {
        out.push(current.trim().to_string());
    }
    out
}

fn prompt(message: &str) -> Result<String, Box<dyn std::error::Error>> {
    // When input is piped, read it rather than prompting into a void.
    if !io::stdin().is_terminal() {
        let mut line = String::new();
        io::stdin().read_line(&mut line)?;
        return Ok(line.trim_end_matches(['\n', '\r']).to_string());
    }
    eprint!("{message}");
    io::stderr().flush()?;
    let mut line = String::new();
    io::stdin().read_line(&mut line)?;
    Ok(line.trim_end_matches(['\n', '\r']).to_string())
}

fn prompt_new_passphrase() -> Result<String, Box<dyn std::error::Error>> {
    let first = prompt("Passphrase: ")?;
    if first.is_empty() {
        return Err("passphrase cannot be empty".into());
    }
    if !io::stdin().is_terminal() {
        return Ok(first);
    }
    let again = prompt("Confirm: ")?;
    if first != again {
        return Err("passphrases did not match".into());
    }
    Ok(first)
}
