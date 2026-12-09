# Using Thalam from Rust

```toml
[dependencies]
thalam = "0.1"
```

## Opening a database

```rust
use thalam::{Db, Sql};

// Create. The salt is stored in the file header, so reopening needs
// only the passphrase.
let (mut db, _salt) = Db::create_with_passphrase("app.db", b"a passphrase")?;

// Reopen. Replays the write-ahead log if the last run crashed.
let mut db = Db::open_with_passphrase("app.db", b"a passphrase")?;
```

For a key you manage yourself — from a KMS, a keychain, an environment
variable:

```rust
use thalam::Key;

let key = Key::from_env("THALAM_KEY")?;   // 64 hex characters
let mut db = Db::open("app.db", &key)?;
```

Deriving a key from a passphrase takes tens of milliseconds by design:
Argon2id is memory-hard, which is what makes a stolen file expensive to
attack offline.

## SQL

```rust
let mut sql = Sql::open_or_create(&mut db)?;

sql.execute(&mut db, "CREATE TABLE users (
    id    INTEGER PRIMARY KEY,
    name  TEXT NOT NULL,
    email TEXT UNIQUE
)")?;

sql.execute(&mut db, "INSERT INTO users (name, email)
                      VALUES ('Priya', 'priya@example.in')")?;

let out = sql.execute(&mut db, "SELECT name FROM users WHERE id = 1")?;
for row in out.rows() {
    println!("{}", row[0]);
}

db.commit()?;       // durable here
db.checkpoint()?;   // fold the log into the data file
```

`Sql::open_or_create` records the catalog's root page in the file header, so
a database can be reopened knowing only its path and passphrase.

### Outcomes

```rust
use thalam::Outcome;

match sql.execute(&mut db, statement)? {
    Outcome::Rows { columns, rows } => { /* a query */ }
    Outcome::Affected(n)            => { /* INSERT, UPDATE, DELETE */ }
    Outcome::Done                   => { /* CREATE TABLE, DROP TABLE */ }
}
```

### Values

```rust
use thalam::Value;

match &row[0] {
    Value::Integer(i) => println!("{i}"),
    Value::Text(s)    => println!("{s}"),
    Value::Real(f)    => println!("{f}"),
    Value::Blob(b)    => println!("{} bytes", b.len()),
    Value::Boolean(b) => println!("{b}"),
    Value::Null       => println!("NULL"),
}
```

## Durability

```rust
db.commit()?;       // the log is synced; the transaction is durable HERE
db.checkpoint()?;   // pages are written to the data file, then the log resets
db.rollback()?;     // discard everything since the last commit
```

The write-ahead rule:

1. A write goes to the log first and stays only there.
2. `commit` appends a commit record and syncs the log. **The transaction is
   durable at exactly this point** — the data file has not been touched.
3. `checkpoint` applies logged pages to the data file, syncs it, and only
   then resets the log.

Crash between 2 and 3 and the next `open` replays the log. Crash during 1
and nothing was promised, so nothing is replayed.

Several statements between `commit` calls are atomic together.

## Multi-tenancy

```rust
// A random key for this scope, wrapped under its own secret. No other
// secret in the database can unwrap it.
db.create_scope("acme", b"acme's own secret")?;

let mut acme = db.open_scope("acme", b"acme's own secret")?;
let mut sql = Sql::open_or_create(&mut acme)?;
sql.execute(&mut acme, "CREATE TABLE deals (id INTEGER PRIMARY KEY)")?;
acme.commit()?;
```

Each scope has its own catalog, so tenants can hold tables of the same name.
A handle for one scope **cannot decrypt** another's pages — not "is not
permitted to": the key is absent.

```rust
// Change a secret without re-encrypting a single page.
db.rotate_scope_secret("acme", b"old secret", b"new secret")?;

// Delete the only copy of the key. The data becomes unreadable to
// everyone, including someone who still knows the secret.
db.destroy_scope_key("acme")?;

// Read-only handle. See the caveat in docs/SECURITY.md: this is an API
// check, not a cryptographic one.
let viewer = db.open_scope_read_only("acme", b"acme's own secret")?;
```

A database with no scopes behaves as though this feature did not exist.

## Key–value access

Below SQL, the B+tree is usable directly:

```rust
use thalam::BTree;

let mut tree = BTree::create(&mut db)?;
tree.insert(&mut db, b"users:0001", b"row bytes")?;

tree.get(&mut db, b"users:0001")?;                      // point lookup
tree.range(&mut db, b"users:0001", b"users:0100")?;     // ordered range
tree.prefix(&mut db, b"users:")?;                       // whole "table"
tree.remove(&mut db, b"users:0001")?;

tree.verify(&mut db)?;   // check structural invariants
```

Keys are compared as byte strings, so encode integers big-endian if you need
numeric ordering. `thalam::Value::encode_key` does this correctly, including
the sign-bit flip that makes negative numbers sort first.

## Concurrency

A `Db` handle holds an exclusive advisory lock on its file. A second handle
— in this process or another — is refused:

```rust
let first = Db::open("app.db", &key)?;
match Db::open("app.db", &key) {
    Err(Error::Locked { .. }) => { /* expected */ }
    _ => unreachable!(),
}
```

The lock releases when the handle drops, so reopening after a clean close
works, and a crashed process does not leave a database stuck — the
operating system releases its locks.

Handles from [`Db::scope`] and [`Db::open_scope`] share the lock they were
opened from rather than taking their own.

Concurrent readers are not supported. `Db` is neither `Send` nor `Sync`.

## Errors

```rust
use thalam::Error;

match sql.execute(&mut db, statement) {
    Err(Error::Sql(message))        => { /* invalid or unsupported SQL */ }
    Err(Error::Decrypt(page))       => { /* wrong key, or a tampered page */ }
    Err(Error::ScopeLocked(_))      => { /* no key for that scope */ }
    Err(Error::WrongScopeSecret(_)) => { /* bad secret for a scope */ }
    Err(other)                      => { /* io, corruption, limits */ }
    Ok(outcome)                     => { /* ... */ }
}
```

`Error::Decrypt` deliberately does not distinguish a wrong key from a
tampered page: telling an attacker which occurred is a free oracle.

## Limits

| | |
|---|---|
| Page size | 4 KiB, fixed |
| Maximum database | 64 GiB (2²⁴ pages — see the nonce design) |
| Maximum key | 512 bytes |
| Maximum value inline | 4,032 bytes |
| Scopes per database | 43 |
| Concurrency | single writer, enforced by an advisory file lock |

## Example programs

```sh
cargo run --example sql       # SQL across two isolated tenants
cargo run --example tables    # how tables map onto the B+tree
cargo run --example reclaim   # page reclamation as rows are deleted
```
