# Thalam

**A lightweight embedded SQL database, encrypted by default.**

*thalam* (தளம் / तल) — **base**. The layer everything else sits on.

---

## Status: early. Do not store data you cannot lose.

The pager, write-ahead log and crash recovery are implemented and tested.
The B-tree and SQL layers are not written yet. A database earns trust by not
losing data over years, not by claiming it in a README, and Thalam has not
had those years.

| Layer | State |
|---|---|
| Pager — encrypted 4 KiB pages, free list | ✅ done |
| WAL — encrypted records, torn-tail recovery | ✅ done |
| Crash recovery + commit/rollback/checkpoint | ✅ done |
| Scopes — per-tenant keys, cryptographic isolation | ✅ done |
| Independent scope keys — no master opens everything | ✅ done |
| B+tree — ordered keys, splits, range and prefix scans | ✅ done |
| SQL — CREATE / INSERT / SELECT / UPDATE / DELETE | ✅ done |
| Node rebalancing on delete | ✅ done |
| JOINs, aggregates, GROUP BY | ⬜ |
| Vector index (`VECTOR(n)` + HNSW) | ⬜ addon, opt-in |

**266 tests**, clippy clean under `-D warnings`, fuzzed with libFuzzer and
AddressSanitizer, and differentially tested against SQLite.

## Why

Every embedded database makes you choose. SQLite is excellent and ubiquitous
but stores your data in the clear unless you add SQLCipher. Postgres has no
transparent encryption in core at all. The vector stores are a second system
to run alongside your first one.

Thalam's bet is that **encrypted should be the default, not the upgrade** —
and that an app's relational data and its embeddings belong in one file, one
transaction, one engine.

## Design

- **Encrypted by default.** No constructor opens a database without a key.
  No code path writes a page body in the clear.
- **Single file.** No server, no daemon, no configuration.
- **4 KiB pages**, matching the OS page size.
- **Derived nonces, never random.** `(page_id, write_counter)`, so a nonce
  cannot repeat under one key — including across a crash, because the counter
  is durable alongside the data it protects.
- **Authenticated headers.** The plaintext page header is passed to AES-GCM
  as associated data, so a page cannot be moved, replayed, or edited without
  the tag failing.
- **No unsafe code.** `#![forbid(unsafe_code)]`. The entire class of bug
  behind most browser and database CVEs cannot occur here.
- **Extensible page types.** Discriminants ≥ 64 belong to extensions — which
  is how the vector index will store pages the core never needs to parse.

## Usage

```rust
use thalam::{Db, PageType};

// Encrypted from the first byte. There is no unencrypted constructor.
let (mut db, _salt) = Db::create_with_passphrase("app.db", b"a passphrase")?;

let page = db.alloc_page()?;
db.write_page(page, PageType::BTreeLeaf, b"hello thalam")?;
db.commit()?;        // durable here — the log is synced
db.checkpoint()?;    // fold the log into the data file

let (kind, data) = db.read_page(page)?;
assert_eq!(data, b"hello thalam");
```

Reopening replays the log automatically if the last run crashed:

```rust
let mut db = Db::open_with_passphrase("app.db", b"a passphrase")?;
// committed work is already visible
```

Keys come from a passphrase (Argon2id, salt stored in the file header),
from raw bytes, or from an environment variable holding 64 hex characters.

## SQL

```rust
let mut sql = Sql::create(&mut db)?;

sql.execute(&mut db, "CREATE TABLE employees (
    id     INTEGER PRIMARY KEY,
    name   TEXT NOT NULL,
    email  TEXT UNIQUE,
    salary INTEGER
)")?;

sql.execute(&mut db, "INSERT INTO employees (name, email, salary)
                      VALUES ('Priya Sharma', 'priya@acme.in', 1450000)")?;

let out = sql.execute(&mut db, "SELECT name, salary FROM employees
                                WHERE salary > 1000000")?;
```

Run `cargo run --example sql` for a working session across two tenants.

**How a statement reaches storage:**

| SQL | Storage operation |
|---|---|
| `CREATE TABLE` | one catalog write under `schema:` |
| `INSERT` | one row write, plus one per indexed column |
| `WHERE pk = …` | point lookup |
| `WHERE unique_col = …` | index lookup, then row fetch |
| `WHERE other = …` | prefix scan over the table, then filter |
| `UPDATE` / `DELETE` | the matching plan, then writes |

The planner makes exactly one decision — key lookup, index, or scan — and
everything else is a filter applied to the result. No statistics, no cost
model: with one index per unique column the predicate determines the choice.

Supported: `CREATE TABLE`, `DROP TABLE`, `INSERT`, `SELECT` with
`WHERE`/`LIMIT`/aliases, `UPDATE`, `DELETE`, `AND`/`OR`/`NOT`,
`IS NULL`, comparison operators, `NOT NULL`, `PRIMARY KEY`, `UNIQUE`,
integer autoincrement.

**Not supported, and rejected with an error rather than ignored:** JOINs,
`GROUP BY`, aggregates, subqueries, `ORDER BY`, `ALTER TABLE`. A database
that silently returns wrong answers for a feature it does not have is worse
than one that refuses.

`NULL` follows SQL's three-valued logic: a comparison against NULL is
*unknown*, not false, and `NOT unknown` stays unknown. Only a definite true
selects a row. Use `IS NULL` to test for NULL — `= NULL` is unknown for
every row, in Thalam as in standard SQL.

### Bugs differential testing found

Both on the first run, and neither would have been caught by a test written
against the implementation's own assumptions:

- **`i64::MIN` was corrupted by parsing.** `-9223372036854775808` came back
  as `-9223372036854776000`. The digits alone overflow `i64`, so the literal
  parser fell through to `f64` and lost precision.
- **`NOT` over a NULL comparison was wrong.** Comparisons against NULL
  collapsed to false, so `NOT (score > 50)` matched rows where score was
  NULL. Thalam returned 85 rows where SQLite returned 66. Fixed by
  implementing three-valued logic properly.

## How data is stored

One encrypted B+tree holds everything. Tables, collections and indexes are
key prefixes in a single ordered key space — the same design SQLite and
Postgres use:

```
Key                             Value
──────────────────────────────────────────────────────
schema:users                    column definitions
users:0001                      (1, 'Rajesh', 'rajesh@…')
users:0002                      (2, 'Priya',  'priya@…')
orders:0001                     (1, user=2, 4999)
idx:users.email:priya@…         users:0002        ← secondary index
docs:a1                         {"kind":"note"}   ← schemaless
```

So `SELECT * FROM users` is a prefix scan, and
`WHERE email = '…'` is an index lookup followed by a row fetch. A table and
a collection differ only in how the value bytes are interpreted — which is
how SQL and document storage share one engine instead of needing two.

```rust
let mut tree = BTree::create(&mut db)?;
tree.insert(&mut db, b"users:0001", b"(1, 'Rajesh')")?;

tree.get(&mut db, b"users:0001")?;              // point lookup
tree.range(&mut db, b"users:0001", b"users:0100")?;  // ordered range
tree.prefix(&mut db, b"users:")?;               // whole "table"
```

Run `cargo run --example tables` to see it.

Values live only in leaves, and leaves are chained, so a range scan walks
sideways instead of re-descending. Every node is a page, so every node is
sealed, logged and recovered by the layers below — the tree holds no
cryptography of its own.

Deleting merges under-full nodes with a sibling, or borrows one entry when
merging would overflow, so pages return to the free list rather than
draining and staying allocated. Measured on a 5,000-row tree:

| State | Leaves | Depth |
|---|---|---|
| 5,000 rows | 2,499 | 2 |
| after deleting 50% | 1,250 | 2 |
| after deleting 90% | 250 | 1 |
| after deleting 99% | 17 | 1 |
| after deleting 100% | 1 | 0 |

## Scopes: access control without an admin

Thalam has no users, roles or `GRANT`. It has one concept — a **scope**,
which is a key:

```rust
let tenant = db.scope("tenant_a")?;   // sees only tenant_a's pages
```

That handle **cannot** decrypt another scope's pages. Not *is not permitted
to* — cannot. The boundary is AES-256-GCM, not an `if`.

Why this instead of permissions: in an embedded database the application
process holds the file and the key, so a permission flag is a byte an
attacker edits or a branch they skip. It guards against mistakes, not
against anyone who has the file. A missing key guards against both.

```rust
// Multi-tenant SaaS — isolation that survives SQL injection in one tenant
let a = db.scope("acme")?;
let b = db.scope("globex")?;

// Erasure in constant time
db.destroy_scope("departed_customer")?;

// Read-only handle
let viewer = db.scope_read_only("acme")?;
```

Scope keys are **derived, never stored** —
`HKDF-SHA256(master_key, file_salt, "thalam-scope-v1" || name)`. A stolen
file reveals no list of tenants; the names are nowhere in it. Nothing is
written when a scope is created, and a database with no scopes behaves
exactly as if this feature did not exist.

### Two kinds of scope

**Derived scopes** (`db.scope("name")`) take their key from the database
key. Convenient — nothing to store, nothing to remember — but that one key
opens every derived scope, so a leaked database key exposes all of them.

**Independent scopes** (`db.create_scope("name", secret)`) get a *randomly
generated* key, stored only wrapped under that scope's own secret:

```rust
db.create_scope("acme", b"acme's own secret")?;
db.create_scope("globex", b"globex's own secret")?;

let mut acme = db.open_scope("acme", b"acme's own secret")?;
```

There is no master key here. `DEK_globex` is not computable from acme's
secret, from acme's key, or from the database key — it is random, and the
only copy is sealed under globex's secret. **A compromised credential
exposes one tenant and nothing else.**

```rust
// Rotate a secret without re-encrypting a single page: only the
// 88-byte keyring entry is rewritten.
db.rotate_scope_secret("acme", b"old", b"new")?;

// Erasure: delete the wrapped key and the data is unreadable to
// everyone, including someone who still knows the secret.
db.destroy_scope_key("departed_customer")?;
```

This is envelope encryption — the pattern AWS, Azure and WorkOS use with a
KMS — implemented inside the engine, so one embedded file can hold many
independently-keyed tenants. SQLCipher and SQLite3 Multiple Ciphers encrypt
a whole file under one key; the alternative today is a file per tenant.

### What a scope does and does not guarantee

| | Enforced by |
|---|---|
| Scope A cannot read scope B's pages | **cryptography** — hard |
| One leaked secret exposes one scope | **cryptography** — independent scopes only |
| Scope names are absent from the file | **cryptography** — hard |
| Destroyed scope is unreadable | **cryptography**, with caveats below |
| Read-only cannot write | **API check** — soft |

Being precise, because a security property weaker than it sounds is worse
than one that is absent:

- **Read-only is not cryptographic.** Reading and writing need the same key —
  AES-GCM has no decrypt-only mode — so a read-only handle holds a key that
  *could* write if the check were bypassed. It guards against mistakes, not
  against an attacker editing your binary.
- **Destruction forgets a key; it does not erase bytes.** `destroy_scope`
  makes the data unreadable through that handle. The ciphertext stays on
  disk until those pages are reused, and anyone who still holds the derived
  key — or who kept the file and can re-derive from the master key and the
  name — can still read it. For regulatory erasure, follow it with a
  checkpoint and compaction.
- **A live process holding a key in use.** While a tenant's data is being
  read, its key is in memory. An attacker inside that process has it.
  Independent keys bound the blast radius to one scope; they cannot create
  isolation where the data must be plaintext to be used. The database
  deliberately does **not** try to detect attackers by access pattern —
  inside an embedded engine there is no caller identity to profile, and a
  heuristic that reacts is something an attacker can trigger on purpose.
- **Pages still leak metadata.** Page count, sizes, scope ids and write
  frequency are visible without any key. A scope id is a salted hash, so it
  does not reveal the name, but it does reveal that two pages belong
  together.

## Durability

The write-ahead rule, enforced by [`Db`]:

1. A write goes to the log first, and stays only there.
2. `commit` appends a commit record and syncs the log. **The transaction is
   durable at exactly this point** — the data file has not been touched.
3. `checkpoint` applies logged pages to the data file, syncs it, and only
   then resets the log.

Crash between 2 and 3 and the next `open` replays the log. Crash during 1 and
nothing was promised, so nothing is replayed.

The WAL is encrypted on the same terms as the data file — a plaintext log
would leak everything the pager protects. WAL records use a separate nonce
domain, so a page nonce and a log nonce can never collide under one key.

## Page layout

```
offset  size  field
     0     4  page_id          u32 le
     4     1  page_type        u8
     5     3  reserved
     8     8  write_counter    u64 le   -- nonce input
    16    12  nonce            derived
    28     4  body_len         u32 le
    32     4  header_crc       u32 le   -- CRC32 over bytes 0..32
    36    12  reserved
    48  4048  sealed body      ciphertext || 16-byte GCM tag
```

Usable payload: **4032 bytes** per page.

The header is plaintext because the pager must read `page_id` and
`write_counter` to derive the nonce *before* it can decrypt anything. It is
not unprotected — it is bound to the body as associated data.

## Threat model

What this protects against:

- **A stolen file.** Without the key it is ciphertext. Argon2id makes an
  offline passphrase attack expensive.
- **Tampering.** Any edit to a body or header fails GCM authentication.
- **Page substitution and replay.** `page_id` and `write_counter` are bound
  into the tag, so a valid page cannot be moved elsewhere or rolled back.

What it does **not** protect against — stated plainly, because vague security
claims are worse than none:

- **A compromised host while the database is open.** The key is in memory.
- **Metadata.** File size, page count, page types and write frequency are all
  visible without the key. Access patterns leak.
- **The forthcoming vector index.** An HNSW graph over encrypted vectors
  reveals distance relationships between them. That is an open research
  problem; it will be documented, not quietly claimed away.
- **Key management.** Thalam does not decide where your key lives.
- **Read-only scopes, against a determined attacker.** See the scopes
  section — that check is in the API, not the mathematics.

No external security audit has been done. Until one has, treat the
cryptographic design as unreviewed.

## Testing

```
cargo test                                    # 247 tests
cargo clippy --all-targets -- -D warnings
cargo +nightly fuzz run node_decode -- -max_total_time=60
```

Three kinds, because they find different things:

**Hand-written tests** encode what the author believed should happen. They
are the only ones that can check intent, and the only ones that share the
implementation's blind spots.

**Property tests** (`tests/properties.rs`) check the B-tree against
`BTreeMap` across randomly generated operation sequences. If the two ever
disagree the tree is wrong, with no argument about which behaviour was
intended. They also assert that decoders never panic on arbitrary bytes and
that integer key encoding preserves numeric order.

**Fuzzing** (`fuzz/`) runs libFuzzer with AddressSanitizer against every
place bytes from outside become structure inside: the node decoder, the
zero-copy reader, row and catalog decoding, arbitrary SQL, and a tampered
database file. See [fuzz/README.md](fuzz/README.md).

**Differential tests** (`tests/differential.rs`) run the same SQL against
Thalam and SQLite and compare the rows. This is the only way to check SQL
*semantics* honestly: a hand-written test asserts what its author believed
`WHERE age > 30` should return, and the author wrote the implementation
too. It found two real bugs on its first run — see below.

Last run: ~7.3 million executions across six targets, zero crashes. That is
minutes of fuzzing, not the days a real campaign needs — it establishes
that the obvious failures are absent, not that none exist.

The tests that matter most are the ones covering silent, unrecoverable
failures rather than loud ones:

- `crash_at_every_offset_preserves_committed_data` — truncates the log at
  **every byte offset** and asserts committed data survives, uncommitted data
  never resurfaces, and the log stays appendable
- `plaintext_never_reaches_disk` / `neither_file_contains_plaintext` — write a
  known secret, then grep the raw bytes of both files for it
- `nonce_never_repeats_across_writes` — reads nonces back off disk across 500
  writes and asserts uniqueness
- `page_and_wal_nonce_spaces_are_disjoint` — the two ciphertext streams cannot
  collide under one key
- `freed_page_reuse_does_not_reset_nonce`, `reset_does_not_rewind_lsn` — page
  and log counters never restart, which would reuse a nonce
- `repeated_crash_and_recovery_is_stable` — six crash/recover cycles without
  a checkpoint
- `a_scope_cannot_read_another_scopes_pages`,
  `tenants_are_mutually_isolated` — one tenant's key against every other
  tenant's pages
- `scope_names_are_not_written_to_disk` — greps the raw file for a tenant
  name
- `deep_tree_from_large_values` — forces a multi-level tree and checks every
  invariant with `BTree::verify`
- `structure_is_valid_after_every_delete` — re-verifies the whole tree after
  each of 600 deletions, since a merge touches three nodes at once and an
  error in any of them loses a subtree silently
- `interleaved_inserts_and_deletes` — 3,000 pseudo-random operations checked
  against a reference set
- `tree_survives_crash_and_recovery` — 1,500 keys committed, never
  checkpointed, then recovered
- `a_compromised_secret_exposes_only_its_own_scope` — every secret tried
  against every scope, asserting only the diagonal opens
- `the_database_key_alone_cannot_open_a_scope` — no backdoor via the file key
- `identical_secrets_still_produce_independent_scopes` — two tenants sharing
  a passphrase stay isolated
- `joins_are_rejected_not_silently_ignored` — a regression test for a bug
  where a JOIN parsed as one FROM item and returned the left table's rows
- `sql_respects_scope_isolation` — SQL inherits tenant isolation from the
  handle it runs on
- `page_swap_is_detected`, `tampered_header_is_detected`

## License

Apache-2.0
