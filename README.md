# Thalam

[![crates.io](https://img.shields.io/crates/v/thalam.svg)](https://crates.io/crates/thalam)
[![docs.rs](https://docs.rs/thalam/badge.svg)](https://docs.rs/thalam)
[![license](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

**An embedded SQL database that is encrypted by default, with tenants
isolated by key rather than by permission.**

*thalam* (தளம் / तल) — **base**. The layer everything else sits on.

```sh
thalam create app.db
thalam exec app.db "CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT NOT NULL)"
thalam exec app.db "INSERT INTO users (name) VALUES ('Priya')"
thalam exec app.db "SELECT * FROM users"
```

```rust
let (mut db, _salt) = Db::create_with_passphrase("app.db", b"a passphrase")?;
let mut sql = Sql::open_or_create(&mut db)?;

sql.execute(&mut db, "INSERT INTO users (name) VALUES ('Priya')")?;
db.commit()?;
```

---

## Install

```sh
cargo add thalam                      # library
cargo install thalam                  # the `thalam` CLI
```

## Status: 0.1.0. Do not store data you cannot lose.

Every layer works and is tested. Nothing here has been audited, and no
database earns trust until it has not lost anyone's data for years. Thalam
has not had those years.

**The on-disk format is not stable before 1.0.** A database written by 0.1
is not guaranteed to open under 0.2, and there is no migration path yet.
See [CHANGELOG.md](CHANGELOG.md).

| | |
|---|---|
| Pager — encrypted 4 KiB pages, page cache, free list | done |
| WAL — crash recovery, coalesced writes | done |
| Scopes — per-tenant keys, cryptographic isolation | done |
| Independent keys — no master opens everything | done |
| B+tree — splits, merges, range and prefix scans | done |
| SQL — CREATE / INSERT / SELECT / UPDATE / DELETE | done |
| CLI — `create`, `exec`, `shell`, `info`, scopes | done |
| Vectors — `VECTOR(n)`, filtered nearest-neighbour search | done |
| JOINs, aggregates, GROUP BY | not implemented |
| HNSW index — implemented and measured, not in the query path | see below |

**330 tests**, clippy clean under `-D warnings`, fuzzed with libFuzzer and
AddressSanitizer, differentially tested against SQLite.

## Why

Every embedded database makes you choose. SQLite is excellent and
ubiquitous, but stores your data in the clear unless you add SQLCipher.
Postgres has no transparent encryption in core at all. Both have one key for
the whole file, so a multi-tenant application either trusts its own query
filters or runs a file per tenant.

Thalam's bet is that **encrypted should be the default rather than the
upgrade**, and that tenant isolation should be enforced by cryptography
rather than by a `WHERE` clause the application has to get right every time.

## Documentation

| | |
|---|---|
| [docs/CLI.md](docs/CLI.md) | Every command, with examples |
| [docs/SQL.md](docs/SQL.md) | Supported SQL, and what is rejected |
| [docs/API.md](docs/API.md) | Using Thalam from Rust |
| [docs/SECURITY.md](docs/SECURITY.md) | Threat model, and its limits |
| [fuzz/README.md](fuzz/README.md) | Fuzzing targets and results |

## Vector search

```sql
CREATE TABLE docs (
    id        INTEGER PRIMARY KEY,
    category  TEXT NOT NULL,
    embedding VECTOR(1536)
);

SELECT title FROM docs
WHERE category = 'engineering'
ORDER BY embedding <-> '[0.1, -0.2, …]'
LIMIT 10;
```

`<->` is L2, `<=>` cosine, `<#>` inner product — the same operators
pgvector uses.

**The `WHERE` clause narrows candidates before ranking.** Rank first and
filter afterwards and `LIMIT 10` returns however many of the global nearest
happen to match, often far fewer than ten. That is the failure mode this
feature exists to avoid, and
[`filtering_happens_before_ranking`](tests/vectors.rs) is the test for it.

Embeddings are encrypted like everything else — an embedding is derived
from its source text and leaks a great deal about it. A 1536-dimension
vector is 6 KiB, larger than a page, so vectors live on overflow page
chains, sealed individually.

Combined with scopes, a tenant's vector search cannot reach another
tenant's embeddings: the pages are ciphertext under a key that session
never held.

### Cost, and why there is no index in the query path

A bounded query reads each row's vector without materialising the rest of
the row, scores it, and fetches whole rows only for the winners:

| Rows | Read rows | `LIMIT 10` | Full sort |
|---|---|---|---|
| 1,000 | 0.21 ms | 0.22 ms | 0.23 ms |
| 5,000 | 0.57 ms | 0.71 ms | 0.88 ms |
| 20,000 | 2.43 ms | 3.02 ms | 4.37 ms |
| 50,000 | 40.72 ms | 41.28 ms | 47.41 ms |

Nearest-neighbour search costs about what reading the rows costs.

An HNSW graph **is** implemented, in `thalam::hnsw`, with recall measured
against brute force: 1.000 on uniform data, 0.917 on clustered, 1.000 for
filtered search at 5% selectivity. It is deliberately not used by the query
planner, because measuring showed it solving the wrong problem — the graph
search took 0.157 ms where reading the candidate vectors took 1.82 ms.
Fixing the read was worth 147× on an unbounded sort; the graph was worth
nothing on top of it.

Building the graph costs 6.2 seconds at 20,000 rows, so using it would mean
persisting it across queries — a format change worth making when distance
computation becomes the bottleneck. It is not yet.

Run `cargo run --example vectors` to see the feature,
`cargo run --release --example hnsw_speed` to reproduce the table.

## Concurrency

One writer at a time, enforced rather than documented. Opening a database
takes an advisory lock on a `<database>-lock` sidecar, held for the life of
the handle and released when the process exits — including when it crashes,
because the operating system owns it.

```
$ thalam exec app.db "SELECT * FROM users"
thalam: database app.db is open in another process or handle.
Thalam allows one writer at a time; close the other one first.
```

Without this, two processes would both write to one file and corrupt it
with no error at all. A missing feature is a limitation; silent corruption
is a bug.

Scoped handles share their parent's lock, so a tenant session opened from
an existing handle is not refused by it.

The lock is **advisory**: it stops two programs that both use Thalam, which
is the realistic accident. It does not stop something deliberately writing
to the file behind your back — nothing short of filesystem permissions
does.

Concurrent *readers* are not implemented yet. The WAL design supports
SQLite's model of one writer alongside many readers, and that is the next
piece of concurrency work.

## Multi-tenancy

```sh
thalam scope create app.db acme      # random key, wrapped under acme's secret
thalam exec app.db --scope acme "SELECT * FROM deals"
```

```rust
db.create_scope("acme", b"acme's own secret")?;
let mut acme = db.open_scope("acme", b"acme's own secret")?;
```

A handle for one scope **cannot decrypt** another's pages. Not "is not
permitted to" — the key is absent. Scope keys are randomly generated and
wrapped under each tenant's own secret, so there is no master key that
opens everything: one leaked credential exposes one tenant.

```rust
db.rotate_scope_secret("acme", b"old", b"new")?;  // no data re-encrypted
db.destroy_scope_key("departed_customer")?;       // erasure in constant time
```

Each scope has its own catalog, so two tenants can hold tables of the same
name. A database with no scopes behaves as though the feature did not exist.

## Performance

Against SQLite and SQLCipher on the same workloads
(`cargo bench`, aarch64-apple-darwin):

| Workload | Thalam | SQLite | SQLCipher |
|---|---|---|---|
| Full scan, 10k rows | 931 µs | 378 µs | 378 µs |
| Point lookup | 463 µs | 124 µs | 125 µs |
| Index lookup | 518 µs | 138 µs | 147 µs |
| Insert 1k rows | 16.8 ms | 1.18 ms | 1.32 ms |

**2.5–3.8× of SQLite on reads**, 14× on inserts. Starting point was 65–99×
slower; three measured fixes closed most of it — a page cache, coalescing
WAL writes at commit, and reading tree nodes without decoding them.

Encryption is not what costs: SQLite and SQLCipher are within 1% of each
other on every workload above, because hardware AES is effectively free.

Known remaining gaps: no prepared statements (every statement re-parses),
and the write path still decodes and re-encodes a full node per insert.

## Testing

```sh
cargo test                                    # 330 tests
cargo clippy --all-targets -- -D warnings
cargo +nightly fuzz run node_decode -- -max_total_time=60
cargo bench
```

Four kinds, because they find different things.

**Hand-written tests** encode what the author believed should happen. They
are the only ones that check intent, and the only ones that share the
implementation's blind spots.

**Property tests** check the B+tree against `BTreeMap` across randomly
generated operation sequences. A disagreement is unambiguous — the tree is
wrong, with no argument about intended behaviour.

**Differential tests** run the same SQL against Thalam and SQLite and
compare the rows. This is the only honest way to check SQL *semantics*: a
hand-written test asserts what its author believed `WHERE age > 30` should
return, and the author wrote the implementation too.

**Fuzzing** runs libFuzzer with AddressSanitizer against every place bytes
from outside become structure inside. Last run: ~7.3 million executions
across six targets, zero crashes. That is minutes of fuzzing, not the days a
real campaign needs.

### What this found

Bugs caught by the techniques above rather than by tests written against the
implementation's own assumptions:

- **`i64::MIN` was corrupted by parsing.** `-9223372036854775808` came back
  as `-9223372036854776000`: the digits alone overflow `i64`, so the literal
  parser fell through to `f64`. *(differential)*
- **`NOT` over a NULL comparison was wrong.** Thalam returned 85 rows where
  SQLite returned 66, because comparisons against NULL collapsed to false
  and negating false gave true. SQL requires three-valued logic. *(differential)*
- **Interior nodes dropped a subtree.** With *n* keys a node has *n+1*
  children; the encoder wrote one per key. *(unit test)*
- **JOINs were silently ignored.** A `JOIN` parses as one `FROM` item
  carrying a join list, so a `from.len() == 1` check accepted it and
  returned the left table's rows. *(unit test)*
- **`ORDER BY` was silently ignored.** It parses into the enclosing query
  rather than the `SELECT`, so rows came back in primary key order as though
  the clause had been applied. *(found by running the documented commands)*

## Building

```sh
cargo build --release               # binary at target/release/thalam
cargo build --no-default-features   # library only, no CLI
```

Rust 1.75 or later. The CLI is behind the default `cli` feature.
Benchmarks are not part of the published crate; see
[benches/README.md](benches/README.md) to run them from a checkout.

## Limits

| | |
|---|---|
| Page size | 4 KiB, fixed |
| Maximum database | 64 GiB (2²⁴ pages — see [docs/SECURITY.md](docs/SECURITY.md)) |
| Maximum key | 512 bytes |
| Maximum inline value | 4,032 bytes |
| Scopes per database | 43 |
| Concurrency | single writer, enforced by an advisory file lock |

## License

Apache-2.0
