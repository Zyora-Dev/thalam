# Thalam

**A lightweight embedded SQL database, encrypted by default.**

*thalam* (தளம் / तल) — **base**. The layer everything else sits on.

---

## Status: early. Do not store data you cannot lose.

The pager is implemented and tested. The WAL, B-tree, transactions and SQL
are not written yet. A database earns trust by not losing data over years,
not by claiming it in a README, and Thalam has not had those years.

| Layer | State |
|---|---|
| Pager — encrypted 4 KiB pages, free list | ✅ done, 36 tests |
| WAL + crash recovery | ⬜ next |
| B-tree | ⬜ |
| Transactions | ⬜ |
| SQL (parse → plan → execute) | ⬜ |
| Vector index (`VECTOR(n)` + HNSW) | ⬜ addon, opt-in |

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
use thalam::{Key, PageType, Pager, random_salt};

let salt = random_salt();
let key = Key::derive(b"a passphrase", &salt)?;

let mut db = Pager::create("app.db", &key, salt)?;
let page = db.alloc_page()?;
db.write_page(page, PageType::BTreeLeaf, b"hello thalam")?;
db.sync()?;

let (kind, data) = db.read_page(page)?;
assert_eq!(data, b"hello thalam");
```

Keys come from a passphrase (Argon2id, salt stored in the file header),
from raw bytes, or from an environment variable holding 64 hex characters.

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

No external security audit has been done. Until one has, treat the
cryptographic design as unreviewed.

## Testing

```
cargo test     # 36 tests
cargo clippy --all-targets -- -D warnings
```

The tests that matter most are the ones covering silent, unrecoverable
failures rather than loud ones:

- `plaintext_never_reaches_disk` — writes a known secret, then greps the raw
  file for it
- `nonce_never_repeats_across_writes` — reads nonces back off disk across 500
  writes and asserts uniqueness
- `freed_page_reuse_does_not_reset_nonce` — a recycled page continues its
  counter rather than restarting
- `page_swap_is_detected`, `tampered_header_is_detected`

## License

Apache-2.0
