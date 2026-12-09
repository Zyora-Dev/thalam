# Changelog

Thalam follows [semantic versioning](https://semver.org). Before 1.0 the
**on-disk format may change between minor versions**, and there is no
migration path: a database written by 0.1 is not guaranteed to open under
0.2. Do not store data you cannot recreate.

## 0.2.0 — 2026-12-09

### Fixed

- **Two processes could corrupt a database with no error.** Opening a
  database now takes an exclusive advisory lock on a `<database>-lock`
  sidecar, held for the life of the handle and released when the process
  exits, including on a crash. A second open — in this process or another —
  fails with [`Error::Locked`] naming the file.

  This is the reason for the version bump: code that held two handles on
  one file used to work by accident and now returns an error. It was
  corrupting data.

### Changed

- Scoped handles from `Db::scope` and `Db::open_scope` share the lock they
  were opened from, rather than taking their own.
- The lock error does not include the OS message. "Resource temporarily
  unavailable" explains nothing to someone trying to understand why a
  command failed; the reason stays in the error struct for diagnostics.

### Notes

- The on-disk format is unchanged from 0.1.0. The lock file is a sidecar
  and carries no data; deleting it while no handle is open is harmless.
- Concurrent readers are still not implemented. The WAL supports SQLite's
  model of one writer alongside many readers, which is the next piece of
  concurrency work.

## 0.1.0 — 2026-12-09

First release. Every layer is implemented and tested; none has been
audited or run in production.

### Storage

- 4 KiB pages, single file, no server
- Every page body sealed with AES-256-GCM; no code path writes one in the
  clear
- Nonces derived from `(domain, page_id, write_counter)`, never random, so
  they cannot repeat under one key even across a crash
- Page headers bound as GCM associated data, defeating page substitution,
  replay and header edits
- Write-ahead log with crash recovery, encrypted on the same terms
- Log records coalesced at commit: 2× write amplification, down from 223×
- Page cache of decrypted pages, dropped when a scope is locked
- Overflow page chains for values larger than a leaf can hold

### Multi-tenancy

- Scopes: per-tenant keys enforcing isolation cryptographically rather
  than by permission check
- Independent scope keys, randomly generated and wrapped under each
  tenant's own secret, so no single secret opens the database
- `rotate_scope_secret` rewrites one 92-byte keyring entry without
  re-encrypting data
- `destroy_scope_key` deletes the only copy of a key: erasure in constant
  time, with the limits documented rather than claimed away
- Each scope has its own catalog, so tenants may hold tables of the same
  name

### SQL

- `CREATE TABLE`, `DROP TABLE`, `INSERT`, `SELECT`, `UPDATE`, `DELETE`
- `WHERE` with comparison operators, `AND`/`OR`/`NOT`, `IS NULL`
- Three-valued logic for `NULL`, matching standard SQL
- `NOT NULL`, `PRIMARY KEY`, `UNIQUE`, integer autoincrement
- Secondary indexes on unique columns, maintained on update and delete
- B+tree with node splitting, and merging on delete so pages are reclaimed

### Vectors

- `VECTOR(n)` as a column type, with dimension enforced at insert
- L2 (`<->`), cosine (`<=>`) and inner product (`<#>`) distance operators,
  matching pgvector's spelling
- Nearest-neighbour search where the `WHERE` clause narrows candidates
  **before** ranking, so `LIMIT k` returns k matching rows
- Bounded queries read each row's vector without materialising the rest of
  the row
- An HNSW index exists in `thalam::hnsw` with measured recall, and is
  deliberately not in the query path: measurement showed reading the
  vectors dominating the search by an order of magnitude

### Tooling

- `thalam` CLI: `create`, `exec`, `shell`, `info`, `tables`, `schema`, and
  scope management
- Passphrases read from stdin, never argv

### Testing

- 332 tests: unit, integration, property-based against `BTreeMap`, and
  differential against SQLite
- Fuzzed with libFuzzer and AddressSanitizer across six targets
- `#![forbid(unsafe_code)]`

### Known limitations

- **The on-disk format is not stable.** See the note above.
- No external security audit.
- No JOINs, aggregates, `GROUP BY`, subqueries or `ORDER BY` except by
  vector distance. All are rejected with an error, never approximated.
- No prepared statements; every statement is re-parsed.
- Single writer, now enforced across processes by an advisory lock.
  Concurrent readers are not implemented.
- A filtered vector query scans every row rather than using an index to
  narrow candidates first.
- Maximum database size 64 GiB, maximum 43 scopes.
