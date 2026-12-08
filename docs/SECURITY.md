# Security model

**Thalam has not been audited.** The cryptographic design described here is
unreviewed by anyone outside the project. Treat it accordingly.

## What is encrypted

Every page body, with AES-256-GCM. There is no constructor that opens a
database without a key and no code path that writes a page body in the
clear. The write-ahead log is encrypted on the same terms — a plaintext log
would leak everything the data file protects.

Table names, column names and index keys are inside encrypted pages, so a
stolen file does not reveal the schema either.

## Keys

```
database passphrase
  └── Argon2id ──► database key ──► root pages, WAL

scope "acme"
  └── random key ──► wrapped under acme's own secret ──► acme's pages
```

The database key comes from a passphrase via **Argon2id**, with a salt in
the file header. The salt is plaintext by necessity: it is what lets the
passphrase re-derive the key.

Scope keys are **randomly generated**, never derived from the database key.
The only copy is wrapped under that scope's own secret, so compromising one
tenant's credential exposes that tenant and nothing else. There is no master
key that opens everything.

A scope's wrapped key is bound to its scope id as associated data, so an
entry cannot be moved into another scope's slot.

## Nonces

GCM is broken by nonce reuse, so nonces here are never random. They are
derived:

```
nonce[0]     = domain        (1 = page, 2 = WAL record)
nonce[1..4]  = id            (u24: page id)
nonce[4..12] = counter       (u64: write counter, or WAL LSN)
```

The counter is durable alongside the data it protects, so it cannot repeat
across a crash. A page returned to the free list keeps its counter rather
than restarting. When a counter would wrap, the write is refused.

The leading domain byte keeps page nonces and log nonces disjoint by
construction: they are two ciphertext streams under one key, and without
separation page 5 at counter 9 would collide with WAL record 9.

Page ids truncate to 24 bits, capping a database at 64 GiB, so the counter
keeps a full 8 bytes. That is a deliberate trade — exceeding the page cap
is a loud, checked error, while exhausting a counter would be silent.

## Integrity

Page headers are plaintext, because the pager must read the page id and
counter to derive the nonce before it can decrypt anything. They are not
unprotected: the header is passed to GCM as associated data, so it cannot be
altered, and a page cannot be moved to a different id or rolled back to an
older version without the tag failing.

## Threat model

### Protected against

| | How |
|---|---|
| A stolen file | Ciphertext without the key; Argon2id makes offline attack expensive |
| Tampering | Any edit to a body or header fails GCM authentication |
| Page substitution, replay | Page id and counter are bound into the tag |
| One tenant reading another | Separate keys; the bytes cannot be decrypted, not merely refused |
| One leaked tenant credential | Exposes that tenant only — scope keys are independent |
| Memory-safety exploits | `#![forbid(unsafe_code)]`; fuzzed under AddressSanitizer |

### Not protected against

Stated plainly, because a security property weaker than it sounds is worse
than one that is absent.

**A compromised host while the database is open.** Keys are in memory, and
the page cache holds decrypted plaintext. An attacker inside that process
has everything the process can read. Independent scope keys bound the blast
radius to the scopes currently unlocked; they cannot create isolation where
data must be plaintext to be used.

**Metadata.** File size, page count, page types, scope ids and write
frequency are all visible without any key. A scope id is a salted hash, so
it does not reveal the scope's name, but it does reveal that two pages
belong together. Access patterns leak.

**Read-only scopes, against a determined attacker.** Reading and writing
need the same key — AES-GCM has no decrypt-only mode — so a read-only
handle holds a key that *could* write if the API check were bypassed. It
guards against mistakes, not against someone editing your binary.

**Erasure, in the strict sense.** `destroy_scope_key` deletes the only copy
of a key, making that scope's data undecryptable. The ciphertext remains on
disk until those pages are reused. Where regulation requires the bytes to be
gone, follow it with a checkpoint and a compaction. Anyone who copied the
file and its keyring beforehand is unaffected.

**Vector index structure, once one exists.** Brute-force search touches
only sealed pages and leaks nothing beyond the access patterns already
noted. An HNSW graph would be different: the graph itself encodes which
vectors are near which, so building one over encrypted embeddings would
leak distance relationships even though the vectors stay ciphertext. That
is an open research problem, and it will be documented when the index
lands rather than claimed away.

**Key management.** Thalam does not decide where your key lives. Reading it
from an environment variable, a file, or a KMS is your choice, and the usual
hazards apply.

**Side channels.** No constant-time guarantees beyond what the underlying
AES implementation provides. Timing and cache behaviour have not been
analysed.

## Why there is no intrusion detection

Thalam deliberately does not try to identify attackers by access pattern.

Inside an embedded database there is no caller identity to profile: the
application process *is* the database, so an attacker running in it issues
the same calls through the same API as legitimate code. There is nothing to
distinguish.

Worse, a system that reacts to a heuristic gives an attacker a trigger. If
"too many failures" locked or destroyed data, anyone able to cause failures
could destroy data deliberately.

The design answer is structural: make the data unreadable without the right
key, so there is nothing to detect.

## Testing

- 313 tests, including property tests against `BTreeMap` and differential
  tests against SQLite
- Fuzzed with libFuzzer and AddressSanitizer: ~7.3 million executions
  across six targets, zero crashes. One target corrupts a real database file
  and asserts that a tampered page returns an error or exactly the bytes
  written — returning *different* plaintext would mean authentication had
  been bypassed
- `#![forbid(unsafe_code)]`

This is minutes of fuzzing, not a campaign, and tests are not an audit.

## Reporting a vulnerability

Open an issue for anything already public. For something not yet public,
contact the maintainers privately first.
