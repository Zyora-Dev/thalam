# Fuzzing Thalam

Coverage-guided fuzzing with libFuzzer and AddressSanitizer. Requires a
nightly toolchain:

```sh
rustup toolchain install nightly
cargo install cargo-fuzz
cargo +nightly fuzz run node_decode -- -max_total_time=60
```

## Targets

Each one attacks a place where bytes from outside become structure inside.

| Target | What it attacks |
|---|---|
| `node_decode` | B-tree node decoding from arbitrary bytes |
| `node_ref` | The zero-copy reader, which does its own bounds arithmetic |
| `row_decode` | Self-describing row fields and their length prefixes |
| `catalog_decode` | Table definitions: column counts and name lengths |
| `sql_parse` | Arbitrary SQL, parsed *and executed* |
| `page_decode` | A tampered database file opened with the correct key |

## What a target asserts

Mostly nothing. Rejecting malformed input is correct behaviour; the bug
being hunted is a panic, a hang, or memory unsafety, which ASan and
libFuzzer detect without the target saying anything.

Two targets do assert:

- `row_decode` checks that anything which decodes re-encodes to the same
  field count, so the encode and decode paths cannot disagree about the
  format.
- `page_decode` checks that a tampered page returns either an error or
  exactly the bytes that were written. Returning *different* plaintext
  would mean AES-GCM authentication had been bypassed, which is the single
  worst outcome in this codebase.

## Why fuzz decoders behind authentication

Pages are authenticated before the node decoder sees them, so malformed
input should be unreachable. That is the reason to fuzz it, not a reason
not to: the decoder is the last thing between a bug somewhere else — a key
confusion, a format change, a torn write that somehow verifies — and a
panic inside someone's application process. `#![forbid(unsafe_code)]`
turns memory corruption into a panic; fuzzing is how the panics get found
before a user does.

## Results

Last full run, on aarch64-apple-darwin:

| Target | Executions | Crashes |
|---|---|---|
| `node_decode` | 1,919,771 | 0 |
| `node_ref` | 1,926,806 | 0 |
| `row_decode` | 1,543,977 | 0 |
| `catalog_decode` | 1,843,297 | 0 |
| `sql_parse` | 36,182 | 0 |
| `page_decode` | 15,265 | 0 |

The last two are slower by design: each execution builds a database on
disk, so they measure the engine rather than a parser.

This is a short run — minutes, not the days a real campaign needs. It
establishes that the obvious failures are absent, not that none exist.
