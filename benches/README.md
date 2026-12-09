# Benchmarks

Not part of the published crate: they depend on SQLCipher, which builds
OpenSSL from source, and nobody running `cargo install thalam` should pay
for that.

To run them from a checkout, add this to `Cargo.toml`:

```toml
[[bench]]
name = "engines"
harness = false
```

then:

```sh
cargo bench
```

## What is measured

Thalam against **SQLite** and **SQLCipher** on identical workloads: inserts,
point lookups, index lookups, full and filtered scans, and vector search.
Plain SQLite is included alongside SQLCipher to show what encryption itself
costs — on hardware AES the two are within 1% of each other, so none of
Thalam's gap is the encryption.

The vector benchmarks compare `VECTOR(n)` against storing embeddings as
BLOBs and scoring them in application code, which is what people do without
an extension. SQLite has no vector type, so there is no apples-to-apples
comparison to make; this is the honest alternative.

`hnsw_graph` measures the HNSW index against brute force over the same
vectors in memory, neither touching storage. It shows why the graph is not
in the query path: it wins there, and the win is swamped by the cost of
reading the vectors.

## Results

See the tables in [../README.md](../README.md), which this reproduces.
