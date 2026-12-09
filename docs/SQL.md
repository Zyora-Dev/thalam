# SQL supported by Thalam

Thalam implements a useful subset of SQL, not all of it. Anything listed as
unsupported is **rejected with an error**, never approximated — a database
that silently returns wrong answers is worse than one that refuses.

## Statements

### CREATE TABLE

```sql
CREATE TABLE users (
    id    INTEGER PRIMARY KEY,
    name  TEXT NOT NULL,
    email TEXT UNIQUE,
    score INTEGER,
    ratio REAL,
    flag  BOOLEAN,
    data  BLOB
);
```

`IF NOT EXISTS` is supported. One `PRIMARY KEY` per table.

| Declared type | Accepts |
|---|---|
| `INTEGER`, `INT`, `BIGINT`, `SMALLINT` | `i64` |
| `REAL`, `DOUBLE`, `FLOAT`, `DECIMAL` | `f64`, and integers widen into it |
| `TEXT`, `VARCHAR`, `CHAR` | UTF-8 strings |
| `BLOB`, `BYTEA`, `BINARY` | arbitrary bytes |
| `BOOLEAN`, `BOOL` | `true` / `false` |
| `VECTOR(n)` | an `n`-dimension `f32` embedding |

Column types are **enforced**, unlike SQLite's dynamic typing. Inserting
text into an `INTEGER` column is an error rather than a stored string.

### Vectors

```sql
CREATE TABLE docs (
    id        INTEGER PRIMARY KEY,
    title     TEXT NOT NULL,
    category  TEXT NOT NULL,
    embedding VECTOR(1536)
);

INSERT INTO docs (title, embedding) VALUES ('a doc', '[0.1, -0.2, ...]');

SELECT title FROM docs
WHERE category = 'engineering'
ORDER BY embedding <-> '[0.1, -0.2, ...]'
LIMIT 10;
```

Vectors are written as a bracketed list in a string literal, because no
array syntax parses in a portable SQL dialect.

| Operator | Metric |
|---|---|
| `<->` | L2 (squared Euclidean) |
| `<=>` | cosine |
| `<#>` | negative inner product |

All three order nearest-first.

**The `WHERE` clause is applied before ranking.** That is the whole point:
rank first and filter afterwards, and `LIMIT 10` returns however many of
the global nearest happen to match — often far fewer than ten. Thalam
narrows the candidate set first, so ten matching rows come back.

Dimension is part of the column's type. A vector of the wrong length is
rejected at insert rather than producing a meaningless distance later, and
a query vector of the wrong length is rejected too.

Rows whose vector is `NULL` are excluded from a ranked result: a row with no
embedding has no distance, and ranking it would be inventing one.

A vector cannot be a `PRIMARY KEY` or carry a B-tree index — there is no
total order on vectors, which is why they are searched by distance.

**A bounded query reads vectors, not whole rows.**

`ORDER BY ... LIMIT k` reads each row's vector without materialising the
rest of the row, scores it, and fetches whole rows only for the k winners.
Measured on 32-dimension vectors:

| Rows | Read rows | `LIMIT 10` | Full sort |
|---|---|---|---|
| 1,000 | 0.21 ms | 0.22 ms | 0.23 ms |
| 5,000 | 0.57 ms | 0.71 ms | 0.88 ms |
| 20,000 | 2.43 ms | 3.02 ms | 4.37 ms |
| 50,000 | 40.72 ms | 41.28 ms | 47.41 ms |

A nearest-neighbour query costs about what reading the rows costs, so
distance computation is not the bottleneck and an approximate index would
not help. One is implemented in `thalam::hnsw` with measured recall, and is
deliberately not wired into the query path — see the note in `src/sql.rs`.

`cargo run --release --example hnsw_speed` reproduces the table.

A `WHERE` clause costs nothing extra: the predicate is evaluated against
values the scan already decoded, before the embedding is read, so a
rejected row never pays for its vector. Filtered and unfiltered queries
measure the same.

What a predicate does **not** yet do is reduce the number of rows scanned.
A filtered vector query reads every row in the table and discards the
non-matching ones, where a plain `SELECT ... WHERE` would use an index.
Making the vector path use the planner is the next improvement; until then
a selective filter saves the vector reads but not the row reads.

### INSERT

```sql
INSERT INTO users (name, email) VALUES ('Priya', 'priya@example.in');
INSERT INTO users (id, name) VALUES (1, 'A'), (2, 'B'), (3, 'C');
```

An omitted `INTEGER PRIMARY KEY` is filled from a per-table counter.

Uniqueness is checked before anything is written, so a rejected row leaves
no partial state behind.

### SELECT

```sql
SELECT * FROM users;
SELECT name, score FROM users;
SELECT name AS full_name FROM users;
SELECT * FROM users WHERE score > 50;
SELECT * FROM users LIMIT 10;
```

### UPDATE and DELETE

```sql
UPDATE users SET score = 99 WHERE id = 5;
DELETE FROM users WHERE score < 10;
DELETE FROM users;
```

Updating a `PRIMARY KEY` is refused — delete and re-insert instead, since
the key *is* the row's address. Indexes on other columns are maintained
automatically.

### DROP TABLE

```sql
DROP TABLE users;
```

Removes rows, index entries and the catalog entry.

## WHERE clauses

Operators: `=`, `!=`, `<`, `<=`, `>`, `>=`, `AND`, `OR`, `NOT`,
`IS NULL`, `IS NOT NULL`, and parentheses.

```sql
WHERE score > 20 AND score < 60
WHERE name = 'Priya' OR id = 1
WHERE NOT (score > 50)
WHERE email IS NULL
```

### NULL follows three-valued logic

A comparison against `NULL` is **unknown**, not false, and `NOT unknown`
stays unknown. Only a definite true selects a row:

```sql
-- Neither of these matches a row whose score is NULL.
WHERE score > 50
WHERE NOT (score > 50)

-- This is how you find them.
WHERE score IS NULL
```

This matches standard SQL and SQLite. It was verified by running the same
queries against both engines and comparing the rows.

## How a query reaches storage

| Predicate | Plan |
|---|---|
| `WHERE pk = …` | point lookup |
| `WHERE unique_col = …` | index lookup, then row fetch |
| anything else | prefix scan over the table, then filter |

The planner makes one decision and applies the predicate as a filter
regardless. There are no statistics and no cost model: with one index per
unique column, the predicate determines the plan.

## Not supported

Each of these is an error, not a silent approximation:

- `JOIN` of any kind
- `GROUP BY`, `HAVING`, aggregates (`COUNT`, `SUM`, `AVG`, …)
- Subqueries
- `ORDER BY` on anything but vector distance, `DISTINCT`, `OFFSET` — rows
  otherwise come back in primary key order
- `ALTER TABLE`
- Transactions spanning statements (`BEGIN` / `COMMIT`); durability is
  controlled by the caller through `Db::commit`
- Views, triggers, foreign keys, `CHECK` constraints
- `LIKE`, `IN`, `BETWEEN`, `CASE`

Two of these are worth calling out, because both were accepted silently
before a test caught them:

A `JOIN` parses as a single `FROM` item carrying a join list, so an engine
checking only "is there one table?" accepts it and returns the left table's
rows.

`ORDER BY` parses into the enclosing query rather than the `SELECT`, so a
check on the `SELECT` alone misses it — and rows come back in primary key
order as though the clause had been applied. It is now accepted only for
vector distance and rejected otherwise.

Both have regression tests.

## Storage layout

One encrypted B+tree holds everything, separated by key prefix:

```
schema:users                 column definitions
users:0001                   (1, 'Priya', 'priya@example.in')
idx:users.email:priya@…      users:0001
```

So `SELECT * FROM users` is a prefix scan, and a lookup on a unique column
is an index read followed by a row read.
