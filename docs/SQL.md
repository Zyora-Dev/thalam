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

Column types are **enforced**, unlike SQLite's dynamic typing. Inserting
text into an `INTEGER` column is an error rather than a stored string.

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
- `ORDER BY`, `DISTINCT`, `OFFSET` — rows come back in primary key order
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
order as though the clause had been applied.

Both now error, and both have regression tests.

## Storage layout

One encrypted B+tree holds everything, separated by key prefix:

```
schema:users                 column definitions
users:0001                   (1, 'Priya', 'priya@example.in')
idx:users.email:priya@…      users:0001
```

So `SELECT * FROM users` is a prefix scan, and a lookup on a unique column
is an index read followed by a row read.
