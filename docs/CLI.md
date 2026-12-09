# The `thalam` command

Every command opens an encrypted file, so every command asks for a
passphrase. There is no unencrypted mode and no recovery path: lose the
passphrase and the data is gone.

Passphrases are read from stdin, which makes the tool scriptable:

```sh
echo "my passphrase" | thalam exec app.db "SELECT * FROM users"
```

## Install

```sh
cargo install thalam          # once published
cargo build --release         # from source; binary at target/release/thalam
```

## Commands

### `create` — make a new database

```sh
thalam create app.db
```

Prompts for a passphrase twice. Refuses to overwrite an existing file,
because overwriting an encrypted database destroys it irrecoverably.

### `exec` — run SQL

```sh
thalam exec app.db "SELECT * FROM users"
thalam exec app.db "INSERT INTO users (name) VALUES ('Priya')"
thalam exec app.db --scope acme "SELECT * FROM deals"
thalam exec app.db -            # read the statement from stdin
```

Several statements separated by semicolons run in order, in one
transaction. A semicolon inside a string literal does not split them.

Work is committed and checkpointed when the command finishes. A failed
statement aborts before the commit, so nothing partial is written.

### `shell` — interactive session

```sh
thalam shell app.db
thalam shell app.db --scope acme
```

```
thalam> SELECT name FROM users WHERE id = 1;
name
----
Priya
(1 row)

thalam> .quit
committed and closed
```

| Shell command | Effect |
|---|---|
| `.tables` | list tables |
| `.schema [table]` | show columns |
| `.commit` | commit and checkpoint now |
| `.help` | list these |
| `.quit` | commit and exit |

Ctrl-C abandons the current line; Ctrl-D ends the session. Either way the
session commits before closing — unsaved work is not silently discarded.

### `info` — what the file contains

```sh
thalam info app.db
```

```
path               app.db
size               8192 bytes
pages              2
page size          4096
scopes             2
encryption         AES-256-GCM, every page
key derivation     Argon2id
```

Reports structure only. It reads no rows and prints no data.

### `tables` and `schema`

```sh
thalam tables app.db
thalam schema app.db users
```

```
column               type       constraints
----------------------------------------------------
id                   INTEGER    PRIMARY KEY, NOT NULL
name                 TEXT       NOT NULL
email                TEXT       UNIQUE
```

Both accept `--scope` to inspect a tenant's catalog instead of the root's.

## Scopes

A scope is a tenant with its own randomly generated key, wrapped under its
own secret. **No other secret in the database can unwrap it** — not another
tenant's, and not the database passphrase.

```sh
thalam scope create app.db acme      # prompts for the database passphrase,
                                     # then a new secret for this scope
thalam scope count app.db
thalam scope rotate app.db acme      # change the secret; no data is re-encrypted
thalam scope destroy app.db acme     # delete the key; data becomes unreadable
```

Each scope has its own catalog, so two tenants can hold tables of the same
name without colliding:

```sh
thalam exec app.db --scope acme   "CREATE TABLE deals (id INTEGER PRIMARY KEY, client TEXT NOT NULL)"
thalam exec app.db --scope globex "CREATE TABLE deals (id INTEGER PRIMARY KEY, client TEXT NOT NULL)"
```

`--fast` on `scope create` uses weak key derivation. It exists so test
suites finish; never use it for real data.

### What `destroy` means

It deletes the only copy of that scope's key. The ciphertext stays on disk
and is never decryptable again — including by someone who still knows the
secret, and including by you.

Two honest limits: the bytes remain until those pages are reused, so where
regulation demands actual erasure, follow this with a compaction; and
anyone who copied the file and its keyring beforehand is unaffected.

## One at a time

Every command holds an exclusive lock for as long as it runs. A second
command on the same database is refused rather than allowed to corrupt it:

```
thalam: database app.db is open in another process or handle.
Thalam allows one writer at a time; close the other one first.
```

This matters most with `shell`, which holds the database for the whole
session. Exit the shell before running other commands against that file.

## Exit codes

`0` on success, `1` on any error, with the message on stderr prefixed
`thalam:`. Suitable for `set -e`.

## Scripting

```sh
#!/bin/sh
set -e
PASS="$(cat /run/secrets/db-pass)"

echo "$PASS" | thalam exec app.db "
  CREATE TABLE IF NOT EXISTS events (
    id   INTEGER PRIMARY KEY,
    kind TEXT NOT NULL,
    at   INTEGER
  )"

echo "$PASS" | thalam exec app.db \
  "INSERT INTO events (kind, at) VALUES ('deploy', $(date +%s))"
```

Passing a passphrase on the command line would put it in your shell history
and in `ps` output, which is why the tool reads stdin instead.
