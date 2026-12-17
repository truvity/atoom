# How the PostgreSQL driver works

The choices are [record 0029](../../../docs/decisions/0029-the-postgres-store-driver.md); this page is what the code does.

## Tables

One set of tables per store, in a PostgreSQL schema the host names (`--schema`, default `atoom_store`). `store-postgres schema` prints the SQL.

| Table | Holds |
| --- | --- |
| `items` | the items: `key` (text, collation `C`), `version`, `value` (bytea), `expires_at` (milliseconds since the epoch, or null, as `rules::ts_to_ms` of the Rust engines makes it: the nanoseconds rounded down, and a timestamp beyond what 64 bits of milliseconds hold saturates at the bound; a put answers the expiry the row holds), `logged` (written with a log row), `counter` (the counter `Add` keeps beside the value; 0 after a put) |
| `keys` | the idempotency keys of the adds that made a counter: `(key, idem, counter, version, n)`, the counter and the version that add answered and `n`, an identity that orders the keys of an item by age (the index `keys_by_age`): the add that records a key past the newest N (`Options.IdempotencyKeys`, 128 by default, at most 4096; `counter_idempotent_keys`) deletes the oldest of the item in its statement, and no add is refused for the number of keys; deleted with its item (`ON DELETE CASCADE`: a delete, the sweeper), and by a put and by an add over an expired item. A store made before it gains the table when the driver starts (`EnsureSchema`); the schema version is still 1 |
| `entries` | one row per index entry: `(name, value, key)`, deleted with its item |
| `log` | the change log: `seq`, `key`, `version`, `deleted`, `logged_at` (the driver's clock, used only to trim old rows) |
| `meta` | one row: `schema_version` (1), `log_epoch`, `log_head` (the newest sequence given out) and `log_floor` (the highest sequence trimmed) |

The collation `C` orders a key byte by byte, which is the order of the contract. A key range is `key >= prefix AND key < successor`, never `LIKE` with the consumer's bytes. Every value travels as a parameter; only the schema name, checked against `^[a-z_][a-z0-9_]{0,62}$`, is in the SQL text.

`EnsureSchema` makes the tables in one transaction under an advisory lock of the store, so several drivers may start at once, and only when they are absent: tables that are there are checked and left alone. The meta row is inserted once, with a random epoch; a store made again gets another. The head starts at 1, so that a position is never 0.

## Transact

One READ COMMITTED transaction, in two round trips:

1. A transaction-scoped advisory lock for every key the request names (conditions, deletes and puts), sorted, then a read of what the conditions name. A lock is a 64-bit FNV-1a of the schema and the key, so an absent key is locked as well as a present one, and two transactions take their locks in one order and never wait for each other in a circle. Each READ COMMITTED statement reads a snapshot taken when it starts, so the read sees every transaction that held one of these locks before.
2. The conditions are checked on what was read (an item past its expiry is absent); the first that fails aborts the transaction with `aborted/version` and `conditions[i]`. Then the deletes, then the puts:
   - a delete removes the row, and writes a log row when the request asks or the item was written with one (an expired item included); a delete of an absent key logs nothing;
   - a put removes the item's index entries, upserts the row (a row past its expiry continues from its version: `version = version + 1`), inserts the entries, and writes a log row when asked.

A log row takes its sequence from `meta.log_head`, raised in the same statement. The first log row of a transaction locks the meta row until the commit, so transactions that log commit in the order of their sequences: a reader that sees sequence n sees every sequence below it, and the log has no gaps. Transactions that log run one at a time at that point; the others do not touch the meta row.

## Add

One READ COMMITTED transaction, in one round trip: the advisory lock of the key (the one a `Transact` takes, so no `Transact` judges a condition on a version an add then changes), a delete of the index entries and a delete of the idempotency keys of the key when its item is not live, and one statement: `WITH prior AS (the key's row in keys), u AS (INSERT ... ON CONFLICT (key) DO UPDATE ... WHERE (NOT live OR counter <= ceiling - delta) AND NOT EXISTS prior RETURNING counter, version), r AS (INSERT INTO keys the call's key from u), d AS (DELETE the item's keys older than its newest N-1, when u returned a row) SELECT u ... UNION ALL SELECT prior ...` ([record 0044](../../../docs/decisions/0044-an-idempotency-key-on-add-and-count.md)). A call with a key the item holds is a repeat: the upsert does not apply and the row of `prior` is the answer, `replayed: true`. A call with no key reads no `prior` and records nothing. On a live item it adds `delta` and raises the version, keeping the value, the expiry and `logged`; on an absent item it inserts one with an empty value, the counter `delta` and the add's expiry; over an expired row not yet swept it does the same with the version continuing. No row returned is a live item the add would take past its ceiling: `resource_exhausted/ceiling`, nothing written. It is never a read and then a compare-and-set. A put sets `counter = 0`, and an add writes no log row.

## Reads

`Get` and `Query` are one statement each, so one snapshot. `Query` reads the log head and the epoch in the same statement as the page, so the page shows every change up to the head and a tail from it misses nothing the page shows. Both read `pg_is_in_recovery()` too, and a linearizable read on a standby is refused (`unavailable`); the pool reaches the primary, so a read there is linearizable.

## TailLog

The head, the floor and the epoch are read on the primary. A position below the floor, above the head or under another epoch is `failed_precondition/sequence_expired`. The stream sends its headers at once, then polls every 200 ms: the rows after its position, at most 500, with the floor and the epoch in the same statement. A floor above its position (the rows it would read next were trimmed) or another epoch (the store was made again) ends the stream with `sequence_expired`, never a silent skip.

## The sweeper

`RunSweeper` runs `SweepOnce` every `--sweep-interval` (30 s). Each batch of up to 500 expired items is one transaction that holds the store's sweeper lock (`pg_try_advisory_xact_lock`: one driver of a store sweeps at a time, and the others skip that turn) and then the locks of the keys, in the order a `Transact` takes them. Under the locks it checks the expiry again and deletes, with a delete row for each item that was written with a log row. Then it trims the log: the floor rises to the newest sequence logged before now minus `--changelog-retention` (one hour; at most seven days), and every row up to the floor goes. It only frees space: correctness comes from the read-time check of the expiry. An item with no expiry is never swept.

## Durability and the connection

Every session sets `synchronous_commit = on`, whatever the server's default. `CheckSchema` refuses a server with `fsync` off and a standby. A failover keeps acknowledged writes when the cluster has a synchronous standby; that is the host's ([README](../README.md)). The connection settings and the TLS configuration are on the [README](../README.md#connecting).

## Errors

A failure of PostgreSQL is `unavailable` with the reason `engine`; the server's text and SQLSTATE go to the host's logger (`Options.Logger`), never to the caller. See [the item port](../../docs/store-port.md#refusals).
