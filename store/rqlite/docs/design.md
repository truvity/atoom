# How the rqlite driver works

## Tables

One set of tables per namespace, `durable` or `temp` (the two ports of a consumer that keeps long-lived and short-lived items apart; they share one rqlite and never see each other):

| Table | Holds |
| --- | --- |
| `<ns>_keys` | the idempotency keys of the adds that made a counter: `key` (the item), `idem`, and the `counter` and `version` that add answered; the primary key is `(key, idem)`, and the rows of an item are kept in the order they were made, the newest 128 |
| `<ns>_items` | the items: `key` (text), `version`, `value` (blob), `expires_at` (milliseconds since the epoch, or null), `logged` (written with a log row), `counter` (the counter `Add` keeps beside the value; 0 after a put) |
| `<ns>_index` | one row per index entry: `(name, value, key)` |
| `<ns>_log` | the change log: `seq` (autoincrement), `key`, `version`, `deleted`, `logged_at` (the driver's clock, used only to trim old rows) |
| `<ns>_meta` | `schema_version` and `log_epoch` |
| `<ns>_guard` | always empty: a failed condition inserts a null into it, which fails the transaction and tells which statement failed |

The schema is made idempotently (`ensure_schema`, which `serve` runs), so three nodes may run it at once. The version of the schema this build speaks (2) is checked at start; another version is refused with the instruction to recreate the data of the store; the driver migrates nothing, and how a host recreates its data is the host's. One exception adds and moves nothing: an items table made before the counter gains the column `counter` (`ALTER TABLE ... ADD COLUMN counter INTEGER NOT NULL DEFAULT 0`, every row 0) when `serve` runs the schema; a node that finds the column there takes SQLite's "duplicate column name" as done, and `check` refuses a table without it with "run serve once". The schema version stays 2. The log's epoch is drawn once, when the log is created, and the statements that take it are conditional, so a second run keeps the epoch it finds.

## Statements

Every statement is in [`sql.rs`](../src/sql.rs), one function per shape, so that what runs is readable in one place and testable without a database. The rules that hold for all of them:

- **No `ATTACH`, no trigger, no default that is not deterministic.** rqlite replicates the statement text, and a replica that evaluated `now` itself would disagree with the leader. Every timestamp is a parameter, and the consumer chooses it.
- **Bytes travel as hex text** (`unhex(?)`, `hex(x)`), keys as text. A blob comes back from rqlite's query API as base64 text that cannot be told from a string; hex can.
- **A key range is `key >= prefix AND key < successor`**, never `LIKE` with user bytes.
- **A conditional update is a conditional statement** that checks the version and the number of rows changed. Writes go through the Raft log.

## Add

`Add` is one request with six statements, so one transaction and one Raft entry:

1. A delete of the index entries of the key when the item is not live (absent or past its expiry); a live item keeps them.
2. A delete of the idempotency keys of the key under the same condition ([record 0044](../../../docs/decisions/0044-an-idempotency-key-on-add-and-count.md)).
3. A guard that fails (`SQLITE_CONSTRAINT_NOTNULL`) when the item is live and its counter is above `ceiling - delta`, unless the item already holds the call's idempotency key: the refusal `resource_exhausted/ceiling`, and the transaction writes nothing.
4. An upsert with `RETURNING counter, version`: on a live item it adds `delta` and raises the version, keeping the value, the expiry and `logged`; otherwise it makes the item with an empty value, the counter `delta` and the add's expiry, the version continuing over an expired row not yet swept. It does not apply, and returns no row, when the item holds the call's key (a repeat).
5. An insert into `<ns>_keys` of the call's key with the counter and the version the item has now, which inserts nothing for no key and nothing for a key the item holds.
6. A delete of the item's keys older than its newest 128 (by `rowid`, which grows with each insert), which deletes nothing while the item holds 128 or fewer (record 0044; `counter_idempotent_keys` is 128). No add is refused for the number of keys.
7. A read of the key's row: the answer to a repeat (the upsert returned no row), `replayed: true`.

The sum and the comparison are made by SQLite on the leader, inside the Raft entry; it is never a read and then a compare-and-set. A put sets `counter = 0`. A put, a delete of the item and the sweeper remove its rows of `<ns>_keys` with its index entries; the table (`CREATE TABLE IF NOT EXISTS`) appears when `serve` runs the schema, in a store made before it.

## Read levels

`Get` and `Query` read at rqlite's `weak` level when the request does not ask, which is what a read always was, and at `linearizable` when `linearizable: true`, where the leader confirms its leadership with a quorum before it answers. The driver never answers one level for the other: if rqlite cannot answer at the asked level, the call is `unavailable`. (Measured on 2026-10-30 on a three-node cluster: a local read on a follower missed a write acknowledged just before it, every time, and caught up within about 50 ms; linearizable and default reads were never stale.)

## The sweeper

`sweeper::run` ticks every `--sweep-interval` (30 s by default). On the leader only, it frees expired items in batches of 500 (an item written with a log row leaves its delete row), then trims the change log to `--changelog-retention` (one hour by default, at most seven days; a longer retention is refused at start with a message that begins `--changelog-retention`). It only frees space: a read checks the expiry itself. An item with no expiry is never swept.

## A cluster

rqlite is its own service, one cluster of 1, 3 or 5 nodes (an even number adds a node and no fault tolerance); the driver is its client and runs beside it. The client API should listen on the loopback address only, with the driver as its only client, and Raft is the port a node opens to the other nodes (with mutual TLS in production; this driver does not manage that). The client speaks plain `http://` and basic authentication (`--basic-auth-file`); it has no TLS client yet.

## Errors

A failure of rqlite is `unavailable` with the reason `engine`; the reason is logged, never sent, so the refusal shows nothing of rqlite's text. A condition that fails is `aborted/version`. See [the item port](../../docs/store-port.md#refusals).

## Testing

`tests/driver.rs` starts one `rqlited` per test on free loopback ports and a temporary data directory, and covers: the suite on both namespaces and a second run that finds the tables empty, the namespaces not seeing each other, the sweeper and the trim, a log made again (another epoch; a saved position refused; the floor of the old log not kept), the read level that a query asks for (through a recording TCP proxy), a dead engine, `check`, `--version` and the basic authentication. `just conformance` runs the kit's binary against the thin main on both namespaces.
