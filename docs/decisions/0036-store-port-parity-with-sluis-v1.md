# 0036. Store port parity with sluis v1: what the store port and the state block cover, the gaps, and a change log on DynamoDB

Status: accepted, 2026-12-03 (owner decisions: the recommended pick of each of four choices; the first with a caveat, below). Issue [#94](https://github.com/truvity/atoom/issues/94). It supersedes nothing: every change is additive.

## Context

Issue #94 asks for parity with sluis v1's state port (sluis v1.79.3): versioned state with a time to live, compare-and-swap, watch and paging, on DynamoDB, a Kubernetes store or memory. It is done when the store port and the `state` block cover what v1's port did, on the drivers the installations need, and the kit proves it.

**sluis v1's state port** (`internal/port`, its `master` branch) had these calls: `Get`; `Put` (unconditional, answers the new revision); `Create` (only if absent; an expired record is absent); `Update` (only at a revision); `Delete` (an absent key is no error); `DeleteIfRevision`; `List` (by prefix, in key order, paged); `Watch` (the changes under a prefix from now, at least once and unordered across keys, ending with an error event when the adapter fails). Two optional parts: `PeekRevision`, an eventually consistent read of a revision at the engine's cheaper rate, and `Index`, a set of members under one key, marked transitional (it carried a session index while the legacy adapter still wrote Valkey sets). Its adapters were memory, DynamoDB and the legacy adapter over ConfigMaps, Secrets and Valkey. On DynamoDB, `Watch` polled the prefix and compared listings: "DynamoDB has no cheap change feed, so `Watch` and the Trigger poll the prefix. A notification is a hint."

**What atoom has** (0.14.0): the [store port](../../store/docs/store-port.md) with `Get`, `Query`, `Transact`, `TailLog` and `Add`, its kit ([suite](../../store/conformance/docs/suite.md)), the drivers `store/memory`, `store/rqlite`, `store/dynamodb` and `store/postgres` ([0029](0029-the-postgres-store-driver.md)); and the `state` block ([0028](0028-the-state-block-and-its-registry-of-kinds.md)), built through its third slice: `Get`, `Write`, `List`, `Watch`, the signed config and the secrets.

**The consumers.** sluis's store@ will host the state block. A sign-in service of the group, a Go host of `key/awskms`, the `seal` block (with `Mac`), `store/dynamodb` (PostgreSQL later), `transport/nats` and the sources `file` and `appconfig`, uses the **store port directly**, not the state block: it links `store/dynamodb` in its process. So parity must hold at the port, where that host reads and writes, and not only behind the Rust block.

### Call by call

| v1 | The store port | The state block | Gap |
| --- | --- | --- | --- |
| A revision per record | `version`: 1 at creation, plus 1 at each change, never back while the engine holds the item | the version on every item | none |
| Time to live; an expired record is absent | `expires_at`, set by the consumer; absent to a read, a listing and a condition; a sweeper frees space | the kind's default and maximum TTL, set by the block | none |
| `Put` | a put with no condition; `TransactResponse` names the version written | `APPLY` | none |
| `Create` | a condition `absent: true` | `CREATE` (`already_exists`/`taken`) | none |
| `Update` at a revision | a condition on a version (`aborted`/`version`) | `UPDATE` with `if_version` | none |
| `Delete`, absent is no error | a delete with no condition | `DELETE` | not stated by a kit case (Rule 5) |
| `DeleteIfRevision` | a delete with a condition on a version | `DELETE` with `if_version` | none |
| `List` by prefix, paged | `Query` by prefix, key order, page token | `List` by tenant or index, opaque token bound to the caller | none |
| `Watch` from now | `TailLog` from 0, ordered, with an epoch; a driver with no log refuses it | `Watch` from now or from a resume point, list then watch, bookmarks, the catching-up claim | **no watch on `store/dynamodb`** (no change log); **no watch loop in Go** |
| `PeekRevision`, eventual | `Get` with `linearizable: false` (DynamoDB: eventually consistent) | `Get` with `FOLLOWER` | none |
| `Index` (sets, transitional) | index entries on items, `Query` by entry | declared indexes | not carried |
| Adapters: memory, DynamoDB, a Kubernetes store | memory, DynamoDB, rqlite, PostgreSQL | any of them per class | the Kubernetes store is not carried: PostgreSQL and rqlite serve a cluster |

What atoom has that v1 had not: conditions on several keys in one transaction, linearizable reads asked per call, an ordered log with an epoch and a resume point, counters, the declared durability.

**So the gaps are two.** A watch on DynamoDB, which v1 had as a polling hint and atoom has not at all: the DynamoDB driver says `tail_log: false`, the state block refuses a watchable kind bound to it, and its page already names an in-table log as "the road to take if a consumer needs `TailLog` here". And a watch for a Go host: the state block's Go client has no watch loop, and the store module has no Go helper that lists then tails.

## Decision

1. **Parity is held at the store port and proven by the store kit**; the state block inherits it and its kit proves the block's half. The suite page gains a table "sluis v1's state port", one row per v1 call, naming the kit case that holds it.
2. **`store/dynamodb` gains a change log in its table**, declared by `tail_log: true`:
   - a head item that holds the sequence and the epoch (drawn at random when the log is made); every put or delete with `log: true` raises the head in the same `TransactWriteItems`, guarded on the head's value, and writes its row (key, version, deleted) under the sequence, with a time to live of the log's window;
   - so the log has no gaps and needs no wait, as 0029 chose for PostgreSQL; the cost is that logged writes contend on the head: one at a time, retried by the driver's existing loop (eight tries, then `unavailable`). A write without `log` does not touch the head, so session records and counters do not pay;
   - **the head caps the table** (the owner's caveat on the first choice): every logged write of the table changes the one head item, and DynamoDB serves about 1,000 writes a second on one item, fewer when transactions contend on it. So the head bounds the logged write rate of the whole table, and the write rate of the whole table where every write is logged. The load test of issue [#144](https://github.com/truvity/atoom/issues/144) measures the rate the head allows, under contention and with the driver's retries, **before the watch on DynamoDB ships**; the driver's page then states the measured figure, and a host that needs more keeps its watchable kinds in a table of their own or on another driver;
   - `TailLog` polls the rows above a sequence (200 ms, as rqlite and PostgreSQL do), strongly consistent; a sequence under the trimmed floor or another epoch is `sequence_expired`;
   - **expiry of a logged item:** DynamoDB's own time-to-live deletion writes no row, so the driver runs a sweeper that deletes an expired logged item with its delete row, and sets the engine's time-to-live attribute of such an item a grace period later, as a backstop that only frees space;
   - the driver passes every log case of the kit, `expired_delete_is_logged` and `transact_logs_atomically` included; its page and its research note are updated.
3. **The store module gains a Go list-then-tail helper**, `store/follow`: a listing with its log head and epoch, then `TailLog` from the head; a `sequence_expired` is a resync (list again); a broken stream reconnects with a backoff; changes are delivered with the value read at delivery. It is for a Go host that uses the port directly (the sign-in service) and it is tested by the kit over every driver with a log. It is the port's helper, not the state block's: it knows keys, not kinds.
4. **The state block's Go client gains no watch loop now**; a Go host of the block gets it when it asks, built on the same helper's rules.
5. **The kit gains the one case that v1 had and the suite does not state:** `delete_absent_is_quiet` (a delete with no condition of an absent key succeeds, and logs nothing). Each driver passes it.
6. **Not carried:** v1's set index, its Kubernetes object store, and the prefix of v1's `Watch` at the port (the log is the store's; a consumer filters by key, and the state block by kind and tenant).
7. **Additive.** `tail_log` turns true for one driver; a host that bound `store/dynamodb` and never asked for a log sees no change. The release that carries Rule 2 raises the minor version ([0015](0015-versioning-and-consumption.md)) because a driver's capability changes.

## The owner's choices

The owner took the recommended pick of each choice (2026-12-03). The record's questions 1 to 4 are the owner's decisions.

- **1. A watch on DynamoDB: A, an in-table change log in `store/dynamodb`** (Rule 2): the same contract as every other driver, so the state block and the export block ([0035](0035-the-export-block.md)) run on DynamoDB unchanged. With a caveat: the single head item caps the table's logged write rate (about 1,000 writes a second per item on DynamoDB), and the load test of issue #144 measures it before the watch ships (Rule 2). For the sign-in service it changes nothing until it marks a write `log`; its session writes stay one conditional write.
- **2. A Go helper that follows the log: A, `store/follow` in the store module** (Rule 3).
- **3. A watch loop in the state block's Go client: A, not now; when a Go host of the block asks** (Rule 4).
- **4. v1's set index: A, not carried** (Rule 6): index entries on items serve the same questions, with versions and a time to live per member.

### The options not taken

- **Question 1, option B, DynamoDB Streams read by the driver:** ordered per shard only, the rows of one transaction arrive at different times, records are kept for a bounded time, and a time-to-live deletion is a service record; the contract's order and epoch would have to be rebuilt over them. **Question 1, option C, v1's polling of a prefix:** a hint, not a log, with no resume point, and a change and its undo between two polls are lost. **Question 1, option D, no watch on DynamoDB:** the state block and the export block would need another driver.
- **Question 2, option B, a Go host watches through the state block's thin main:** the thin main is not built, and a host that needs no kinds would take a block for one call.
- **Question 3, option B, a Go watch loop in the state block's client now:** built for no caller.
- **Question 4, option B, a set call on the port:** a second model of membership in one contract, and a call every driver must serve.

## Consequences

- DynamoDB serves every call of the port, and the state block may bind a watchable kind to it, within the rate the head allows (measured by #144). The driver's table gains a head item and log rows; a host's IAM policy needs nothing new (the same table).
- The sign-in service of the group keeps working on `store/dynamodb` as it is; when it wants to follow a change (a cache to drop, a config item), it marks those writes `log` and uses `store/follow`. When it moves to `store/postgres`, it keeps the same calls, because both drivers then pass the same cases.
- The issue's done-when is met when Rules 1 to 5 are built: the parity table names a passing case for every v1 call, on memory, rqlite, PostgreSQL and DynamoDB.

## What is not decided here

- v1's Trigger (a change becomes a tick, an asynchronous Lambda invoke): a wake-up of a function is a host's shape, and the export block's record leaves its Lambda trigger open too.
- A `LISTEN`/`NOTIFY` or a long poll to shorten the 200 ms tail.
- Layered reads and leases in the state block ([0028](0028-the-state-block-and-its-registry-of-kinds.md) keeps them for later records).

## Roads not taken

- **Copy v1's port as a second contract.** Two item contracts for one job; atoom's is a superset but for the set index.
- **Parity at the block only.** A Go host that uses the port directly, as the sign-in service does, would have no watch.
- **An unordered, at-least-once watch, as v1's.** Weaker than what the other drivers give; a consumer could not resume or know it caught up.
