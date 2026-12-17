# The item suite

The cases of `item_suite`, in the order they run. Each one speaks the contract and nothing else, over a client of the kit.

| Case | What it holds a driver to |
| --- | --- |
| `capabilities` | the driver names its engine; one that does not serve the call is taken to offer every call |
| `durability` | the driver declares a durability of [record 0012](../../../docs/decisions/0012-store-durability.md), `strict` or `lossy`, and the one the run expects (`--durability`); a driver that declares none (one from before the field) is skipped unless the run expects none, and a value the record does not name fails |
| `durability_survives_restart` | always skipped here, with the reason: the kit cannot crash an engine behind a socket. A driver's own test runs `durability_before_crash`, crashes and restarts its engine, and runs `durability_after_restart`, which finds every acknowledged write at its version and, for a driver that serves `Add`, the counter that five acknowledged adds left, at its version (the rqlite driver's test does) |
| `item_round_trip` | a put is read back with its bytes, version 1 and its index entries |
| `create_if_absent_twice` | a conditional create succeeds once; the second is `aborted/version` |
| `update_at_version_and_stale` | an update at the current version succeeds and raises the version; a stale one is refused |
| `delete_at_version` | a delete at a version, and the refusal of a stale one |
| `transact_all_or_none` | a failed condition applies nothing; the field path names the first that failed |
| `one_put_one_condition` | the counter shape: one put with one condition is one conditional update |
| `expiry` | an item past its expiry is absent to a read, a listing and a condition, and a put over it continues its version; on DynamoDB Local the case is retried once, see below |
| `version_never_decreases` | a version never goes back while the engine still holds the item: not across an expiry and a create over it, however often (a delete, or a sweep that freed the row, starts the key again, and the suite cannot make an engine sweep). No step writes an item already past its expiry: an expiring step gives an expiry 1 to 2 seconds ahead (one millisecond past a whole second) and the case waits it out, so a background sweep has had no time to free the row. A create over an expired item that still starts at 1 may have met a sweep, so such a run is made again under a key of its own, three runs at most; a driver that reuses versions without a sweep starts at 1 on every run and fails, and any other fall fails at once. On DynamoDB Local the case is also retried once, see below |
| `expiry_out_of_range` | an `expires_at` beyond what milliseconds in 64 bits hold is the bound (`rules::ts_to_ms` saturates, never wraps): a put answers the expiry the engine keeps (the largest or the smallest), the far-future item is live and the far-past one absent, and for a driver that serves `Add` a counter made with a far-future expiry keeps counting |
| `prefix_query_order_and_paging` | key order, the default and maximum page size, the page token |
| `index_query` | a query by index entry, in key order, under the prefix |
| `log_order_and_from_sequence` | the change log in order; a `TailLog` from a sequence and from 0 |
| `sequence_expired` | a sequence the log does not hold is `failed_precondition/sequence_expired` |
| `query_log_head` | every query names a log head, never 0, and a tail from it misses nothing the page shows |
| `log_epoch` | every query names an epoch, never 0, the same one while the log lasts; a tail is good only under it |
| `linearizable_query` | after each of fifty acknowledged writes, a listing at `linearizable: true` holds all of them |
| `expired_delete_is_logged` | an item written with a log row is logged when it is removed, whatever the path, a delete of an expired item that is not swept yet included; one written without a log row leaves none |
| `transact_logs_atomically` | the row of a change is written in the transaction of the change: a refused transaction leaves no row, one that holds leaves one row for each put and delete with `log` and nothing else |
| `concurrent_takers_one_winner` | takers racing for one key with the same condition: one wins and the others are refused, at the creation and at each takeover, and the winner's version is the next one |
| `no_log_is_refused` | for a driver that declares no change log: `TailLog` is unimplemented, a put or delete with a log row is `unimplemented/log` and writes nothing |
| `counter_add_and_ceiling` | `Add` answers the counter and the version; a sum past the ceiling is `resource_exhausted/ceiling` and writes nothing, a first add included; a `delta` below 1 or a `ceiling` below 0 is `invalid_argument/counter`; an add keeps the value and the indexes of an item, a read and a listing show the counter, and a put over it starts it again at 0 |
| `counter_concurrent_adds` | eight callers make ten adds of 1 each, at once, to one counter with a ceiling of 50: each of 1 to 50 is answered to exactly one add (no unit is lost or counted twice), with a version of its own, the other 30 are refused with `ceiling`, and the counter ends at 50 |
| `counter_expiry` | a counter past its expiry is absent, and the next add starts it again from 0 under its own ceiling (the version continues, or starts at 1 where the engine swept the row); the add that makes a counter gives it its expiry, and a later add keeps it, whatever it passes |
| `counter_idempotent_declared` | with `--counter-idempotent`, the driver must declare `counter_idempotent` and a `counter_idempotent_keys` of 1 to 4096 ([record 0044](../../../docs/decisions/0044-an-idempotency-key-on-add-and-count.md)); skipped without the flag |
| `counter_idempotent_repeat` | a repeat of an add with the same idempotency key adds nothing and answers the first answer (counter, version, `replayed`), whatever the `delta` and `ceiling` of the repeat and the counter by then; an add that makes the item and one that changes it both record the key; two keys add twice; an add with no key counts every time |
| `counter_idempotent_concurrent` | eight callers send one add with one key at once, to an item that is not there and to one that is: it is added once, every caller is answered the same counter and version, and exactly one as the first; eight keys at once are added once each |
| `counter_idempotent_keys` | the scope of a key is the item: the same key on another item is another add |
| `counter_idempotent_refusal` | a refusal at the ceiling repeated stays refused and writes nothing; the repeat of the add that was made is still answered at the ceiling; a key that was only refused counts when a higher ceiling lets it, once |
| `counter_idempotent_forgotten` | a put starts the counter again and forgets the keys; an item made again after its expiry counts the key as new |
| `counter_idempotent_newest` | the driver keeps the newest N keys it declares (`counter_idempotent_keys`) and no more than 2N, and refuses no add for the number it holds: 2N+1 distinct keys all count, the newest N answer as repeats after N+1 keys and after 2N+1, and the first key, replayed after 2N newer ones, counts again |
| `idempotency_key_is_checked` | a key with a space, a non-ASCII byte or more than 64 bytes is `invalid_argument/idempotency_key` and writes nothing; one of 64 is served |
| `no_counter_is_refused` | for a driver that declares no counter: `Add` is `unimplemented` and writes nothing |
| `no_idempotency_is_refused` | for a driver that serves counters and declares no `counter_idempotent`: an `Add` that names a key is `unimplemented/idempotency_key` and writes nothing |
| `cleanup` | what the suite wrote is removed, so a driver that cannot delete does not pass |

A case that needs the change log (`log_order_and_from_sequence`, `sequence_expired`, `query_log_head`, `log_epoch`, `expired_delete_is_logged`, `transact_logs_atomically`) is **skipped** when `Capabilities` says `tail_log: false`, and a counter case (`counter_add_and_ceiling`, `counter_concurrent_adds`, `counter_expiry`, and the idempotent ones) when it says `counter: false` (the idempotent cases also when it says `counter_idempotent: false`), and the report says `SKIP` with the reason: the kit does not fail a driver for a call it did not declare and does not pass it for the call either. A run in which every case was skipped fails.

## What the suite fixes beyond the proto comments

These are the choices the contract left open. Every engine makes them, and a consumer may rely on them. They are in the crate documentation of `atoom_store_conformance` and, as prose, in the [item port](../../docs/store-port.md).

- A key is printable ASCII without a space, at most 512 bytes.
- A condition expects `absent: true` or a version; `absent: false` and none are `invalid_argument/batch`. A failed condition is `aborted/version` with the field path `conditions[i]`.
- `Transact` applies conditions, then deletes, then puts. A key may be written or deleted once per request.
- `TailLog` from 0 starts after the newest row at the time of the call; a sequence beyond the newest or below the oldest kept is `sequence_expired`.
- A log has an epoch that a log made again does not keep.
- `Add` with an idempotency key ([record 0044](../../../docs/decisions/0044-an-idempotency-key-on-add-and-count.md)) is added once per item and key: a repeat answers the first answer with `replayed`, judged before the ceiling and after the arguments; a refusal is not remembered; a put and an expiry forget the keys; an item keeps the newest N keys (declared as `counter_idempotent_keys`, 1 to 4096), never more than 2N, and forgets the oldest without refusing an add.
- `Add` adds to a counter kept beside the value, in one conditional write: a `delta` of 1 or more, a `ceiling` of 0 or more, `resource_exhausted/ceiling` past it; an absent or expired item starts from 0 with the call's expiry, and a live one keeps its own.

## What the suite cannot test

It cannot reset a driver's log, so that a log made again has another epoch is the test of each driver (the memory driver and the rqlite driver each have one). It cannot make an engine unavailable, so the `unavailable/engine` refusal is a driver test too. It cannot crash and restart an engine, so a declared `strict` is tested by the driver around a crash, with the two functions of the kit named above (the rqlite driver kills `rqlited` with SIGKILL and starts it on the same data directory; DynamoDB cannot be crashed from a test, and its `strict` is the service's).

## Running it

Against a socket: `store-conformance --socket PATH [--durability strict|lossy|none]`. From Rust: `atoom_store_conformance::item_suite(atoom_socket::dial(path)).await` (or `item_suite_expecting(client, Claims { durability })`), then `report`. `tools/scripts/conformance-store.sh` passes `lossy` for the memory driver ([record 0017](../../../docs/decisions/0017-the-memory-store-is-lossy.md)) and `strict` for the DynamoDB and rqlite drivers. A driver in Go can run the binary as a test step; the contract is the same in every language.

## The one retry

Two cases, `version_never_decreases` and `expiry`, are retried once, and only when the driver under test runs on DynamoDB Local: `tools/scripts/conformance-store.sh` sets `ATOOM_CONFORMANCE_DYNAMODB_LOCAL=1` for that one run, and the kit reads it. The two names are a short allow-list in the kit (`RETRIED_ON_DYNAMODB_LOCAL`); no other case is on it. DynamoDB Local deletes expired items in a background sweep, and a sweep that frees the row between two steps of a case breaks it: the version starts again (the versions `[1, 2, 3, 1]` on the arm64 runner for `version_never_decreases`), or an item the case just wrote is not where it expects it (`expiry`), issue [#14](https://github.com/truvity/atoom/issues/14). On a failure the kit prints `RETRIED <case>: <first failure>` and runs the case again under keys of its own; the case passes only if the second run passes. Every other case and every other driver run once. The retry makes the run tell a real regression (it fails twice) from the race, and the `RETRIED` line keeps the race visible in the log. Since the fix of #14, `version_never_decreases` no longer writes an item already past its expiry and tells a sweep from a reused version itself (see its row above), so its retry is a second guard; `expiry` still writes one, and its retry is what keeps it from the race.
