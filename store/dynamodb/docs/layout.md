# How the store port maps to DynamoDB

The driver ([README](../README.md)) keeps the items of the [store port](../../docs/store-port.md) in one DynamoDB table. This page says the table, how each call maps, what the driver does not offer, and the limits it adds to the contract. The research behind the choices is in [research/dynamodb-as-an-item-store-2026-11-19.md](research/dynamodb-as-an-item-store-2026-11-19.md).

## The table

One table, on-demand billing, no secondary index, two binary key attributes.

| Attribute | Type | Holds |
| --- | --- | --- |
| `pk` | B, hash key | an item: the byte `0x01`. An index entry: `0x02`, the index name, a zero byte, the index value |
| `sk` | B, range key | the item's key (for an entry: the key of the item it names) |
| `v` | N | the version (items only) |
| `val` | B | the bytes the consumer gave (items only) |
| `exp` | N | the expiry in milliseconds since the epoch, when the consumer set one |
| `ttl` | N | the expiry in whole seconds, rounded up, which DynamoDB's time to live reads; the entries of an item carry the item's |
| `ix` | L of M{n: S, v: B} | the item's declared index entries, so that a rewrite and a delete know which entries to remove |
| `c` | N | the counter `Add` keeps beside the value (items only); absent is 0, and a put, which replaces the item, removes it |
| `i#<key>`, `j#<key>` | N, N | the counter and the version that the add with the idempotency key `<key>` answered (items only; [record 0044](../../../docs/decisions/0044-an-idempotency-key-on-add-and-count.md)); a put, which replaces the item, removes them |
| `ka`, `kp` | L of S | the names of the idempotency keys of the newer and the older generation, oldest first (items only; at most N each, N = `Options.IdempotencyKeys`, 16 by default); a put removes them |

`EnsureTable` makes this table and enables the time to live on `ttl`; `CheckTable` holds an existing table to the two keys. DynamoDB orders binary keys by unsigned byte, which is the order of the contract.

## The mapping

| Contract | DynamoDB | Notes |
| --- | --- | --- |
| `Get` | `GetItem`, `ConsistentRead` = `linearizable` | an item past its `exp` is `not_found` (`absent`) |
| `Query` by prefix | `Query` on `pk = 0x01` and `begins_with(sk, prefix)`, from the page token | reads one item more than the page to know whether there is a next page; skips what has expired; a page token is the last key of the page |
| `Query` by index | `Query` on the entry partition of (name, value) and `begins_with(sk, prefix)`, then `BatchGetItem` of the items they name | an entry whose item is gone, expired, or no longer declares it is skipped |
| `Transact` | `BatchGetItem` of every key it touches, the conditions judged, then `TransactWriteItems` (or one `PutItem` or `DeleteItem`) | see below |
| `Add` | `UpdateItem` with a condition on a live item; a guarded `PutItem` (or `TransactWriteItems`) to make one | see "Counters" |
| `TailLog` | none | `unimplemented`; see "The change log" |
| `Capabilities` | none | `store: dynamodb`, `tail_log: false`, `durability: strict`, `counter: true` (record 0012: DynamoDB acknowledges a write once it is stored in several availability zones) |

`Transact` in detail:

1. The request is checked as the other drivers check it (keys, conditions, keys written once, index names), plus this engine's limits.
2. Every key the request names is read with a strongly consistent `BatchGetItem`.
3. Each condition is judged on what was read, in order; the first that fails is `aborted` (`version`) with `conditions[i]`. An expired item is absent to a condition.
4. The writes are planned. A put writes version `old + 1` (1 when nothing is there; over an item past its expiry that nothing has freed, the version continues: it never goes back), with the guard "the item is still at the version that was read, or still absent". A delete of an item that is there removes it and its index entries, with the same guard. A condition on a key that no write touches is a `ConditionCheck` with the guard. The entries of a put that are new, or that change their time to live, are written; the entries of the item it replaces that the put no longer declares are deleted.
5. One write that is a put or a delete is one conditional call; more is one `TransactWriteItems`, with a `ClientRequestToken` that the driver draws for the plan.
6. If a guard fails (another writer changed a key since step 2) or the transaction conflicts with another, nothing was written and the driver goes back to step 2, up to eight times with a short growing wait. A request that kept losing is `unavailable` (`engine`); one whose condition no longer holds on the new read is `aborted` (`version`). So of takers racing for one key with one condition, one wins each round and the others are refused on the state the winner left.

**A write whose outcome is unknown is `unavailable`, never `aborted`.** Step 6 is right only when a failed guard answers the one write that was sent. The AWS SDK sends a request again on its own after some errors, and some of them (a 5xx, a timeout, a connection that dropped) come after DynamoDB may have applied the request; the guard of the request sent again would then fail on the driver's own write, and step 3 would judge the caller's condition on it. So:

- **A single conditional call** (`PutItem`, `DeleteItem`, and the `UpdateItem` of `Add`) carries no idempotency token. The driver lets the SDK send it again only after an answer that says it was not applied: a throttle (`ProvisionedThroughputExceededException`, `ThrottlingException`, `RequestLimitExceeded`), a conflict with a transaction (`TransactionConflictException`, `ReplicatedWriteConflictException`), or a connection that could not be made. Any other error is `unavailable` (`engine`): the write may or may not have been applied, and the caller reads to learn which.
- **A `TransactWriteItems`** keeps its token across every send of the plan, the SDK's retries and the driver's own. DynamoDB answers a repeat of a token whose transaction committed with success and applies nothing (for ten minutes after the first), so a cancellation of a send of the token is a fact: the transaction was not applied. A `TransactionInProgressException` (the token's transaction is still running) is sent again under the same token, four times with a short growing wait after the SDK's own retries of it; a transaction still in progress after that is `unavailable` (`engine`). The driver never takes it for a lost race: reading before it commits and planning again under another token would judge the caller's conditions on its own write.

## Counters

An add to a live item is **one `UpdateItem`**: `SET c = if_not_exists(c, 0) + :delta, v = v + 1` on the condition `attribute_exists(pk) AND (attribute_not_exists(exp) OR exp > :now) AND (attribute_not_exists(c) OR c <= :most)`, where `:most` is `ceiling - delta`, and `ReturnValues` gives the counter and the version. DynamoDB applies the condition and the sum in one write, so concurrent adds never pass the ceiling and never lose a unit; there is no read before it. The item's expiry, value and index entries are not touched, which is why `Add` keeps the expiry of a live item: the entries carry the item's `ttl`, and changing it would mean rewriting them.

When the condition fails, the driver looks at the item the failure returns (`ReturnValuesOnConditionCheckFailure`), or reads it strongly consistently when none is returned:

- a live item above the bound is the refusal `resource_exhausted/ceiling`, and nothing was written;
- an absent item, or one past its expiry, is made by one `PutItem` with the counter `delta` and the add's expiry, guarded on the version that was read (or on absence), as a `Transact` put is; the index entries of an expired item are deleted in the same `TransactWriteItems`;
- a guard that fails (another writer was first) reads and decides again, up to eight times, then `unavailable/engine`.

Each of these writes is sent again by the SDK only after an answer that says it was not applied (see `Transact` above), so a failed condition answers the add that was sent: a ceiling refusal is never the driver's own add counted against itself, and an add is never counted twice by the driver. An add whose answer is lost is `unavailable/engine`: it may have been applied, and a caller that sends it again with no idempotency key may count it twice; with a key, the repeat is answered the first answer.

### The idempotency key

An add that names a key K ([record 0044](../../../docs/decisions/0044-an-idempotency-key-on-add-and-count.md)) is the same `UpdateItem` with three more sets and two more conditions: `SET i#K = if_not_exists(c, 0) + :delta, j#K = v + 1, ka = list_append(if_not_exists(ka, []), [K])`, on the condition that `i#K` is absent and that `ka` is absent or holds fewer than N names. DynamoDB reads the old item in a `SET`, so `i#K` and `j#K` hold exactly what the same update makes of `c` and `v`; the add and the record of its key are one write, and, like the add, they need no knowledge of the item, so many callers on one counter never conflict. A repeat fails the first condition; the failure returns the item (`ReturnValuesOnConditionCheckFailure`), and the driver, finding `i#K` in it, answers its counter and version with `replayed`. The add that makes the item writes the key in the same guarded put. A put (`Transact`) replaces the item whole, so the keys go with it; an item made again after its expiry is a new item.

**Forgetting the oldest key.** The keys are in two generations, `ka` (newer) and `kp` (older), of at most N each. The add that finds `ka` full (the failure of its first attempt returns the item) makes one more `UpdateItem`, guarded on the version it read, that does all of this at once: `SET ka = [K], kp = <the names of ka>, c, v, i#K, j#K` and `REMOVE i#X, j#X` for each name X of the old `kp`. So the item holds the newest N keys for sure (right after a roll, `kp` holds N and `ka` one), at most 2N, and no add is refused for the keys the item holds. A roll comes once for every N new keys and costs that add one failed update more. The roll removes two attributes for each key of `kp`, in one expression, and DynamoDB's expression has at most 300 operands; that is why N is at most 128 (`Options.IdempotencyKeys`, `Capabilities.counter_idempotent_keys`). The default is 16: the item then holds 16 to 32 keys, a few KB, which covers the retries of one operation; a hot counter raises N, at the cost of the item's size. If another writer changed the item between the read and the roll, the guard fails and the add reads again, as every add that lost a race does.

The keys are attributes of the item, so the item's size grows by about 100 bytes for a key of 36 bytes, and DynamoDB bills an update by the item's size: an add on a counter with all its keys (2N) costs about 4 write units at the default N of 16 (32 keys, about 3 KB) and about 26 at the largest N of 128 (256 keys), against 1 with none. A second item for each key in a transaction would hold any number of keys, but a transaction returns no value, so the key's item could not hold the counter the add made, and it costs twice the write units and conflicts on a hot counter. An exact ring of N slots would need the add to know the item's state, which is a read and a guarded write for each add. The hot item of #144 is the same item and no hotter.

So the hot path, many adds to one counter, is one conditional write each, and only the add that makes a counter (the first of a period) costs a failed update, a read and a put.

## Reads and linearizability

`Get` and `Query` pass `ConsistentRead` when the caller asks for a linearizable read, and a strongly consistent read sees every write acknowledged before it. A read that does not ask is eventually consistent, which the contract allows. Because index entries are items of the base table, **a query by index can be linearizable too**; a global secondary index could not, and the driver would have had to refuse the flag (`unavailable`) for every index query.

## The change log

The driver keeps none. `Capabilities` says `tail_log: false`, `TailLog` answers `unimplemented`, `QueryResponse.log_head` and `log_epoch` are 0, and a put or a delete with `log: true` is refused with `unimplemented` (reason `log`, field `puts[i].log` or `deletes[i].log`) and writes nothing: a driver that accepted the flag and wrote no row would lose the change without a word. The kit skips the cases that need the log and runs `no_log_is_refused` instead.

Why: the contract's log is ordered by a sequence, has an epoch, is trimmed by a floor, and writes the row in the transaction of the change; DynamoDB Streams has no global order (it is ordered per shard), keeps records for a bounded time, delivers the records of one transaction at different times, and records a time-to-live deletion as a service delete that a log would have to turn into a row. An in-table log (a counter item that every logged write raises, rows with a time to live) is possible and is the road to take if a consumer needs `TailLog` here; it would make every logged write contend on the counter. The road is taken when a consumer needs `TailLog` here ([research](research/dynamodb-as-an-item-store-2026-11-19.md)).

## Limits the driver adds to the contract

| Limit | Value | When it is exceeded |
| --- | --- | --- |
| Writes in one `Transact` | 100 | `invalid_argument` (`batch`), field `puts` (or `deletes`); nothing is written. The contract's 256 operations is a limit a driver may be stricter than: one DynamoDB transaction holds 100 writes, and each put, delete and index entry written or removed is one |
| Value of a put | 380 KiB | `invalid_argument` (`batch`), field `puts[i].value`; DynamoDB's item limit is 400 KB for the whole item |
| Index name, index value | 255 bytes, 1,024 bytes | `invalid_argument` (`index`); a name holds no zero byte. They are part of a partition key, which holds at most 2,048 bytes |
| Index entries of an item | the writes above | each one is a write of the transaction |

The conformance kit deletes what it wrote in chunks of 25 items for this reason.

## Partitions and throughput

Every item is in one partition key (`pk = 0x01`) with its key as the sort key, so that a listing by key prefix is one `Query`. DynamoDB can split a hot item collection by sort-key ranges when the table has no local secondary index; it does not promise to, and one partition key value has its own throughput limit that the documentation states per partition. The consumers in mind (sessions with random identifiers; a store of leases and counters) are within it; a consumer that writes thousands of items a second to one key range should say so (options in the research page: partition by the first path segment of the key, which refuses a prefix without one, or shard the partition and merge on read).

The capacity units of a login component's operations, what one partition key carries by arithmetic, the local load test and the plan of a run on AWS are in [research/dynamodb-load-2026-12-22.md](research/dynamodb-load-2026-12-22.md). The rate at which DynamoDB throttles this layout has not been measured.

An index entry is in the partition of its (name, value): an index value that many items share is one partition key, the same remark.

## Time to live

The consumer sets every timestamp. `exp` is the expiry in milliseconds as `rules::ts_to_ms` of the Rust engines makes it: the nanoseconds rounded down, and a timestamp beyond what milliseconds in 64 bits hold saturates at the bound (never wraps to the other side of zero); a put answers the expiry `exp` holds. `exp` is compared with the driver's clock at read time, so an item past its expiry is absent whether or not DynamoDB has freed it. `ttl` (seconds, rounded up, so never before the expiry) lets DynamoDB free the space, for the item and its entries, "typically within a few days". An entry may be freed before or after its item: an entry with no item names nothing and is skipped. A put over an item that is past its expiry and not yet freed continues its version; a key that DynamoDB has freed starts again at 1, as after a delete.

## Refusals

| Code | Reason | When |
| --- | --- | --- |
| as the store port | | the refusals of [the store port](../../docs/store-port.md) |
| `unimplemented` | `log` | a put or a delete asked for a log row |
| `invalid_argument` | `batch` | more writes, or a longer value, than this engine takes; a request DynamoDB refuses as malformed (the journal says which) |
| `unavailable` | `engine` | DynamoDB throttles, times out, is not reachable, or the driver may not use the table; a `Transact` that lost its race eight times; a write whose outcome the driver cannot know (an answer lost after the request was sent, a transaction still in progress) |
