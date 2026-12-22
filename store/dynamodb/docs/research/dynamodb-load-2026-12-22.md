# The single-partition layout under load (2026-12-22)

For [issue #144](https://github.com/truvity/atoom/issues/144). **Status: the calls and their capacity units are measured; throughput, throttling and latency on DynamoDB are not.** That needs the run on AWS planned below, which has not been made. This note neither confirms the layout nor reopens it.

## The load test

`just dynamodb-load` runs `store/dynamodb/load_test.go` against DynamoDB Local in a container of its own, for about 40 seconds. It drives the driver through the store port with the calls of a login component:

| Operation | Calls on the store port |
| --- | --- |
| check (every request) | one linearizable `Get` of the session |
| touch (idle refresh) | one `Transact`: the session put at the version read, with its two index entries, unchanged |
| sign-in | the sign-in's transaction put if absent, read, deleted at its version; the session put if absent with two index entries; two tombstones read (absent) |
| back-channel logout by session id | the claimed name read; the tombstone read and put; a `Query` by index; the session deleted; the name claimed |

The mix per 1,000 operations is 937 checks, 50 touches, 10 sign-ins and 3 logouts (each logout followed by a sign-in), at a steady 300 operations a second, once for one site and once for 20 sites of which the first has ten times the load of each other. Keys are `<site>/<kind>/<43 random characters>`. The `ATOOM_LOAD_*` variables in the test change the rate, the mix, the record size and the time.

### What a local run proves, and what it does not

| Proves | Does not prove |
| --- | --- |
| the calls the driver makes for each operation | the rate at which DynamoDB throttles, per partition or per table |
| the capacity units of those calls, by DynamoDB's published rules, from the items the driver wrote | how or how fast DynamoDB splits the item collection by sort key |
| that the access mix works, with index entries, conditions and transactions | latency: DynamoDB Local is one process on the same machine, in memory |
| | transaction conflicts and retries under AWS's own behaviour; time-to-live deletion; a change of rate on a new table |

The units are counted by the test from each request and response, not read from DynamoDB Local.

## Capacity units per operation

A read unit is a strongly consistent read of up to 4 KB; a write unit is a write of up to 1 KB; a transaction costs twice. "Record" is the size of the sealed session value.

| Record | check (read / write) | touch | sign-in | logout |
| --- | --- | --- | --- | --- |
| 2,000 B | 1 / 0 | 1 / 3 | 6 / 12 | 7 / 12 |
| 3,500 B | 1 / 0 | 1 / 4 | 6 / 14 | 7 / 14 |
| 6,000 B | 2 / 0 | 2 / 7 | 6 / 20 | 9 / 20 |
| 12,000 B | 3 / 0 | 3 / 12 | 6 / 30 | 11 / 30 |

Calls of a sign-in: 3 `BatchGetItem`, 3 `GetItem`, 1 `PutItem`, 1 `DeleteItem`, 1 `TransactWriteItems` (3 writes). Of its write units, those of the two index entries (4) go to the entries' own partition keys; the rest go to the items' one partition key.

Not counted here, and small beside these: the reads of the seal block's wrapped data keys (cached by the block) and its counter; a `Get` of a signing ring for each signature that the token block makes (a login component that signs an identity header caches it, so this is per header made, not per request); a cached-token prefix `Query` at logout where token exchange is on.

## What this says about one partition key

DynamoDB documents **3,000 read units and 1,000 write units a second for one partition**, and may split one item collection by sort-key ranges when the table has no local secondary index and the sort keys do not only grow ([partition key design](https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/bp-partition-key-design.html), [burst and adaptive capacity](https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/burst-adaptive-capacity.html)). This table has no secondary index and the session keys are random, so both conditions for a split hold; a split is not promised and its timing is not stated. **Before any split**, by arithmetic on the units above (not a measurement), one partition key carries at most about:

| Load on the items' partition key | 3,500 B record | 6,000 B record |
| --- | --- | --- |
| checks a second, reads only | 3,000 | 1,500 |
| sessions in continuous use, by their touch once a minute alone (writes) | 15,000 | 8,500 |
| sign-ins a second, writes only (10 and 16 units each on this key) | 100 | 60 |

So **writes bind before reads**: the touch of each active session once a minute is the larger part, and a longer touch interval or a smaller record is the first lever. All sites of one table share these figures.

## The local run of 2026-12-22

A shared workstation, DynamoDB Local 3.3.2 limited to 2 CPUs, record 3,500 B. The latencies describe that machine and nothing else.

| | one site | 20 sites, one at ten times |
| --- | --- | --- |
| rate held, operations a second | 301 of 300 | 301 of 300 |
| failed operations | 0 | 0 |
| read / write units a second | 329 / 127 | 324 / 119 |
| read / write units per operation | 1.09 / 0.42 | 1.08 / 0.40 |
| check p50 / p99 | 0.87 / 1.7 ms | 0.82 / 2.7 ms |
| touch p50 / p99 | 2.3 / 4.2 ms | 2.1 / 4.3 ms |
| sign-in p50 / p99 | 8.7 / 16 ms | 7.6 / 17 ms |
| logout p50 / p99 | 11 / 13 ms | 9.6 / 30 ms |

## The run on AWS (planned, not made)

It needs the maintainer's go, and an account and a region named then. Nothing runs in CI.

1. **A change to the test, first.** It reaches only an endpoint given to it, with placeholder credentials. Add an explicit switch that takes the SDK's default configuration and a table name, and pace in batches, since one ticker cannot hold thousands of operations a second.
2. **Set up.** One on-demand table made by `dynamodb create-table`, in a test account, with a budget alarm. The load from one instance in the same region (4 vCPUs or more), with 256 workers and 1,000 sessions a site. Retries of the SDK stay off, so that every throttle is seen.
3. **Reads.** The default mix at 1,000, 2,000, 4,000, 8,000 and 16,000 operations a second, 5 minutes a step. A new on-demand table serves up to 12,000 reads and 4,000 writes a second and then up to twice its previous peak; steps faster than that rule throttle for that reason, so note which it was ([on-demand mode](https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/on-demand-capacity-mode.html)).
4. **Writes.** Touches only (`ATOOM_LOAD_TOUCH_PERMILLE=1000`, the other two 0) at 250, 500, 1,000 and 2,000 a second (1,000 to 8,000 write units), 5 minutes a step.
5. **Hold** the highest rate with no throttle for 30 minutes, to see whether splits raise the ceiling.
6. **Do 3 to 5 for one site and for 20 sites** with the skew, on a new table each.
7. **Record** p50 and p99 of each operation (a `Get` and a `Query` by index separately), `ThrottledRequests`, `ReadThrottleEvents`, `WriteThrottleEvents` and consumed capacity from CloudWatch, the rate at which throttling starts, the region, table mode and item size. No account details.
8. **Delete** the tables and the instance.

**Cost estimate**, at the us-east-1 on-demand price read on 2026-12-22 from [the pricing page](https://aws.amazon.com/dynamodb/pricing/on-demand/) (USD 0.625 per million write units, 0.125 per million read units; other regions were not read):

| Part | Read units | Write units | USD |
| --- | --- | --- | --- |
| reads ramp | 10 million | 4 million | 3.8 |
| writes ramp | 1 million | 4.5 million | 3.0 |
| hold, 30 minutes at 4,000 read and 4,000 write units a second | 7.2 million | 7.2 million | 5.4 |
| both layouts (one site, 20 sites) | | | about 25 |

With seeding, repeats and the load instance, allow **USD 50**. Storage is below 1 GB.
