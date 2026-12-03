# 0039. IAM-enforceable tenancy in `store/dynamodb`: a partition per tenant, a change log per scope, and a role per scope

Status: proposed, 2026-12-03, with seven choices for the owner below, each with a recommendation. Paper only: no driver code is written before the owner accepts it. It would partly supersede the research note of the driver ([dynamodb-as-an-item-store-2026-11-19.md](../../store/dynamodb/docs/research/dynamodb-as-an-item-store-2026-11-19.md), its choice 2, "one partition key for every item") for tables made in the new layout; tables in the existing layout keep it.

## Context

**Today** `store/dynamodb` keeps every item of a table under one partition key, the byte `0x01`, with the item's key as the sort key ([layout.md](../../store/dynamodb/docs/layout.md), "The table"); an index entry is under `0x02`, the index name, a zero byte and the value. The research note chose this so that any key prefix is one `Query`, and rejected "partition by the first path segment" because it would refuse a prefix with no `/`, which the store port does not allow. Two costs follow:

- **One throughput ceiling for the whole table.** A partition serves at most 3,000 read units and 1,000 write units a second (DynamoDB's partition-key design page); adaptive capacity can isolate hot items and split an item collection by sort-key ranges when the table has no local secondary index, but it does not promise to, and it does not split traffic that follows a growing sort key.
- **No boundary IAM can see.** Every key starts with `0x01`, so `dynamodb:LeadingKeys` cannot tell one consumer's items from another's: a role that may use the table may use all of it. And DynamoDB's fine-grained access control matches a binary partition key only with `BinaryEquals` on the whole value; a prefix match (`StringLike`) needs a string partition key.

**The keys a host writes already carry the boundary.** The `state` block lays a key out as `<scope>/<tenant | ->/<kind>/<id>` ([state-block.md](../../blocks/state/docs/state-block.md), "Addresses"; record [0028](0028-the-state-block-and-its-registry-of-kinds.md), Q6 A): one instance serves one scope, named by the host and never on the wire; a part is 1 to 128 characters of `a-z`, `0-9`, `-`, `_` and `.`; `-` stands for "no tenant", the items of a scope kind (and of an either kind written with none, record [0030](0030-a-kind-of-either-scope.md)). Every `List` and every `Watch` of the block names a tenant or `-`, so every query prefix it sends fixes the first two segments. The store port itself sees opaque keys (printable ASCII, at most 512 bytes) and any prefix ([store-port.md](../../store/docs/store-port.md)).

**The owner's request** (2026-12-03), written up here as the proposal:

1. Partition key `<scope>/<tenant>`, or `<scope>/-` for the items of scope kinds; sort key `<kind>/<id>`. Index entries under `<scope>/<tenant>#ix/<index>`. One change log per scope, not per tenant, so that one exporter and one policy watch per scope keep working. A layout marker in the table; new tables only, no rewrite of a table in place.
2. IAM per scope, static: a store holder's role may use the leading keys `<scope>` and `<scope>/*` (`StringLike`); `Scan` and queries of a secondary index are denied. No per-tenant STS sessions or session tags: tenants stay apart by the state block's rules, sealed grants, per-tenant data keys and the KMS encryption context.
3. Kit cases: a role of scope A is refused on scope B's keys; a declared batch across tenants of one scope still works.
4. The single-partition ceiling goes; a measurement is planned.

**Languages.** `store/dynamodb` exists in Go only (`store/dynamodb`, a Go module and its thin main). There is no Rust DynamoDB store driver: the Rust side of the store is the port's crate (`store/src`) and its kit (`store/conformance`), which speak to any driver over the contract. So "both drivers" is one driver here; a Rust host (sluis's store@ through the state block) reaches the Go driver on its socket as today. Nothing in this record needs Rust code beyond the kit cases.

**Related proposals in flight.** [0036](0036-store-port-parity-with-sluis-v1.md) (proposed) gives `store/dynamodb` an in-table change log with one head item per table and a sweeper for logged expiries; [0035](0035-the-export-block.md) (proposed) is the export block, which follows kinds through the state block's `Watch`. This record says where that log lives in the new layout; if 0036 is not accepted, the log parts below fall away and the rest stands.

## What this record does not change

- **The tenancy layout is internal to `store/dynamodb`** and to its layout option. It does **not** change `common`, its call context or its `Refusal` detail; it does **not** change the key port's contract (`atoom.key.v1alpha1`) or any other port's; and it adds no field to the store port's wire under the recommended choices (Q1 A, Q2 A). No scope or tenant becomes required anywhere outside the driver's configuration and the keys a host writes.
- **A host that uses only `common`, `key` or `socket` needs nothing.** A host on `store/dynamodb` in the existing layout needs nothing. A host that chooses the new layout chooses it for a new table, configures the driver with it, and writes keys of the shape below.

## Decision (proposed)

### 1. The layout: `tenancy`, beside the existing `single`

The driver gains `Options.Layout`: `single` (today's table; the default, unchanged) or `tenancy` (this record). `create-table`, `EnsureTable` and `CheckTable` take it (`--layout tenancy`). A table is in one layout for life: no rewrite in place, no mixed table.

| Attribute | `single` (today) | `tenancy` |
| --- | --- | --- |
| `pk` | B: `0x01`, or `0x02` name `0x00` value | **S**: see the table below |
| `sk` | B: the item's key | **S**: the rest of the key |
| the others (`v`, `val`, `exp`, `ttl`, `ix`, `c`) | as [layout.md](../../store/dynamodb/docs/layout.md) | the same |

String keys, because IAM matches a prefix only on a string partition key (`StringLike`), and binary only by `BinaryEquals` of the whole value. DynamoDB orders string sort keys by the bytes of their UTF-8 encoding; a store key is printable ASCII, so the order is the same unsigned byte order the contract asks for. `CheckTable` holds a table to its layout by the key types (`B`/`B` or `S`/`S`) and by the marker (Q4), and refuses a start on a mismatch either way.

What lives where, for a key `<scope>/<tenant>/<rest>`:

| What | `pk` | `sk` |
| --- | --- | --- |
| an item | `<scope>/<tenant>` (`<scope>/-` for no tenant) | `<rest>` (for the state block, `<kind>/<id>`) |
| an index entry | `<scope>/<tenant>#ix/<index>/<value>` (Q3), the value in unpadded base64url | the item's `<rest>` |
| the scope's change log: head and rows (with 0036) | `<scope>` | `log/head`; `log/<sequence, 20 digits>` |
| the scope's expiry schedule of logged items (with 0036) | `<scope>` | `exp/<expires_at, 15 digits>/<key>` |
| the layout marker (Q4) | `#layout` | `#layout` |

- **The partition is the first two segments** of the key, fixed for the table (Q1): the driver splits a key at its second `/`. Under `tenancy` the first two segments must each be a part in the state block's alphabet (1 to 128 of `a-z 0-9 - _ .`, never `.` or `..`) and the key must have a third segment; anything else is `invalid_argument`/`address`, as a bad key is today. So `#`, `*`, `?` and `$` never reach a partition key from a host: `#` keeps index and marker partitions apart from items, and `*`, `?` and `${…}` keep IAM's wildcards and policy variables out of scope names.
- **Every partition of a scope starts with `<scope>`**: the bare scope (its log), `<scope>/<tenant>` and `<scope>/<tenant>#ix/…`. That is why the owner's two patterns, `<scope>` and `<scope>/*`, cover all of it, and a scope `ab` never matches `a/*`.
- **The driver instance serves one scope** (Q2): `Options.Scope`, required under `tenancy`. A key of another scope is refused before any call to DynamoDB (`invalid_argument`/`address`, the field of the key), and writes nothing. IAM is the second wall, not the first.

### 2. How each call maps

| Contract | `tenancy` |
| --- | --- |
| `Get` | `GetItem` on (`<scope>/<tenant>`, `<rest>`) |
| `Query` by prefix | the prefix must fix the partition: `<scope>/<tenant>/` followed by anything (empty included). Then one `Query` on `pk = <scope>/<tenant>` and `begins_with(sk, <the rest of the prefix>)`; the page token stays the last key, split the same way into `ExclusiveStartKey`. A shorter prefix (`<scope>/`, `<scope>/<tenant>` with no `/`, `<scope>/ac`) is `invalid_argument`/`address` at `prefix` |
| `Query` by index | `Query` on the entry partition of (tenant, name, value) and `begins_with(sk, …)`, then `BatchGetItem` of the items, all in the tenant's partitions; the same rule for the prefix |
| `Transact` | as today: `BatchGetItem`, the conditions, then one conditional write or one `TransactWriteItems`. Keys of several tenants of the instance's scope may be in one request: DynamoDB transactions span partition keys of one table. Keys of another scope are refused (above) |
| `Add` | as today: one conditional `UpdateItem` on the item's key; a guarded put (with entry deletes) to make one. No log row, as the port says |
| `TailLog`, `log_head`, `log_epoch` | the instance's scope's log (with 0036): the head under `(<scope>, log/head)`, rows under `(<scope>, log/<n>)`, the epoch drawn when the scope's log is made. Its order is the scope's sequence; scopes do not share or contend on a head |
| time to live | as today: `exp` checked at read, `ttl` (seconds, rounded up) on items, entries and log rows; with 0036, a logged item with an expiry also gets a schedule row under its scope, so that the sweeper finds due items with one `Query` on `(<scope>, exp/0 … exp/<now>)` and never needs `Scan` |
| `Capabilities` | unchanged: `store: dynamodb`, `durability: strict`, `counter: true`, `tail_log` as 0036 decides |

**What becomes impossible:** a listing across tenants in one call. A host that needs it lists each tenant it knows (the state block never lists across tenants: `List` and `Watch` name a tenant or `-`). Across scopes nothing changes for a host, since an instance serves one. A `Scan`-based tool sees nothing (the role may not scan).

**The port contract.** The store port page gains one sentence, with no wire change: "a driver may require a query prefix to fix a leading part of the key that its documentation names, and refuses a shorter one with `invalid_argument`/`address` at `prefix`" (Q1). The research note's reason for rejecting partitioning ("the contract does not allow it") is answered by that sentence, for the `tenancy` layout only.

### 3. IAM: one static policy per scope

The driver page documents the policy a store holder of scope `<scope>` needs on `<table>` (placeholders, no account):

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "ItemsOfTheScope",
      "Effect": "Allow",
      "Action": ["dynamodb:GetItem", "dynamodb:BatchGetItem", "dynamodb:Query",
                 "dynamodb:PutItem", "dynamodb:UpdateItem", "dynamodb:DeleteItem",
                 "dynamodb:ConditionCheckItem"],
      "Resource": "arn:aws:dynamodb:<region>:<account>:table/<table>",
      "Condition": {
        "ForAllValues:StringLike": { "dynamodb:LeadingKeys": ["<scope>", "<scope>/*"] },
        "Null": { "dynamodb:LeadingKeys": "false" }
      }
    },
    {
      "Sid": "TheLayoutMarker",
      "Effect": "Allow",
      "Action": "dynamodb:GetItem",
      "Resource": "arn:aws:dynamodb:<region>:<account>:table/<table>",
      "Condition": {
        "ForAllValues:StringEquals": { "dynamodb:LeadingKeys": ["#layout"] },
        "Null": { "dynamodb:LeadingKeys": "false" }
      }
    },
    {
      "Sid": "TheTableShape",
      "Effect": "Allow",
      "Action": ["dynamodb:DescribeTable", "dynamodb:DescribeTimeToLive"],
      "Resource": "arn:aws:dynamodb:<region>:<account>:table/<table>"
    },
    {
      "Sid": "NoScanNoIndexNoPartiQL",
      "Effect": "Deny",
      "Action": ["dynamodb:Scan", "dynamodb:PartiQLSelect", "dynamodb:PartiQLInsert",
                 "dynamodb:PartiQLUpdate", "dynamodb:PartiQLDelete"],
      "Resource": ["arn:aws:dynamodb:<region>:<account>:table/<table>",
                   "arn:aws:dynamodb:<region>:<account>:table/<table>/index/*"]
    },
    {
      "Sid": "NoIndexQuery",
      "Effect": "Deny",
      "Action": "dynamodb:Query",
      "Resource": "arn:aws:dynamodb:<region>:<account>:table/<table>/index/*"
    }
  ]
}
```

- **`TransactWriteItems` needs no action of its own in the policy:** DynamoDB authorizes each item of a transaction separately, by its action (`PutItem`, `UpdateItem`, `DeleteItem`, `ConditionCheckItem`) and its partition key (fine-grained access control page). `ConditionCheckItem` is in the list because the driver turns a condition on a key it does not write into a `ConditionCheck`; the current README's list lacks it and is corrected with this change.
- **The `Null` condition is required.** A `ForAllValues` condition is true when the key is absent from the request, and a `Scan` carries no leading key; without `Null: false` a statement that listed `Scan` would grant the whole table. The explicit denies hold even if another policy of the role is broader.
- **`BatchWriteItem` is not granted:** the driver does not use it.
- **Static.** The policy names the scope; it changes when a holder gets a scope, never per tenant or per request. No STS session, no session tag, no role per tenant.
- **What IAM does and does not separate.** A holder of scope A cannot read, write or condition on scope B's items, entries or log. Inside a scope IAM separates nothing: a holder of A reaches every tenant of A. Tenants stay apart there by the state block's rules hook, sealed grants, per-tenant data keys and the KMS encryption context, as the owner put it; for a sealed kind a holder that broke its rules still sees ciphertext under another tenant's key.
- **The deployer**, not the holder, needs `CreateTable`, `UpdateTimeToLive` and the write of the marker (Q4); `dynamodb create-table --layout tenancy` does both for a test or a first start.

### 4. Kit cases and tests

The store kit speaks the contract only and runs against DynamoDB Local, which does not evaluate IAM. So the IAM cases come in two layers (Q5):

- **The store kit (Rust, every driver):**
  - `transact_across_partitions`: one `Transact` with puts, a delete and a condition on keys of two tenants of one scope commits all or none; a failed condition on the second tenant's key leaves the first tenant's put unwritten. Every driver passes it; for `store/dynamodb` in `tenancy` it is the "cross-tenant batch inside one scope" case.
  - `prefix_within_partition` (run when the kit is told the driver's partition depth, `--partition-segments 2`): a prefix that does not fix the first two segments is `invalid_argument`/`address` at `prefix`; one that does lists in key order across pages.
  - `other_scope_is_refused` (run with `--scope NAME`): a `Get`, a `Query`, a put, a delete, a condition and an `Add` on a key of another scope are `invalid_argument`/`address` and write nothing.
  - The kit's keys become `<scope>/<run>.<case>/<name>` when it runs with `--scope` (the first segment is the instance's scope, the second carries the run so that runs do not meet), and `cleanup` deletes per case prefix instead of one listing of `<base>/`, which a partitioned driver refuses.
- **The driver's Go tests, no AWS:**
  - **A policy-evaluation test of the documented policy.** The test runs the kit's calls through the driver against DynamoDB Local with a recording client (the `API` interface the driver already takes) that notes, for each call, the IAM action (each item of a transaction as its own action) and the partition keys. A small evaluator, written for this policy's subset (`Allow`, `Deny`, `ForAllValues:StringLike`, `ForAllValues:StringEquals`, `Null`, resources of the table and its indexes), then judges every recorded call against the documented policy of scope A: every call of a run in scope A is allowed; the same calls with their keys moved to scope B are denied; a `Scan`, a query of an index and a `PartiQL` statement are denied. The policy JSON lives in the driver's `docs/` and is read by the test, so the page and the test cannot drift. This holds the driver to issuing no call outside its scope and the document to the shape the owner gave; it does not prove AWS's evaluation.
  - **An opt-in case against real AWS**, skipped unless `ATOOM_DYNAMODB_IAM=1` and the host gives a table (`--layout tenancy`) and the credentials of two roles with the documented policy for scopes A and B. A driver of scope A whose own scope check is switched off by a test-only hook sends `GetItem`, `Query`, `PutItem`, `UpdateItem`, `TransactWriteItems` and `Add` on scope B's keys and gets `AccessDeniedException` for each (refused by the driver as `unavailable`/`engine`, as today for a table it may not use); scope A's own calls pass, and so does a transaction across two of its tenants. CI never sets the flag; no atoom workflow calls AWS.

### 5. Partitions, hot tenants and limits

- **Throughput spreads by tenant.** Each tenant's items are one item collection; at 1,000 write and 3,000 read units a second per partition, the ceiling that was the table's becomes each tenant's, and adaptive capacity can still isolate a hot item or split a tenant's collection by sort-key range (no local secondary index; it does not split a range written in growing order).
- **What stays hot:** one tenant that writes faster than a partition; one item (a counter of `Add`) at most 1,000 writes a second wherever it sits; the scope-kind partition `<scope>/-`, which holds every scope kind's items (leases, scope config caches); an index value that many items of a tenant share (one entry partition, as today); and, with 0036, the scope's log head, which every logged write of the scope raises in its transaction: logged writes of a scope run one at a time at the head, as 0036 says for the table, now per scope. Log rows follow a growing sort key, so their partition is not split for heat, but the head bounds their rate first.
- **Item collections:** no local secondary index, so there is no 10 GB limit on a collection (that limit applies only to a table with a local secondary index); a tenant's partition may grow without bound.
- **Keys:** a partition key holds at most 2,048 bytes and a sort key 1,024. An item's partition is at most 257 bytes (two parts) and its sort key at most the 512 bytes of a store key; an entry's partition is at most 257 + 4 + 255 + 1 + 1,366 (a 1,024-byte value in base64url) = 1,883 bytes. The driver's limits of [layout.md](../../store/dynamodb/docs/layout.md) do not change.
- **Transactions:** at most 100 actions and 4 MB per `TransactWriteItems`, any partitions of one table; one item at most once per transaction; a write to a key another transaction holds is a conflict, retried by the driver's loop (eight times, then `unavailable`/`engine`). The driver's limit of 100 writes per `Transact` stays.

### 6. A host that is not the state block

The driver knows "the first two segments are the partition", not what a scope or a tenant is. A host that uses the raw store port, as the sign-in service called session does, and wants the `tenancy` layout:

- writes keys of at least three segments whose first two are parts in the alphabet above: its scope (the one its driver instance and its role name) and a tenant or `-`;
- queries with prefixes that fix both, so a listing of "all my sessions" is a listing per tenant, or the items live under `-` and share one partition (which is today's single-partition ceiling for that host, by its choice);
- puts its index entries' tenant in the key it indexes (an entry is in the item's tenant);
- or stays on `single`, which keeps working as it is.

## Choices for the owner

**Q1. How the driver knows where the partition key ends.**

- **A. A table-wide rule of the `tenancy` layout: the first two segments, written in the layout marker at creation and documented; the store port page gains one sentence that lets a driver refuse a prefix shorter than its partition; the kit learns the depth from a flag.** Pros: no wire change; the state block's keys already fit; one rule for every host of the table. Cons: a host cannot pick another depth per table.
- **B. As A, and `Capabilities` gains `partition_segments`.** Pros: a client (the state block, the kit) can check the driver at start. Cons: an additive field on the store port's wire for one driver.
- **C. A depth chosen per table (`--partition-segments N`).** Pros: a host with a deeper or shallower boundary fits. Cons: the IAM patterns and the state block's assumption change with N; nothing asks for it.
- **Recommendation: A.** B can follow without a break if a second partitioned driver appears.

**Q2. Scopes per driver instance.**

- **A. One scope per instance (`Options.Scope`), its log is that scope's; keys of another scope refused before AWS.** Pros: no wire change to `TailLog`; matches one role per holder and one scope per state block instance; IAM is a second wall. Cons: a process that serves two scopes runs two instances; the state kit's "two scopes over one store" case runs with two driver instances on one table.
- **B. Any scope the role allows; `TailLogRequest` gains a scope.** Pros: one instance for many scopes. Cons: a port wire change; the driver's own check disappears, and IAM becomes the only wall.
- **Recommendation: A.**

**Q3. Where an index value goes.**

- **A. In the partition key: `<scope>/<tenant>#ix/<index>/<value>`, the item's `<rest>` as the sort key.** Pros: today's shape (one entry partition per value), the 1,024-byte value fits the 2,048-byte partition key; a value's entries are one `Query`. Cons: an extension of the owner's text.
- **B. As written: partition `<scope>/<tenant>#ix/<index>`, sort key `<value> <rest>`.** Pros: exactly the request. Cons: every value of an index in a tenant shares a partition (hotter), and the 1,024-byte sort key forces the value limit down to about 500 bytes.
- **Recommendation: A.**

**Q4. Where the layout marker lives.**

- **A. One item at `(#layout, #layout)`, written by the deployer at creation (`create-table --layout tenancy`, or the infrastructure tool), readable by every holder through one exact-key `GetItem` statement; plus the `S`/`S` key types.** Pros: one marker per table, as "new tables only" means; a holder cannot change it. Cons: one more statement in every holder's policy.
- **B. A marker per scope in `(<scope>, layout)`, written by the scope's first holder.** Pros: no extra statement. Cons: a holder writes the layout of its own scope, and the table has no single marker.
- **C. A table tag.** Pros: set at creation by any tool. Cons: needs `ListTagsOfResource`; tags are changed by another permission and read with a delay; not in the data.
- **Recommendation: A.**

**Q5. How IAM is tested without AWS.**

- **A. The policy-evaluation test over a recording of the kit's calls (in CI), plus the opt-in real-AWS case behind `ATOOM_DYNAMODB_IAM=1` (never in CI).** Pros: CI holds the driver to its scope and the document to its shape; the real evaluation is checked when the host runs it. Cons: a small evaluator to keep, which is not AWS's.
- **B. The evaluation test only.** Pros: nothing that can touch AWS. Cons: the documented policy is never seen working.
- **C. The real-AWS case only.** Pros: the real evaluator. Cons: CI proves nothing; the case needs an account and two roles each time.
- **Recommendation: A.**

**Q6. The existing layout.**

- **A. Both layouts in the driver; `single` stays the default; `tenancy` for new tables only; no migration tool.** Pros: no host moves until it chooses; nothing is rewritten. Cons: two layouts to test (the kit runs against both).
- **B. `tenancy` only after a deprecation release; a host copies its data to a new table itself.** Pros: one layout in the end. Cons: every host on `single` must move.
- **Recommendation: A.** Retiring `single` is a later record, when no host uses it.

**Q7. The measurement.**

- **A. A load tool in the driver's module (`cmd/dynamodb-load`, behind a flag that names a table), run once by the owner on a throwaway table, results dated in the research note.** Pros: the ceiling is measured before a consumer meets it; repeatable. Cons: a tool to keep, and an AWS bill for the run.
- **B. No measurement until a consumer reports throttling.** Pros: nothing to build now. Cons: the claim "the ceiling goes" stays unmeasured.
- **Recommendation: A.** The plan is below.

## The measurement (the plan only)

On a throwaway on-demand table per layout, in one region, with the load tool on a host in that region; no consumer data. Each run ramps for 30 minutes (so that adaptive capacity has time to act) and records the sustained rate before throttling (`ThrottlingException` and the throttle reasons), p50 and p99 latency per call, the units consumed, and the cost.

1. **Baseline, `single`:** puts of random keys (1 KB values), then mixed 80/20 reads and puts; the rate at which one partition key throttles, and whether and when DynamoDB splits it.
2. **`tenancy`, spread:** the same total load over 1, 10 and 100 tenants of one scope.
3. **One hot tenant** among 100 quiet ones: the hot tenant's ceiling and the quiet ones' latency (no neighbour effect expected).
4. **One counter:** `Add` with a ceiling from 8, 32 and 128 callers, both layouts (the per-item limit; the counter's partition does not matter).
5. **Transactions across tenants:** 2, 10 and 25 items over 2 and 10 tenants; latency and conflict retries.
6. **With 0036's log:** logged writes on one scope and on four scopes at once; the head's rate per scope, and that scopes do not slow each other.
7. **IAM:** the opt-in case of Q5 on the same tables.

Done when the research note records each number with its date, and `layout.md` replaces "Partitions and throughput" with the measured figures.

## Consequences

- A host that wants IAM-enforced scope separation on DynamoDB makes a new table with `--layout tenancy`, gives each store holder a role with the scope's policy, and configures the driver with its scope. Nothing changes for a host that does not.
- The state block runs on a `tenancy` table unchanged: its keys and prefixes already fix scope and tenant. Its kit's "two scopes over one store" case runs with one driver instance per scope.
- The export block and every watch of a scope follow one log per scope, as today one per table (with 0036).
- The driver's page, README (the role's actions, `ConditionCheckItem` added), research note and the store port page (one sentence) change when it is built; the kit gains three cases and a keyed cleanup.
- The release that carries the layout is a minor one ([0015](0015-versioning-and-consumption.md)): additive, a new option and a new table shape.

## What is not decided here

- 0036 itself (an in-table change log on DynamoDB): this record only places it per scope.
- A copy tool from a `single` table to a `tenancy` one (Q6 A builds none).
- Per-tenant IAM (session tags, a role per tenant): the owner excluded it; it would need a dynamic credential path this record does not design.
- Global tables: AWS does not support fine-grained access control conditions on the replication's service roles; a replicated `tenancy` table is a later question.

## Roads not taken

- **Partition by the first segment only (`<scope>`).** IAM per scope works, but the throughput ceiling stays per scope, and the owner asked for one per tenant.
- **A hash shard in the partition key.** Spreads load, but IAM sees no boundary and a listing becomes a scatter-gather.
- **Keep binary keys and match with `BinaryEquals`.** IAM cannot match a binary prefix, so a policy would have to list every partition.
- **A change log per tenant.** One exporter and one policy watch per scope would have to follow many logs, and an ordering across a scope's tenants would be lost.
- **Rewrite existing tables in place.** The owner excluded it; a table keeps the layout it was made with.
