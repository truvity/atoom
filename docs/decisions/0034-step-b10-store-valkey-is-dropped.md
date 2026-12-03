# 0034. Step B10, `store/valkey`, is dropped: no consumer keeps its sessions in Valkey

Status: proposed, 2026-12-03, with one choice for the owner below. If it is taken as recommended, this record partly supersedes [0012](0012-store-durability.md): the second of its new drivers, `store/valkey`, with its durability per deployment and its rule of one hash slot per session.

## Context

[Record 0012](0012-store-durability.md) named two new store drivers, `store/postgres` and then `store/valkey`, and gave Valkey its durability (`strict` on one node with the append-only file synced on every write, `lossy` with asynchronous replication) and a rule for transactions (one hash slot per session). The [plan](../plan.md) carries it as step B10, "Valkey-backed sessions", and the [packages](../packages.md) and the [store port](../../store/docs/store-port.md) list it as planned.

Since then the consumers have settled where their sessions live:

- **session keeps its sessions in DynamoDB through the store port** (the group's plan, 2026-12-03), through `store/dynamodb`, which is built. A lost session means a new sign-in, so it accepts any durability ([0012](0012-store-durability.md)); `store/dynamodb` is `strict` anyway.
- **A sign-in service of the group** (a Go host of `key/awskms`, the `seal` block, `store/dynamodb`, `transport/nats`, `source/file` and `source/appconfig`) keeps its state in DynamoDB through the store port as well, with PostgreSQL later through `store/postgres`, which is built ([0029](0029-the-postgres-store-driver.md)).
- **sluis core** binds `store/rqlite`, `store/postgres` or `store/dynamodb` by its shape. The only Valkey in the group's history is the store of an older shape's sessions (an older proxy, and the legacy adapter of sluis v1 until its migration); nothing in sluis's next shape binds it.

No consumer names Valkey now. A driver without a consumer is a driver that the kit, the release and the packages carry for nothing ([0021](0021-drivers-know-no-deployment-shapes.md): the host decides, and no host has decided for it).

## Decision

1. **Step B10 is dropped from the plan.** No `store/valkey` is built in the blocks phase.
2. **The pages stop naming it as planned:** the row of the store port's table of drivers, the planned row of the packages and the line of the repository's README. The plan keeps the step number, marked dropped with a link here, so that the numbers of the other steps do not move.
3. **0012's rule stands for every other driver.** A store driver declares its durability, and a consumer refuses a weaker one. What 0012 said of Valkey alone (append-only file, asynchronous replication, one hash slot per session) is kept in this record as research, not as a plan.
4. **A Valkey driver can come back** with a record of its own, when a consumer is named that needs it; it then starts from the store kit and from what 0012 found.

## Choice for the owner

**Q1. What becomes of B10.**

- **A. Drop B10 now** (rules 1 to 4). Pros: the plan and the pages name only what a consumer waits for; no planned row suggests a driver nobody will build. Cons: a consumer that later wants Valkey starts with a record of its own.
- **B. Keep B10 as backlog, with no date and no place in the order.** Pros: the step stays visible. Cons: a planned row with no consumer, against the rule that a step serves someone; the pages keep naming a driver as "planned" that is not.
- **Recommendation: A.**

## Consequences

- With A: the plan's B10 row says "dropped, record 0034"; the store port's and the packages' planned rows for Valkey go, and the README stops listing Valkey among the planned stores, in the pull request that marks this record accepted. No code, contract or release changes.
- [0012](0012-store-durability.md) gains a note in its status: partly superseded by 0034, for its Valkey item.
- The blocks phase after B7 is B11 and B15.

## What is not decided here

- Whether a session's store ever needs a cache in front of it. That is the host's design, not a driver of atoom.
- The order of B11 and B15 against each other.

## Roads not taken

- **Build `store/valkey` for completeness.** A driver, its kit run, its packages and its image to keep, with no host to prove it in.
- **Keep B10 and name session as its consumer.** session keeps its sessions in DynamoDB; the plan would name a consumer that does not wait for the step.
