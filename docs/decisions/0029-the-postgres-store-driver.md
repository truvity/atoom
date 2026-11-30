# 0029. The PostgreSQL store driver: its tables, its guard, its change log and its connection

Status: accepted, 2026-11-30 (the owner's answers: 1 A, 2 A, 3 A, 4 A, 5 A, each the recommended option; step B6 of the [plan](../plan.md); the driver is built on them, in its own pull request)

## Context

Step B6 is `store/postgres`, the item port on PostgreSQL, which sluis's core needs on Kubernetes on a CloudNativePG cluster (sluis's roadmap, "Core: kubernetes"; sluis ADR 0005, "Engines"). The contract fixes what the driver must do: the store port ([store-port.md](../../store/docs/store-port.md)), the kit ([suite](../../store/conformance/docs/suite.md)), `strict` durability ([0012](0012-store-durability.md)), and a driver that knows no deployment shape ([0021](0021-drivers-know-no-deployment-shapes.md)). sluis ADR 0005 adds that the change log is the part to get right: watch, the exporter and every reader depend on it.

The contract does not fix how a driver maps it onto PostgreSQL. Five choices were open, and each one is visible to a host: in the roles it grants, in what it deploys, or in what a reader of the log may rely on.

## Options and the owner's picks

The owner took the recommended option of each choice (2026-11-30): 1 A, 2 A, 3 A, 4 A, 5 A. The other options are kept as they were put.

### 1. Tables

- **(A, recommended, taken) One set of tables per store, in a PostgreSQL schema the host names** (`--schema`, default `atoom_store`): `items`, `entries` (one row per index entry), `log` and a one-row `meta`. Two stores of one host (sluis's durable and temp ports) are two schemas or two databases; the host decides, and the driver knows neither name.
- (B) A table per kind. Rejected: the driver never knows what a kind is ([store-port.md](../../store/docs/store-port.md)).
- (C) One table of items with the index entries as a `jsonb` column. Not taken: a query by index entry would read JSON on every row, and the entries would not be a real index.

### 2. The version guard

- **(A, recommended, taken) READ COMMITTED, and a transaction-scoped advisory lock for every key a `Transact` names**, taken in one sorted order before anything is read. The conditions are checked on what is read under the locks, then the deletes and the puts run. A key that is absent is locked as well as one that is there, so two takers racing to create a key have one winner, and the sorted order leaves no deadlock between two transactions.
- (B) SERIALIZABLE, and a retry of every transaction that PostgreSQL aborts with a serialization failure. Simpler SQL, but takers that race on one key spend retries, and the outcome under contention depends on PostgreSQL's predicate locks rather than on the driver.
- (C) `SELECT … FOR UPDATE` on the rows of the keys. It cannot lock a key that is absent, so a create needs a second path (`INSERT … ON CONFLICT`) and the two paths must agree.

### 3. The change log

- **(A, recommended, taken) A sequence counter in the `meta` row, raised in the transaction that writes the row.** The first log row of a transaction locks the counter until its commit, so the transactions that log commit in the order of their sequences, and a reader that sees sequence n sees every sequence below it. The log has no gaps and needs no wait. The cost: transactions that write log rows run one at a time at their commit, which is fine for the rate of a sign-in service.
- (B) A PostgreSQL `SEQUENCE`, and a tail that holds back behind the transactions still in flight (`pg_snapshot_xmin`). Concurrent, but sequences commit out of order, the tail must reason about snapshots, and a long transaction stalls every reader.
- (C) Logical decoding. It needs a replication role and a slot that the host must manage and that keeps WAL while a reader is away; a driver should not ask for it.

A tail polls the log every 200 ms, as the rqlite driver does. `LISTEN`/`NOTIFY` can shorten that later without a change of the contract.

### 4. The connection and its durability

- **(A, recommended, taken) The host gives a libpq connection string (`--dsn`, or the `PG*` variables) or explicit settings, with TLS client certificates** (`--tls-ca`, `--tls-cert`, `--tls-key`; `verify-full`), as CloudNativePG issues them. The certificate and key files are read again at each new connection, so a rotated certificate is used without a restart. A password, when there is one, comes from a file read at each connection. The driver pins pgx below 5.13.0: from 5.13.0 pgx keeps a file-backed client certificate outside `TLSConfig`, so a caller that replaces `TLSConfig` silently drops it; the driver builds its own `TLSConfig` with the certificate in it, and a test holds the certificate to the handshake.
- (B) IAM authentication for Aurora or RDS. Later, as a token source the host passes; nothing in (A) prevents it.

`strict` holds when an acknowledged commit survives a crash and a failover. The driver sets `synchronous_commit = on` on its sessions and refuses a server with `fsync` off. That a failover keeps acknowledged writes is the cluster's: CloudNativePG with a synchronous standby (`minSyncReplicas` of 1 or more). The driver cannot tell how a cluster is deployed, so the store page says this as a requirement on the host, as the rqlite page says how to run Raft.

A linearizable read is a read on the primary: the driver refuses one (`unavailable`) on a server in recovery, a standby. A deposed primary that is cut off from its cluster is fenced by the operator; the residual time before that is the operator's, and is stated on the driver's page.

### 5. Who makes the tables

- **(A, recommended, taken) The driver makes its schema idempotently when it starts** (one transaction under an advisory lock, so several replicas may start at once), checks the version of the schema, and migrates no data, as the rqlite driver does. `store-postgres schema` prints the same SQL for a host whose role may not create tables.
- (B) Only documented SQL. Every host would run it by hand before the first start.

## Consequences

- The driver is Go only. The language is a choice per driver ([0002](0002-ports-and-drivers-over-connectrpc.md)); on Kubernetes the driver runs as a sidecar behind its socket, so a Rust host such as sluis's store@ reaches it there, and a Go host may link it.
- The kit runs against a real PostgreSQL in a container in `tools/scripts/conformance-store.sh`, with `--durability strict`, and the driver's own tests kill the server and find every acknowledged write after the restart.
- A host adopts the driver with a schema per store, a role that owns it, a client certificate, and a synchronous standby where it needs `strict` across a failover.

## Roads not taken

The options above that are not recommended, with their reasons.
