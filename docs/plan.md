# The plan

What is built and what comes next. The decisions behind it are the [records](decisions/README.md) (0008 to 0013 for the blocks phase). The plan by which ports and drivers moved out of sluis is history: [archive](archive/README.md).

## Built

atoom 0.16.1 is the latest release (2026-12-11); the [changelog](../CHANGELOG.md) and the tags are the source of the current version, and the changes on `master` since it are under "Unreleased" there. 0.2.0 was the first release with every port below. It holds:

- the types every port speaks, [common](../common/README.md), and the socket host with its caller guard and the call context, [socket](../socket/README.md);
- seven ports, each with a contract, Go and Rust stubs, a page and a conformance kit: [key](../key/README.md), [store](../store/README.md), [source](../source/README.md), [blob](../blob/README.md), [transport](../transport/README.md), [index](../index/README.md) and [destination](../destination/README.md) ([architecture](architecture.md#ports));
- thirteen drivers, each released as a tarball, a `.deb` and an `.rpm` package and an OCI image ([packages](packages.md));
- the release flow ([releasing](release.md)) and the dependency checks (`just check`).

Built since 0.2.0, by release:

- **0.3.0:** B1 (the in-process helper of `socket`, [in process](../socket/docs/in-process.md)), B2 (the Go `source/file`, [its page](../source/file/docs/go.md)) and B13 (the key port takes any purpose a host declares, [the key port](../key/docs/key-port.md#the-declaration-of-purposes)).
- **0.4.0:** B3 (the durability of a store driver, [the store port](../store/docs/store-port.md#capabilities)) and B4, the [`seal` block](../blocks/seal/docs/seal-block.md), with its kit and the Go in-process helper `socket.InProcess`.
- **0.5.0:** B5, the Cedar loader [`policy`](../policy/README.md) in Go and Rust with the signed bundle, the loading rules and the decision test set ([record 0019](decisions/0019-the-policy-bundle-and-its-loader.md)).
- **0.6.0:** B8a, the [`token` block](../blocks/token/docs/token-block.md) ([record 0020](decisions/0020-the-token-block-is-stateless.md)): compact JWS signed by purpose through `seal`, the key set with a kid rule per purpose and the host's keys, verification, Rust stubs and a thin main released as `atoom-block-token`, its kit, and `key/route`, a key-port client that routes by purpose.
- **0.7.0 (breaking):** the drivers know no deployment shapes ([record 0021](decisions/0021-drivers-know-no-deployment-shapes.md)): `key/software` loses its environments and production floor, `key/yubikeypiv` takes `AllowFactoryDefaults` in place of its environments; and B14, the header `Atoom-Correlation-Id` with a dual-read window, is folded in.
- **0.8.0:** the first parts of B9 ([record 0023](decisions/0023-session-to-done-first.md)): the Go [`source/appconfig`](../source/appconfig/README.md), the source port over AWS AppConfig, `POLL`, for session's site file and policy bundle on Lambda; the Go [`transport/nats`](../transport/nats/README.md), the transport port over NATS JetStream, in process, for session's audit records on its first site; the Go [`transport/sqs`](../transport/sqs/README.md), the transport port over an SQS FIFO queue, in process, for audit on Lambda (session's step 5); and the transport kit's redelivery and duplicate case.
- **0.9.0 (breaking):** B12, the generic blob, transport and index contracts ([record 0025](decisions/0025-generic-blob-transport-and-index.md)): the host's blob pointers, `transport.Message{id, payload}`, `atoom.index.v1alpha2` with the host's declaration of kinds and columns, and the Go [`blob/s3`](../blob/s3/README.md); `just check-vocabulary` keeps audit's names out of the three contracts.
- **0.10.0 to 0.12.0:** no step of the blocks phase; driver work in between (the [changelog](../CHANGELOG.md)).
- **0.13.0:** the rest of B9, the Go [`source/ssm`](../source/ssm/README.md); B6, the Go [`store/postgres`](../store/postgres/README.md); B16 in Go, the network listener of [socket](socket-guard.md#the-network-listener-go); and the first slices of B7, the [`state` block](../blocks/state/README.md).
- **0.14.0:** the shared library `signed` (removed by [record 0052](decisions/0052-configuration-is-never-signed-and-the-signed-mode-is-removed.md)), the signed document's verifier moved out of `policy` ([record 0032](decisions/0032-signed-config-and-secrets-in-the-state-block.md)); the third slice of B7, signed config and secrets in the `state` block; the rules hook's allow to the caller's own ids ([record 0031](decisions/0031-an-allow-to-the-callers-own-ids.md)); and B14 done, the old correlation header name no longer read (breaking, [call context](call-context.md)).
- **0.15.0:** the Lambda extension zips of nine drivers ([record 0038](decisions/0038-how-a-driver-runs-as-a-lambda-extension.md), the last of B9); the thin main `block-state` and the counters of the `state` block (B7, [record 0041](decisions/0041-the-counters-of-the-state-block.md)); the network listener of `socket` in Rust (B16); and fixes in `key/software`, `key/usbccid`, `key/pivattest` and `socket` ([changelog](../CHANGELOG.md)).
- **0.16.0:**
  - an idempotency key on `Add` and `Count`, so that a repeat adds nothing and answers the first answer ([record 0044](decisions/0044-an-idempotency-key-on-add-and-count.md));
  - `store/scoped`, a handler of the item port that keeps one tenant to one key prefix ([record 0043](decisions/0043-a-scoped-handler-of-the-item-port.md));
  - the Go module `driver`, the registry in which a host binds drivers by name ([record 0037](decisions/0037-driver-selection-and-registration.md));
  - the lease form of a temp kind in the `state` block, whose version only grows ([record 0042](decisions/0042-the-lease-form-of-a-temp-kind.md));
  - the first slice of the YubiKey driver `key/yubikey` (B17), with the PIN and touch policies of a card key and the model of them in `key/pivattest/pivtest`.
- **0.16.1:** the release bot cuts the tag of a release ([record 0045](decisions/0045-release-tags-are-cut-by-the-release-bot.md)); the release uploads its assets in batches and tries a refused batch once more; the Go toolchain is go1.27.5, for two standard-library advisories. v0.16.0 has no GitHub release, because its release step hit GitHub's secondary rate limit; its tags, Go modules and images are published.

On `master`, not yet released (2026-12-11): `Rewrap` of the `seal` block can also remove the wraps of the recipients that are no longer listed ([changelog](../CHANGELOG.md)). Not built: the block `export`, the rest of the block `state`, the rest of `key/yubikey`, and the drivers marked planned.

On `master` for the next release (breaking): no configuration is signed ([record 0052](decisions/0052-configuration-is-never-signed-and-the-signed-mode-is-removed.md)). `policy` and the `state` block read the plain document their source serves, with no publisher, no signature and no `seq` floor; the signed mode, `GetSignedConfig` and the shared library `signed` are removed, and the strict JSON reader is the shared library [`strictjson`](../strictjson/README.md). `ConfigBinding::trusted_source` and `config::check_dir_with_trust` of the state block stay one minor release as deprecated names of the plain path.

[quota](https://github.com/truvity/quota) is a block that lives in its own repository, built over the store port (not over the counters of the `state` block), with url-shortener as its first consumer. It moves into atoom at its second consumer ([0008](decisions/0008-blocks.md)).

## The blocks phase

Each step is one pull request or a few. The sluis and session pull requests that adopt a step are theirs, and follow the release of the step. The built steps come first (B14 is built in 0.7.0); the rest is in the order of [record 0023](decisions/0023-session-to-done-first.md) (owner direction of 2026-11-25: session to done first, with the atoom work it depends on), which supersedes the order of [record 0022](decisions/0022-the-blocks-order-after-0-7-0.md): B9, session's parts first (`source/appconfig`, `transport/nats`, `transport/sqs`), then B8b, B12, B6, B7, and then B10, B11 and B15 (the owner's decision of 2026-11-25 puts B12 before B6, [record 0025](decisions/0025-generic-blob-transport-and-index.md)).

| Step | What | Why first |
| --- | --- | --- |
| B1 | `socket`: the in-process helper in Rust (the probe of [0009](decisions/0009-connectrpc-in-process.md) becomes its test); the Go in-process helper documented next to it | Every block and in-process consumer uses it |
| B2 | `source/file` in Go, passing the source kit | session reads its site file and policy bundle in-process |
| B3 | `Capabilities` gains `durability` ([0012](decisions/0012-store-durability.md)); every store driver declares it (built: `strict` for dynamodb and rqlite, `lossy` for memory, [record 0017](decisions/0017-the-memory-store-is-lossy.md)) | session and sluis choose bindings by it |
| B13 | The key port takes any purpose a host declares (below; built) | `seal` declares its own purposes |
| B4 | `seal` block in Go, moved from sluis key@ ([0013](decisions/0013-what-moves-from-sluis.md): sluis 0006 and the storage part of 0047), with its kit over the memory drivers; it declares its purposes (built: [blocks/seal](../blocks/seal/README.md), with the seal limit and the compromised generations of the owner's decision B-2 A; sluis's wraps move once into its layout, B-3 B; one wrap method on every installation shape and no symmetric mode, [record 0040](decisions/0040-one-wrap-method-for-the-seal-block.md)) | session seals with it; sluis key@ becomes its host |
| B5 | The Cedar loading rules, the signed bundle format, loaders in Go and Rust, and the decision test set ([0011](decisions/0011-cedar-as-a-library.md); built: [policy](../policy/README.md), [record 0019](decisions/0019-the-policy-bundle-and-its-loader.md): sluis's signed-config format with the kind `PolicyBundle`, cedar-go and cedar-policy, the known gaps of cedar-go listed in the test set) | session, sluis and audit load policies the same way |
| B8a | `token` block in Go, stateless ([0020](decisions/0020-the-token-block-is-stateless.md); built: [blocks/token](../blocks/token/README.md)): signs through `seal` (the owner's answer, with `key/route` for a driver per purpose), a key set of the current keys and the keys the host hands in with their `x5c`, a kid rule per purpose, `key_id` or the RFC 7638 thumbprint, Rust stubs and a thin main for sluis's Rust `signer` | session's signed client assertions and identity header; sluis signer |
| B14 | The header `Atoom-Correlation-Id` (below; built in 0.7.0, [record 0021](decisions/0021-drivers-know-no-deployment-shapes.md)): a server reads it first and `Sluis-Correlation-Id` after it for the 0.7.x releases; a client sends the new name only. Status: done; the old name was read from 0.7.0 to 0.13.0 and is dropped since 0.14.0 | a neutral name on a shared contract |
| B9 | session's parts first ([0023](decisions/0023-session-to-done-first.md)): the Go `source/appconfig`, the Go `transport/nats` and the Go `transport/sqs`, each with the transport kit's redelivery case; then `source/ssm` and the Lambda extension zips of the drivers ([0010](decisions/0010-distribution-per-driver-and-lambda.md)). Status: all released (0.8.0, 0.13.0, 0.15.0); the facts are under the table, in [B9 in detail](#b9-in-detail) | session's first site (`transport/nats`) and step 5 (to done first, [0023](decisions/0023-session-to-done-first.md)); audit on Lambda; sluis core on Lambda |
| B8b | The rotation ring of the `token` block: which keys a key set holds besides the current ones, a key published before it signs and kept after it stops, revocations, keys per node; designed against sluis's `SigningRing` ([0020](decisions/0020-the-token-block-is-stateless.md)). Status: designed in [0024](decisions/0024-the-rotation-ring-of-the-token-block.md) and built, released in 0.8.0: slots of the seal block, the states, one ring item on the store port, `Ring`, `Reconcile`, `Revoke`, `ConfirmPublished` | the last atoom step session waits for: before its first site that rotates a signing key (session records 0019 and 0025); sluis's ring moves out of `signer` |
| B12 | Generic blob, transport and index contracts (below). Status: designed in [0025](decisions/0025-generic-blob-transport-and-index.md), accepted, built in 0.9.0; with the Go `blob/s3`, a driver a host mounts in process (moved from B9 by the owner's decision, for audit's writer): S3 conditional writes for the write-once create and the pointers | audit's model leaves atoom (owner principle: atoom knows no product, [0021](decisions/0021-drivers-know-no-deployment-shapes.md)); before B15, so that the new backends implement the generic contracts |
| B16 | A network listener for `socket`: TLS 1.3 with server certificates reloaded from files, an authenticator hook before the message is decoded, a caller identity beside `Peer`, a built-in verifier of projected Kubernetes ServiceAccount tokens against the issuer's key set, and a matching client (below). Status: designed in [0027](decisions/0027-a-network-listener-with-tls-and-workload-identity.md), accepted, built in Go (`socket.ServeTLS`, `socket.DialTLS`, `socket/satoken`, `socket/spiffe`, `socket/sockettest`; [socket guard](socket-guard.md#the-network-listener-go)), released in 0.13.0. Go first; the Rust half (`serve_tls`, `dial_tls`, `satoken`, [socket guard](socket-guard.md#the-network-listener-rust)) built, released in 0.15.0, without SPIFFE | audit's seal host runs in a pod of its own on Kubernetes, and its writer reaches it over the network (owner, 2026-11-30); sluis's Kubernetes runtime later, in Rust |
| B6 | `store/postgres` (released in 0.13.0: [its page](../store/postgres/README.md); its tables, version guard, change log and connection are accepted in [0029](decisions/0029-the-postgres-store-driver.md)): the item port on PostgreSQL in Go, a library and a thin main, `strict`, with the change log; it passes the store kit against a real PostgreSQL and a crash test | sluis core on Kubernetes |
| B7 | `state` block in Rust, moved from sluis store@ (sluis 0005), with the registry of kinds that any product extends ([0008](decisions/0008-blocks.md)). Status: designed in [0028](decisions/0028-the-state-block-and-its-registry-of-kinds.md), accepted (the owner asked on 2026-11-30 to move it forward): the mechanics first, then the thin main and the counters of sluis's limit check, with a call `Add` on the store port. Built and released in slices, 0.13.0 to 0.15.0; the facts are under the table, in [B7 in detail](#b7-in-detail) | sluis store@ becomes its host; audit declares its kinds |
| B10 | `store/valkey`. Status: dropped, record [0034](decisions/0034-step-b10-store-valkey-is-dropped.md) (accepted: no consumer keeps its sessions in Valkey; session's are in DynamoDB through the store port) | Valkey-backed sessions |
| B11 | `export` block, the mechanics of sluis's exporter@ over the `state` block and the `destination` port; the host builds the documents. Status: designed, accepted: record [0035](decisions/0035-the-export-block.md); built when a second consumer is named | sluis exporter@ |
| B15 | The drivers `index/rqlite` and `index/postgres` (below; `transport/nats` moved into B9, [0023](decisions/0023-session-to-done-first.md)) | audit's search on more backends |
| B17 | The YubiKey driver over direct USB beside `key/yubikeypiv`, `key/yubikey` (0026's working name `key/pivusb` replaced), with its card contract `CardService` in `atoom.key.card.v1alpha1`, over `key/usbccid` and `key/pivattest`. Status: designed in [0026](decisions/0026-one-yubikey-driver-over-direct-usb.md) and [0033](decisions/0033-the-card-driver-lives-in-atoom.md), accepted. First slice built: the library `key/yubikey` serves `KeyStoreService` and `UnlockService` (ES256, ES384, ECDH-P384; the declared PIN and touch policies, made and held strictly to the attestation; the search by serial; `PinHold` and `Lock`), tested over `pivtest` and `usbccidtest`; next: `CardService`, RSA, the PIN release, the thin main with its release row and udev rule | a host that keeps a root key on two cards, with a person present for every use; then `key/yubikeypiv` and the last cgo build go |

### B9 in detail

- **`source/appconfig`** (released in 0.8.0: [its page](../source/appconfig/README.md)): the source port over AWS AppConfig, `POLL`, chosen before SSM for the size of a signed document and AppConfig's refresh.
- **`transport/nats`** (released in 0.8.0: [its page](../transport/nats/README.md)): moved from B15, with the owner's agreement. session's first site sends its audit records through NATS JetStream on the cluster, in process, as Lambda does through SQS; publish is deduplicated by `Nats-Msg-Id`, the consumer is durable, and the host's credentials are an option.
- **`transport/sqs`** (released in 0.8.0: [its page](../transport/sqs/README.md)): a Go driver that a Lambda host mounts in process. Audit on Lambda emits through it, with no spool sidecar as a Lambda extension ([0022](decisions/0022-the-blocks-order-after-0-7-0.md)).
- **The kit's redelivery and duplicate case** (released in 0.8.0): SQS delivers at least once, so the driver and the transport kit prove that a usage-class message (truvity/audit record 0006: never dropped, counted once) survives redelivery as exactly one record, through the writer's dedup by message id.
- **`source/ssm`** (released in 0.13.0: [its page](../source/ssm/README.md)): `NONE`, a secret source and small values; each read is one `GetParameter` with decryption, and the label is the parameter's version and modification time.
- **The Lambda extension zips** of the drivers whose language differs from their function's, the column of [packages](packages.md) (released in 0.15.0: [record 0038](decisions/0038-how-a-driver-runs-as-a-lambda-extension.md)): an extension mode in the thin main with its flags in `ATOOM_<ID>_ARGS`, one file in the zip, arm64 only, reproducible. They are untested on real Lambda, a later step that needs an owner go.
- **No zip for an in-process Go driver:** a Go function links it, so session's step 5 needs no packaging from atoom.

### B7 in detail

- **0.13.0, the first slice, the skeleton** ([blocks/state](../blocks/state/README.md)): the contract, the registry and its merge, the hooks, `Get`, `Write` and `Describe` over the store port, the typed clients, and the first kit cases over `store/memory`.
- **0.13.0, the second slice, `List` and `Watch`:** page tokens, the self-scoped listing, the resume point and its epoch, bookmarks, the catching-up claim, the watch limit, the Rust watch loop, `List` in the Go client, and their kit cases.
- **0.14.0, the rules hook's allow to the caller's own ids** ([0031](decisions/0031-an-allow-to-the-callers-own-ids.md)).
- **0.14.0, the third slice, the signed config and the secrets** ([0032](decisions/0032-signed-config-and-secrets-in-the-state-block.md)):
  - the verifier moved to the shared library `signed` (removed by record 0052);
  - config items as JSON, parsed into each kind's declared Protobuf message, validated with its protovalidate rules and served as its bytes;
  - the snapshot all or nothing, the reload, `GetSignedConfig` and the offline check;
  - secrets read by the derived name `<segment>--<id>`;
  - their kit cases.
- **0.15.0, the thin main `block-state`:** the block on a UNIX socket over drivers on sockets, its declarations, publishers and rules file, the caller named by the socket guard's uid, `check`, the release row `atoom-block-state`, and its kit cases against its socket.
- **0.15.0, the counters** ([0041](decisions/0041-the-counters-of-the-state-block.md)):
  - the class `counter`, kept by the temp or the durable binding by its TTL;
  - the verb `Count` over the store port's `Add`, refused at the ceiling with no value;
  - `Item.counter` on `Get` and `List`;
  - the start refused over a store without counters;
  - `count` in the Rust and Go clients and in the rules file;
  - their kit cases.

Audit is not here: it is the product of `truvity/audit`, built on these ports. The steps B12 and B15 serve it, and B13 and B14 serve every consumer.

## The new steps

Each breaks a contract that is `v1alpha1`, so each raises the minor version of the repository ([0015](decisions/0015-versioning-and-consumption.md)) and is announced in the changelog. The documentation already describes the target state and marks what is built.

### B12. Generic blob, transport and index (record 0013; built in 0.9.0)

The design is [record 0025](decisions/0025-generic-blob-transport-and-index.md) (accepted) and it is built: the notes below are the step as first written, and the record says what was built.

- **blob:** the contract names no pointer. The host declares the pointer paths when it starts the driver (today the last segment must be `checkpoint` or `writer-state`). The `fs` drivers take the declared names as a flag or an option.
- **transport:** the message type loses its audit name (`AuditMessage`) and its `usage` field. A message is an id and opaque payload bytes. Field names change: the exact names are settled in the pull request.
- **index:** `LogRef`, the log kinds and the fixed columns lose their audit meaning. The fixed columns shrink to what any log has (tenant, hash, sequence number, time, record id); the host declares more columns and which are searchable, and which log kinds have an index. The `sqlite` driver reads the declaration.
- The kits change with the contracts. truvity/audit and sluis adapt in their next change.
- Done when: no field, message or constant of these three ports names audit, and the three pages need no "planned" note for it.

### B13. The key port takes any purpose a host declares (record 0008; built)

- The contract holds no list of purposes. The host declares each purpose it uses, a name with its algorithm (`ES256`, `ES384`, `RS256` or `ECDH-P384`) and the operations it allows, to the driver it starts: `Options.Purposes` in Go (`purpose.Declaration`, in the module `key`) or `--purposes FILE` on a thin main. `key/software`, `key/awskms` and `key/yubikeypiv` serve those names and refuse every other (`purpose`), and keep a purpose's algorithm for life. `Capabilities` gains the list of the declared purposes (an additive field of `v1alpha1`).
- The card driver maps a purpose to a slot through `slotplan`: the slot the host names (since 0.7.0, [record 0021](decisions/0021-drivers-know-no-deployment-shapes.md), no slot is taken from `slotplan.Reference`, the reference map of sluis, which `purpose.Reference()` carries). `ES256` and `ES384` are available for every host-declared purpose on all three drivers.
- The kit declares its own purposes for its cases (`conformance.Declaration()`, `key-conformance --print-declaration`) and relies on no closed list.
- `Sign` still returns DER. A JWS wants the raw `r||s`: the helper `key/signature` (`DERToRaw`, `RawToDER`) converts, and the kit verifies the raw form of every ECDSA signature ([DER and raw signatures](../key/docs/algorithms.md#der-and-raw-signatures)).
- The owner settled the signature contract on this step ([record 0016](decisions/0016-the-key-port-signs-digests.md)): the port signs digests only, and a digest of another length than the algorithm's is refused in every driver (kit cases for each algorithm); signatures stay DER (ECDSA) and the octet string (RS256), public keys SPKI DER, with no low-S normalisation; envelope formats (JWS raw `r||s`, SSH, OpenPGP, CMS) belong to the blocks that build them; `SignResponse` and `PublicKeyResponse` return a `key_id` naming the key (additive), which the kit checks; the software driver signs with RFC 6979 nonces, and no test compares signature bytes.
- `purpose.Reference()` is the declaration of sluis, the purposes that the drivers held in closed lists before; a host that wants them as they were passes it. sluis adopts this at its next pin of atoom (the changes are in the pull request).
- Done when: a host declares a purpose that no driver knew, and the kit passes. The kit's own purposes are such names.

### B14. `Atoom-Correlation-Id` (record 0009; built in 0.7.0; done, the old name dropped after 0.13.0)

- The constant `call::HEADER_CORRELATION` (Rust) and `call.HeaderCorrelation` (Go) become `Atoom-Correlation-Id`.
- A server reads the new name first and accepts `Sluis-Correlation-Id` for one release. A client sends the new name only.
- The tests of the call context cover both names. The old name is removed in the release after.
- sluis follows in its own change; it makes and echoes the id at its entry.
- Done when: a call with either name reaches the handler with the id, and the second release drops the old name.

### B15. More backends for audit (record 0010; `transport/nats` moved into B9 by record 0023)

- `index/rqlite`: the index on rqlite, for an index that several nodes serve.
- `index/postgres`: the index on PostgreSQL, with row-level security per tenant.
- Each passes its port's kit and ships in every form it can run in. They come after B12, so that they implement the generic contracts.

### B16. A network listener for the socket: TLS and workload identity (record 0027; designed, accepted, built in Go, released in 0.13.0; the Rust half built, released in 0.15.0)

The design is [record 0027](decisions/0027-a-network-listener-with-tls-and-workload-identity.md) (accepted).

- **Listener:** `socket.ServeTLS` beside `socket.Serve`, the same handler behind the same guard (deny handlers, default deadline, correlation id, `OnRefused`); TLS 1.3, the server certificate and key from files, reloaded on rotation.
- **Identity:** an authenticator runs before the message is decoded and puts a `Caller` in the context (a UNIX peer or a workload, `sa:<namespace>/<name>`); `AllowCaller` is the host's rule on both listeners. `Peer`, `PeerFromContext` and `AllowFunc` do not change.
- **Token:** a projected Kubernetes ServiceAccount token (`Authorization: Bearer`), verified in the process: issuer, audience, time and lifetime, the `kubernetes.io` claims and the pod binding, against the issuer's key set, cached and refreshed. The token block is not reused: it requires a `typ` header, which these tokens lack.
- **Client:** `socket.DialTLS` with a CA file, an optional server name, and the token read from its file at each call.
- **Languages:** Go first (audit-seal and audit-writer are Go); the Rust half is a step of its own when sluis needs it. Built and released in 0.15.0: `serve_tls`, `dial_tls`, `satoken`, `Caller` and `Allow::check_caller`, `cli::TlsArgs` and the test support ([socket guard](socket-guard.md#the-network-listener-rust)); left in Rust: the SPIFFE authenticator and a client certificate.
- **SPIFFE:** workload certificates (mTLS) behind the same hook, after the tokens. Next: the ID form follows the owner's canonical workload name, `spiffe://<trust-domain>/k8s/<cluster>/ns/<namespace>/sa/<sa>`, a breaking change of the next minor version ([record 0047](decisions/0047-socket-spiffe-follows-the-canonical-workload-name-form.md), accepted, owner decision 2026-12-15; built in [pull request #196](https://github.com/truvity/atoom/pull/196)).
- Done when: audit-seal serves the seal port on TCP and decides by the workload identity of its callers, and the network cases of the guard's tests pass. The release is a minor one, named for the step.
- Built: the network cases of the guard's tests pass (`socket/tls_test.go`, `socket/tls_token_test.go`, `socket/tls_spiffe_test.go`, and the verifiers' own tests), and the seal kit runs once through the listener (`blocks/seal/network_test.go`). Released in 0.13.0. What is left: audit-seal serving the seal port on TCP, which is audit's.

## session as a consumer

[truvity/session](https://github.com/truvity/session) is the single login component of an installation: browser sessions, where the cookie holds only a session id, and bearer callers, for every site of the installation. The owner decided on 2026-12-08 that it is built on atoom, and that atoom is asked for what is missing; the decision is session's record 0041 ([pull request 51](https://github.com/truvity/session/pull/51)), and its asks are numbered A1 to A11 there. session is a consumer and keeps its contract ([record 0006 of session](https://github.com/truvity/session/blob/master/docs/decisions/0006-built-on-atoom.md)); atoom knows no product ([record 0021](decisions/0021-drivers-know-no-deployment-shapes.md)). This section is where atoom's side of that list is kept.

**What session uses.** The packages at v0.15.0 (read from its `go.mod` on 2026-12-08): `common`, `socket` (the in-process helper, `socket.InProcess`), `key` with `key/route`, `key/software` and `key/awskms`, `store` with `store/dynamodb`, `source` with `source/file` and `source/appconfig`, `transport` with `transport/nats` and `transport/sqs`, the blocks `seal` and `token` (with its rotation ring), the Cedar loader `policy` and `signed`. It calls each through its generated Go client, with the driver mounted in its process. It uses no Rust package yet.

**What it asks, in the order its work needs it.** Priorities are session's.

| Ask | Issue | What | Priority and why |
| --- | --- | --- | --- |
| A1 | [#96](https://github.com/truvity/atoom/issues/96) | The driver registry of [record 0037](decisions/0037-driver-selection-and-registration.md): drivers selected by name at start, a missing driver refused, `driver.Socket` for a driver in another process | High. session must pick the store, the key and the source per installation shape without a flag per driver, and every shape but the cluster on AWS needs it |
| A2 | [#161](https://github.com/truvity/atoom/issues/161), [#169](https://github.com/truvity/atoom/pull/169) | A store handler that keeps one tenant to one key prefix (`store/scoped`, [record 0043](https://github.com/truvity/atoom/blob/master/docs/decisions/0043-a-scoped-handler-of-the-item-port.md), proposed) | High, before several sites share one installation: each site's keys sit under `<site>/` |
| A3 | [#144](https://github.com/truvity/atoom/issues/144) | Measure the single-partition layout of `store/dynamodb` under load | High, before the first installation with several sites: all its sites share one table and its ceiling |
| A6 | [#164](https://github.com/truvity/atoom/issues/164) | `key/yubikey`: the card service, the PIN release, a thin main, and how a Go host holds the PIN for unattended signing | High for the core-node shape (below) |
| A4 | [#162](https://github.com/truvity/atoom/issues/162) | A shared remote-JWKS verifier for access tokens, taken from `socket/satoken`: the package `socket/jwks` with token profiles, and `socket/satoken` rebuilt on it ([record 0046](decisions/0046-a-shared-remote-jwks-verifier-with-token-profiles.md), accepted). Consumers: a product's gate sidecar for cloud-issued workload tokens, the audit seal host and its reader, session's bearer routes, and later the sluis exchange | Needed by 2027-01-05 (first gate consumer); built in [pull request #197](https://github.com/truvity/atoom/pull/197), released in 0.18.0. Was medium, when session's bearer routes were the one consumer |
| A5 | [#163](https://github.com/truvity/atoom/issues/163) | A Go in-process `store/memory`, and exported fakes of `key/awskms` and `source/appconfig` | Medium. session carries three doubles of atoom drivers, and a run with no container is also a shape |
| A9 | [#165](https://github.com/truvity/atoom/issues/165) | Declare a key purpose after the driver has started (optional) | Low. A new site needs new purposes; a restart is acceptable |
| A10 | [#166](https://github.com/truvity/atoom/issues/166) | A generic signed-config loader, not tied to Cedar (optional) | None: no configuration is signed ([record 0052](decisions/0052-configuration-is-never-signed-and-the-signed-mode-is-removed.md)), so session's site files are read as plain documents |
| A11 | [#167](https://github.com/truvity/atoom/issues/167), [#168](https://github.com/truvity/atoom/pull/168) | This README and this plan name the latest release and what is built | Low. The plan is what a consumer reads to decide a bump |

Two small asks of session's list have no issue yet (checked 2026-12-08): that the token ring applies its rules on every call, so that a Lambda function with no timer still drops retired keys (A7), and the ceiling of the seal block's data-key cache (A8).

**The core-node shape.** The owner decided that session also runs on the tier-0 core nodes: small arm64 boards, keys on a YubiKey, an rqlite store, systemd. It is a test shape; production on the nodes is a separate decision. session wires it from atoom's drivers as sidecars over UNIX sockets, and asks nothing of atoom beyond A1 and A6:

- **The store:** the thin main `store-rqlite` ([store/rqlite](../store/rqlite/README.md)) over an rqlite cluster, which is a Rust driver and so runs over a socket.
- **The keys:** the thin main of `key/yubikeypiv` ([key/yubikeypiv](../key/yubikeypiv/README.md)), the card driver, over its key socket. The card has one exclusive holder, and the driver that holds it on the nodes today serves another product; while the nodes are a test shape, session uses software keys: the thin main of `key/software` over its socket, the same key set on every node, and no card. A card-backed session later seals its working keys to the card of each node (more than one recipient), and each node unwraps them with its own card at start ([the slot plan](../key/slotplan/docs/slot-plan.md#session)). The pure-Go card driver `key/yubikey` (B17) is a library with no thin main and no PIN release between nodes, so the shape does not plan on it until A6.

  **Amended 2026-12-09.** The card has one exclusive holder, the driver, and on a self-hosted machine with one YubiKey that driver serves both sluis and session: one card, one key socket and the slot `9d`. The driver does no per-caller scoping, by the owner's decision of 2026-12-09. The risk is accepted ([Accepted risk](../key/slotplan/docs/slot-plan.md#accepted-risk)).
- **The audit:** the spool sidecar, `transport/spool`.
- **The first step is off the nodes, in CI,** with no card and no PIN: `rqlited`, `store-rqlite` and the `key/software` thin main over sockets, then session's conformance suite against them, measuring its memory, the latency of a check and the behaviour when the rqlite leader is killed.

## Open

- Store port parity with sluis v1 (issue [#94](https://github.com/truvity/atoom/issues/94): versioned state, time to live, compare-and-swap, watch, paging): designed, accepted: record [0036](decisions/0036-store-port-parity-with-sluis-v1.md) (an in-table change log on `store/dynamodb`, whose head caps the table's logged write rate and is load-tested by issue [#144](https://github.com/truvity/atoom/issues/144) before the watch ships; a Go helper `store/follow`).
- Driver selection and registration (issue [#96](https://github.com/truvity/atoom/issues/96): presets, the refusal of a missing driver at start, third-party drivers): designed, accepted: record [0037](decisions/0037-driver-selection-and-registration.md) (presets stay the host's; a registry the host builds, in Go first, and a check of each binding at start). Built, not yet released: the module [`driver`](../driver/README.md) (the registry, the socket entry, the check of the store, key and source ports at start, the strict settings) and the entries of `key/software`, `key/awskms`, `store/postgres` and `store/dynamodb`. Left: the entries of the other Go drivers (`blob/s3`, `source/*`, `transport/*`, `key/yubikey*`), a kit run of a third party's entry through the registry (rule 8), an entry for the network listener of `socket`, and the Rust registry (when sluis asks).
- Whether blob, transport, index and destination need a `Capabilities` call ([architecture](architecture.md#ports)): decided with the first driver that needs one.
- Whether the conformance kits are released as binaries ([0007](decisions/0007-release-management.md)).
- The Lambda extension zips (B9, [record 0038](decisions/0038-how-a-driver-runs-as-a-lambda-extension.md)) are untested on real Lambda: that test is a step of its own and needs an owner go.
