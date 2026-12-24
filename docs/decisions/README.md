# Decision records

Short records of what was decided for this repository. Each record stands alone: its status and date, the context, the decision, the consequences, and the roads not taken.

## The rule for changing a record

The records were rewritten once, in a clean state, on 2026-11-21, so that each says the current decision without the history of its amendments. From that rewrite on they are **append-only**: a decision that changes is a new record that supersedes the old one, and the old one moves to [archive/](archive/) with its number and a link to its successor. A typing error or a broken link may be fixed in place. The history before the rewrite is in git.

## Records

| Record | Decision | Date |
| --- | --- | --- |
| [0001](0001-purpose-and-name.md) | Purpose and name | 2026-11-18 |
| [0002](0002-ports-and-drivers-over-connectrpc.md) | Ports and drivers, extensible, over ConnectRPC | 2026-11-18 |
| [0003](0003-libraries-with-thin-dependencies.md) | Libraries with their own thin dependencies and documentation | 2026-11-18 |
| [0004](0004-multi-architecture.md) | Every library builds and tests on more than one architecture | 2026-11-18 |
| [0005](0005-one-version-for-the-repository.md) | One version for the whole repository | 2026-11-18 |
| [0006](0006-driver-research-lives-here.md) | Research about drivers lives here, next to the driver | 2026-11-18 |
| [0007](0007-release-management.md) | atoom releases the driver binaries, packages and images; no charts | 2026-11-20 |
| [0008](0008-blocks.md) | Blocks: contracts built from other ports | 2026-11-20 |
| [0009](0009-connectrpc-in-process.md) | Always the ConnectRPC contract, also in one process | 2026-11-20 |
| [0010](0010-distribution-per-driver-and-lambda.md) | Every driver is distributed in every shape it can run in, Lambda included | 2026-11-20 |
| [0011](0011-cedar-as-a-library.md) | Cedar is used as a library; atoom shares how policies load and the tests | 2026-11-20 |
| [0012](0012-store-durability.md) | One store interface for durable and temporary data; a driver declares its durability | 2026-11-20 |
| [0013](0013-what-moves-from-sluis.md) | What moves from sluis into atoom, and what goes to truvity/audit | 2026-11-20 |
| [0014](0014-what-atoom-proves.md) | What atoom proves, and what each consumer proves | 2026-11-19 |
| [0015](0015-versioning-and-consumption.md) | Versioning and consumption | 2026-11-21 |
| [0016](0016-the-key-port-signs-digests.md) | The key port signs digests and returns the plain signature; envelopes belong to the blocks | 2026-11-22 |
| [0017](0017-the-memory-store-is-lossy.md) | The memory store declares `lossy` (partly supersedes 0012) | 2026-11-22 |
| [0018](0018-a-hosts-rule-on-the-socket-guard.md) | The socket guard runs a host's rule and tells it of refusals; the restart back-off is socket plumbing | 2026-11-22 |
| [0019](0019-the-policy-bundle-and-its-loader.md) | The signed policy bundle, its loading rules and the loader in Go and Rust | 2026-11-24 |
| [0020](0020-the-token-block-is-stateless.md) | The token block signs through seal and is stateless; the rotation ring is a step of its own (partly supersedes 0008) | 2026-11-25 |
| [0021](0021-drivers-know-no-deployment-shapes.md) | Drivers and libraries know no deployment shapes; hosts decide | 2026-11-25 |
| [0022](0022-the-blocks-order-after-0-7-0.md) | The order of the blocks phase after 0.7.0; audit on Lambda through an in-process `transport/sqs` that survives redelivery (its order superseded by 0023) | 2026-11-25 |
| [0023](0023-session-to-done-first.md) | session to done first: B9's session parts lead the order; AppConfig before SSM; `transport/nats` joins B9; no Lambda zip for an in-process Go driver | 2026-11-25 |
| [0024](0024-the-rotation-ring-of-the-token-block.md) | The rotation ring of the token block: slots, states and a ring item on the store port | 2026-11-25 |
| [0025](0025-generic-blob-transport-and-index.md) | Generic blob, transport and index contracts: the host declares its pointers, its payload and its columns | 2026-11-25 |
| [0026](0026-one-yubikey-driver-over-direct-usb.md) | One YubiKey driver, over direct USB, with the policy declared by the host | 2026-11-26 |
| [0027](0027-a-network-listener-with-tls-and-workload-identity.md) | A network listener for the socket: TLS, and a workload-identity authenticator (Kubernetes projected ServiceAccount tokens) | 2026-11-30 |
| [0028](0028-the-state-block-and-its-registry-of-kinds.md) | The `state` block: a Rust library with a registry of kinds that each product declares, hooks for the host's rules, and counters as a later slice | 2026-11-30 |
| [0029](0029-the-postgres-store-driver.md) | The PostgreSQL store driver: its tables, its guard, its change log and its connection | 2026-11-30 |
| [0030](0030-a-kind-of-either-scope.md) | A kind of either scope: `SCOPE_EITHER`, for a kind of a tenant that is also written with none (partly supersedes 0028) | 2026-11-30 |
| [0031](0031-an-allow-to-the-callers-own-ids.md) | An allow to the caller's own ids: the rules hook of the state block narrows a call per caller, kind and verb (partly supersedes 0028) | 2026-12-01 |
| [0032](0032-signed-config-and-secrets-in-the-state-block.md) | Signed config and secrets in the state block: the shared verifier `signed`, config items as JSON typed and validated by a Protobuf message, secret names derived from the kind and the id (partly supersedes 0028) | 2026-12-02 |
| [0033](0033-the-card-driver-lives-in-atoom.md) | The card driver that a person-present host needs lives in atoom: `key/yubikey` (replaces 0026's working name `key/pivusb`), its card contract `atoom.key.card.v1alpha1` `CardService`, its choice of card by serial and a closed card (partly supersedes 0026) | 2026-12-03 |
| [0034](0034-step-b10-store-valkey-is-dropped.md) | Step B10, `store/valkey`, is dropped: no consumer keeps its sessions in Valkey (partly supersedes 0012) | 2026-12-03 |
| [0035](0035-the-export-block.md) | The `export` block: the mechanics of sluis's exporter, over the state block and the destination port, with the documents built by the host | 2026-12-03 |
| [0036](0036-store-port-parity-with-sluis-v1.md) | Store port parity with sluis v1: what the store port and the state block cover, the gaps, and a change log on DynamoDB | 2026-12-03 |
| [0037](0037-driver-selection-and-registration.md) | Driver selection and registration: a host binds drivers by name from a registry it builds, checks each binding at start, and keeps its presets | 2026-12-03 |
| [0038](0038-how-a-driver-runs-as-a-lambda-extension.md) | How a driver runs as a Lambda extension: an extension mode in the thin main (`ATOOM_<ID>_ARGS`, registered once its socket answers), one file in the zip, arm64 only, reproducible (partly supersedes 0010) | 2026-12-03 |
| [0040](0040-one-wrap-method-for-the-seal-block.md) | One wrap method for the seal block on every installation shape: ECDH P-384 through the key port, no symmetric mode, tenants kept apart by seal scopes | 2026-12-03 |
| [0041](0041-the-counters-of-the-state-block.md) | The counters of the state block: a counter kind kept in the temp or the durable store by its TTL, the verb `Count` with its ceiling, the counter read on `Item.counter`, the start refused over a store without `Add` (partly supersedes 0028) | 2026-12-04 |
| [0042](0042-the-lease-form-of-a-temp-kind.md) | The lease form of a temp kind: a version, the fencing token, that only grows, because the block keeps the expired item for a `lease_hold` the declaration names; a release by `DELETE` ends the lease and keeps the item (refines 0028) | 2026-12-06 |
| [0043](0043-a-scoped-handler-of-the-item-port.md) | A scoped handler of the item port: one tenant sees only the keys under its prefix, over any driver (accepted in part: built, the three questions at its end are open) | 2026-12-08 |
| [0044](0044-an-idempotency-key-on-add-and-count.md) | An idempotency key on `Add` and `Count`: a repeat adds nothing and answers the first answer; kept as long as the counter; a capability, never emulated (accepted) | 2026-12-10 |
| [0045](0045-release-tags-are-cut-by-the-release-bot.md) | Release tags are cut by the release bot, annotated and unsigned; the module tags are made by the release workflow; the heading of a release has the `v`; the signed hand-made tags stay as break-glass (partly supersedes 0007) | 2026-12-10 |
| [0046](0046-a-shared-remote-jwks-verifier-with-token-profiles.md) | A shared remote-JWKS verifier with token profiles: a new package `socket/jwks` of the `socket` module, standard library only; the caller sets the issuers, audience, algorithms, `typ`, lifetime and size; the fetch is hardened; `socket/satoken` is rebuilt on it (accepted) | 2026-12-15 |
| [0047](0047-socket-spiffe-follows-the-canonical-workload-name-form.md) | `socket/spiffe` follows the canonical workload name form, `spiffe://<trust-domain>/k8s/<cluster>/ns/<namespace>/sa/<sa>`, with the cluster in it; a breaking change of the next minor version (accepted; refines 0027) | 2026-12-15 |
| [0048](0048-a-root-layer-encrypt-and-decrypt-with-an-encryption-context.md) | A root layer: `Encrypt` and `Decrypt` with an encryption context (domain, installation, scope, purpose, generation), one root key per installation; a data key is one blob under the root, and card-direct stays for tier-0 hosts; a root never leaves its store (accepted; partly supersedes 0040; partly superseded by 0059) | 2026-12-16 |
| [0049](0049-keys-that-never-leave-a-store-and-the-rules-for-processes-that-hold-opened-keys.md) | Keys that never leave a store: anchor purposes sign only with non-extractable keys, by rule; where each root runs; hardening of every process that holds opened keys; a minter that cannot `Decrypt` and a server that cannot `Encrypt`; alerts on the root (accepted) | 2026-12-16 |
| [0050](0050-working-keys-are-wrapped-and-the-token-blocks-ring-mints-its-own-generations.md) | Working keys are wrapped under the root; the token block's ring gets a "wrapped pair" source and mints a generation daily; the kid is the RFC 7638 thumbprint (accepted; amends 0020 and 0024) | 2026-12-16 |
| [0051](archive/0051-configuration-trusted-by-its-delivery-path.md) | Configuration trusted by its delivery path: a host may load a plain document with no publishers and no signature (`TrustSource`), or keep the signed mode; hosts choose, and the signed mode stays (superseded by 0052; archived) | 2026-12-17 |
| [0052](0052-configuration-is-never-signed-and-the-signed-mode-is-removed.md) | Configuration is never signed: the signed mode is removed from `policy`, `atoom-policy` and the state block; a loader reads the plain document its source serves, a JWS is refused, there is no `seq` floor; `GetSignedConfig` goes; the strict JSON reader moves to `strictjson`, and `signed` is removed; one breaking minor release (accepted; supersedes 0051; partly supersedes 0019, 0031 and 0032) | 2026-12-17 |
| [0053](0053-a-block-moves-in-at-its-second-consumer-its-origin-adopts-it-and-an-unused-piece-leaves-the-release-table.md) | A block moves in at its second consumer, its origin adopts it within two of its own releases, a helper with no contract moves in at its second copy, and a piece with no consumer at two consecutive releases is marked and leaves the release table; the Lambda zip of `store/memory` leaves now (accepted; amends 0008) | 2026-12-17 |
| [0054](0054-a-cgroup-that-cannot-swap-is-a-third-memory-path.md) | A cgroup that cannot swap is a third memory path: `harden.Process` accepts a cgroup v2 whose `memory.swap.max` (its own or an ancestor's) is 0 and whose `memory.swap.current` is 0, reported `cgroup-no-swap`, re-checked by the watcher; v1 and hybrid are refused (accepted; amends 0049) | 2026-12-18 |
| [0055](0055-a-key-driver-that-opens-working-keys-hardens-its-process.md) | A key driver that opens working keys hardens its process: a key-port driver that serves a `ROOT` purpose with `decrypt` or `encrypt`, or a purpose with `agree` (the ECDH shared secret), hardens (the KMS driver's thin main, for such a declaration only; signing alone does not); a host that links one in process hardens its own `main`; both ends of the socket harden; the software driver is released for Linux only (accepted; amends 0049) | 2026-12-18 |
| [0056](0056-a-process-that-hosts-a-seal-block-hardens-and-the-token-ring-keeps-its-limits.md) | A process that hosts a seal block hardens, whatever the block is asked to do; `RevokeWrapped` takes the current and the next generation only; a wrapped pair signs on its node's own clock, an older pair stays active until its seal window ends, and a server falls back to it within `token.SealOverlap` when its seal block, behind in time, refuses the next generation; the ring compacts revoked entries, keeps at most 256 kids revoked ahead of time (the ring's own revoked keys do not count), forgets tombstones before a write fails and forgets a revoked pair after its window; a `Revoke` reaches the seal block even when the ring's write fails (accepted; amends 0024 and 0050, adds to 0049) | 2026-12-18 |
| [0057](0057-a-number-too-large-for-a-float-is-refused-by-both-readers.md) | A number too large for a 64-bit float (`1e400`) is refused by both strict JSON readers; Go parses each number to check its range, Rust already refused it; one that rounds to zero is read (refines the strict profile of 0019 and 0032) | 2026-12-18 |
| [0058](0058-the-declaration-of-purposes-is-read-strictly-and-a-der-signature-is-two-integers.md) | The declaration of purposes is read under the strict profile of a configuration document (`strictjson`), with every member's name spelt exactly; `signature.DERToRaw` reads `SEQUENCE { r INTEGER, s INTEGER }` and nothing else, as `crypto/ecdsa.VerifyASN1` does; both breaking | 2026-12-18 |
| [0059](0059-a-data-key-under-a-root-may-also-be-wrapped-for-a-recovery-recipient.md) | A data key under a root may also be wrapped for a recovery recipient: a host declares P-384 recovery keys, the `seal` block writes their wraps beside the blob and never opens them (accepted; partly supersedes 0048) | 2026-12-19 |
| [0060](0060-a-part-of-an-id-may-hold-a-colon.md) | A part of an id may hold a colon: a name that others already know, such as an OAuth client id, is the id of its item as it is (accepted) | 2026-12-24 |
| [0061](0061-modules-are-named-under-atoom-id.md) | Go modules are `atoom.id/<dir>` and Rust takes `https://atoom.id/git`; the repository stays on GitHub (partly supersedes 0015) | 2026-12-24 |
| [0062](0062-the-directory-is-a-go-library.md) | The read-only company directory is a Go library with drivers, not a port (proposed) | 2026-12-24 |

0039 is not used.

## Renumbered in the clean rewrite of 2026-11-21

No record was renumbered, merged, split or dropped: 0001 to 0013 keep their numbers. Two records are new: 0014 and 0015. They collect what the plan said in prose about what atoom proves and about versioning and consumption (section 8).

| Old | New | Note |
| --- | --- | --- |
| 0001 to 0013 | 0001 to 0013 | same subjects; amendments folded in; the block `keyring` is `seal` |
| in the plan, what atoom proves | 0014 | new record |
| in the plan, section 8 | 0015 | new record |

## Archive

[archive/](archive/) holds one record: 0051, superseded as a whole by 0052. 0019 and 0032 are partly superseded by 0052 (the signed document and its verifier), and 0031 (its rule for `GetSignedConfig`) by 0052. 0012 is partly superseded by 0017 and (its Valkey item) by 0034, 0008 by 0020, 0022 (its order) by 0023, 0028 (its two scopes) by 0030, 0028 (the rules hook's answer) by 0031, 0028 (its JSON Schema and the verifier through `policy`) by 0032, 0028 (a counter kind over a driver without `Add`) by 0041, 0026 (its working name `key/pivusb` and the place and name of the card administration service) by 0033, 0010 (the architectures of the Lambda zip and its test on real Lambda) by 0038, 0040 (its "no symmetric mode" and its "no key-port call that makes a data key") by 0048, 0048 (that only a holder of the root is a recipient of a data key) by 0059 and 0007 (the signed tag made by hand, and the ruleset that lets only the owner create it) by 0045; each stays in place with a note in its status.
