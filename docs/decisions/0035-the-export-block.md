# 0035. The `export` block: the mechanics of sluis's exporter, over the state block and the destination port, with the documents built by the host

Status: proposed, 2026-12-03, with six choices for the owner below, each with a recommendation. Step B11 of the [plan](../plan.md). If it is accepted as recommended, it adds one field to the state block's kind declaration ([0028](0028-the-state-block-and-its-registry-of-kinds.md) said a field joins "when the block itself needs it"), and supersedes nothing.

## Context

[Record 0008](0008-blocks.md) names the `export` block: from sluis exporter@, in Rust, over the `destination` port and the `state` block. The destination port and its directory driver are built ([destination port](../../destination/docs/destination-port.md)), and so are the first three slices of the state block, `List` and `Watch` included ([0028](0028-the-state-block-and-its-registry-of-kinds.md)). Nothing more is decided about the block.

**What sluis has.** Two things in sluis carry the name, and only one of them is a source for the block:

- **sluis v1's exports** (its `master` branch, the exports controller and sluis ADR 0034) copied secrets (App tokens, client secrets, recovery bundles) into OpenBao. sluis ADR 0041 retired them: a value a consumer needs is stored once at an address of the public contract and read there with the consumer's own grant. **Nothing of it moves.** A block of atoom does not copy secrets out of a product, and the retirement is the reason.
- **sluis's exporter@** (sluis ADR 0009, "exporter@ publishes the kinds marked exportable to destinations outside sluis, never to a secret source", accepted 2026-11-21; the actor `actors/exporter`, about 3,200 lines of Rust; its requirements REQ-EXPORT-001 to 032). ADR 0009 already says that the mechanics "become atoom's `export` block" and that sluis keeps "which kinds may leave, who holds the credentials, and the rules for the key set". Today it publishes one document, the static key set, to the directory driver.

What exporter@ holds, and whose it is:

| Part | Where in exporter@ | Generic or sluis's |
| --- | --- | --- |
| Follow the watched kinds from a resume point saved per destination (`ExportCursor`: a sequence and an epoch per kind); a point the log no longer holds is a full reread | `run.rs`, `state.rs` | Generic |
| A dispatcher and one worker per destination; any number of events while a worker is busy are one more round; a destination that hangs does not delay another | `run.rs` | Generic |
| Events say when, never what: a worker reads the kinds linearizably itself and builds from that read | `run.rs`, `state.rs` | Generic |
| The four steps: write (skipped when the destination holds the same bytes and headers), purge, read back, report; the states `published`, `purge-pending`, `written`, `unverified`; retry with a backoff within a time budget; the alarm that repeats | `publish.rs` | Generic |
| When the kinds cannot be read: leave the published object as it is and report `unverified` | `publish.rs` | Generic |
| The one change made then: a removal named by an event (a revoked `kid` taken out of the last good document), because removal is monotone | `publish.rs`, `keyset.rs` | The mechanism is generic; what is monotone, and how to remove it, is the document's |
| The full reconcile at start and once a day: write what differs, remove what the exporter wrote for a value that is gone | `run.rs` | Generic |
| The manifest (`ExportManifest`), written at start: which documents are configured, so that a reader of the reports knows which to expect | `run.rs`, `state.rs` | Generic in shape; that `signer` reads it to hold a key's activation is sluis's |
| The destinations: a config kind (`ExportDestination`), today a file; each document's name, kind, address, content type and `max-age`; the check of a destination against the secret sources | `config.rs` | The shape is generic; the pairing rules with sluis's secret sources are sluis's |
| The key set: a JSON Web Key Set of `SigningRing` without the kids `KeyRevocation` lists | `keyset.rs` | sluis's |
| The exportable mark on a kind, and which kinds carry it | sluis's kind registry | The mark is generic; the list is sluis's |
| Audit facts of a start, a write, a refusal, an `unverified` | `audit.rs` | sluis's facts, fed from generic events |
| The figures: 60 seconds to publish, 26 hours of a report, 300 seconds of `max-age`; the edge and its purge credential; the Lambda trigger | ADR 0009 | sluis's |

**The consumers.** exporter@ is the first host. [0008](0008-blocks.md) moves a block into atoom at its second consumer. A sign-in service of the group, which now hosts `key/awskms`, the `seal` block (with `Mac`), `store/dynamodb`, `transport/nats` and the sources `file` and `appconfig` in Go, publishes nothing through the destination port today and does not host the state block, so it is not that consumer yet. If it ever publishes a key set or another public document, it is: then it is a Go host on `store/dynamodb`, which has no change log ([record 0036](0036-store-port-parity-with-sluis-v1.md) proposes one), and it would reach a Rust block through a thin main.

## Decision

1. **The block is the mechanics of exporter@, in Rust** (`blocks/export`, crate `atoom-blocks-export`), one implementation in the language of its main host ([0008](0008-blocks.md)). It depends on the `destination` port (a client per destination) and the `state` block (a client, in process or over a socket), and on nothing else. It never reads a store driver directly.
2. **What moves** is every row marked generic above: the follow and its cursor, the dispatcher and the workers, the read after the event, the four steps and their states, the budget and the retries, the hold when the kinds cannot be read, the event-driven removal as a mechanism, the reconcile with the removal of stale documents, and the manifest.
3. **What stays in sluis:** which kinds are exportable, how a document is built from them (the key set), what a monotone removal means for a document, the credentials of each destination, the check against sluis's secret sources, `signer`'s rule on the reports, the edge and its purge credential, the audit facts, the figures, and the Lambda trigger.
4. **The host builds the documents through a hook**, `Documents`: given the configured document (its name, the kinds it is built from, its address, content type and cache control) and a linearizable read of those kinds through the state block, it answers the bytes, or "cannot tell". An optional `Removal` hook takes the last good bytes and the event's item and answers the bytes with that item removed, or nothing. The block never parses a document.
5. **The block's own kinds** are declared by the block, for the host to merge into the state block's registry: `ExportCursor` (temp, id `<destination>`), `ExportReport` (temp, id `<destination>/<document>`) and `ExportManifest` (durable, one item). Their messages move from `sluis.exporter.v2alpha1` to `atoom.export.v1alpha1` with sluis's words taken out (`signing_ring` and `key_revocation` become a map of kind to resume point; a report's `kids` becomes the host's opaque `facts`, Q4). `just check-vocabulary` extends to the block's proto.
6. **Only a kind the registry marks exportable is followed and built from.** The block refuses at start a configured document whose kinds are not marked, and names the kind and the document.
7. **The configured destinations are data the host passes:** each destination's name, its driver client, whether it has a public address, and its documents. Where they come from (a config kind of the state block, a file) is the host's.
8. **Events.** The block reports the start, each write, purge, read back and report, each state change into and out of `unverified` and `purge-pending`, and every refusal, to an `Events` hook, as the state block does. The host turns them into its audit facts and alarms. A failure of the hook never fails a publication.
9. **The figures are options with neutral defaults**: the budget of one publication (60 s), the reconcile period (24 h), the retry and backoff, the alarm's repeat, the report's time to live. A host passes its own; the block names no product figure as a rule ([0021](0021-drivers-know-no-deployment-shapes.md)).
10. **The kit**, `blocks/export/conformance`, runs the block over the kit's `destination-memory` (which plays a public address and an edge) and the state block over `store/memory`, with its own declaration of test kinds and a `Documents` hook of its own. Its cases are exporter@'s tests made generic: a write is whole and skipped when unchanged; `published` only after an accepted purge and a matching read back, and never after a failed purge; `written` with no public address; `unverified` when a kind cannot be read, with the object left as it was; the removal by an event; the reconcile that writes what differs and removes only what the block wrote; the cursor resumed, and a point of another epoch or one the log no longer holds turned into a full reread; many events while busy are one round; a destination that hangs does not delay another; a document of an unmarked kind refused at start; the manifest at start.
11. **Additive.** A new package, crate and module; the state block's declaration gains `exportable` (Q2); no contract breaks. sluis moves at its next pin, never the reverse: exporter@ becomes a thin host of the block, as store@ is of the state block.

## Choices for the owner

**Q1. When the block is built.**

- **A. Design now (this record); build when a second consumer is named**, as [0008](0008-blocks.md) says. Pros: keeps the rule; the generic parts are agreed before sluis grows them further; nothing is built for one host. Cons: exporter@ keeps the mechanics until then, and sluis's next destinations (a bucket, the other public kinds) are built there first.
- **B. Build now with sluis as the only host.** Pros: sluis's next destinations land in atoom once. Cons: a block with one host, against 0008; the kit is tested by one consumer's needs only.
- **C. Drop B11: the exporter stays in sluis.** Pros: nothing to move. Cons: the mechanics (cursor, read-after-event, publish-and-prove) are rebuilt by the next product that publishes a document.
- **Recommendation: A.** The sign-in service of the group is the likely second consumer if it publishes its key set; the build then starts from this record.

**Q2. Where "exportable" lives.**

- **A. A field `exportable` on the state block's kind declaration**, read by the export block. Pros: what may leave is a property of the kind, decided in review (sluis ADR 0009), and the same on every host; 0028 left room for it. Cons: a field of the state block that only another block reads.
- **B. The host's `Documents` hook decides.** Pros: no change to the state block. Cons: the rule becomes code in each host; a mistake there exports a kind no one marked.
- **Recommendation: A.**

**Q3. Who builds a document.**

- **A. The host, through the `Documents` hook** (rule 4). Pros: the block parses nothing; the key set's rules (revocations, the JWKS shape) stay sluis's. Cons: a second host that publishes a key set writes its own builder.
- **B. The block also ships a JWKS builder** for a kind whose items are public keys. Pros: a key set is the common case. Cons: it would need to know a product's key message and its revocations, which is product knowledge.
- **Recommendation: A.** A shared JWKS helper can come later as a library, outside the block.

**Q4. What a report carries beyond the state.**

- **A. A field of opaque facts the hook gives with the document** (sluis puts its kids there), and the block stores them. Pros: `signer` keeps reading what it reads; the contract names no key. Cons: a reader decodes the facts itself.
- **B. A fixed `kids` field.** Pros: no change for sluis's reader. Cons: a key word in a generic contract, which the vocabulary rule refuses.
- **Recommendation: A.**

**Q5. A service on the wire.**

- **A. A library only, plus a small `ExportService` with `Status` (the reports) and `Reconcile` (run one now)** for an operator and a tool. Pros: a host and a tool see what was published without reading the state block's kinds. Cons: one more contract.
- **B. A library only.** Pros: smallest. Cons: every host writes its own status command over the reports.
- **Recommendation: B for the first slice**; A when a second host asks.

**Q6. A thin main.**

- **A. Later, with the second consumer if it is not Rust**, released as `atoom-block-export` like `atoom-block-token`. Pros: a Go host such as the sign-in service could use the block. Cons: a rules and destinations file format to keep.
- **B. In B11 from the start.** Pros: ready for a Go host. Cons: built before any Go host asks.
- **Recommendation: A.**

## Consequences

- exporter@ shrinks to its destinations, its `Documents` and `Removal` hooks (the key set), its credentials, its audit facts and its Lambda trigger. The mechanics and their tests live in one place.
- The state block gains `exportable` (Q2 A), an additive field of `atoom.state.v1alpha1`.
- A host on a store driver without a change log cannot host the block: it follows kinds through the state block's `Watch`. On DynamoDB that waits for [0036](0036-store-port-parity-with-sluis-v1.md), or the host relies on the reconcile alone.
- sluis's ADR 0009 gains its "moved to" note when the block is built.

## What is not decided here

- The Lambda shape: a wake-up from a change stream and a scheduled reconcile (sluis ADR 0009 leaves it open until the first Lambda exporter).
- A bucket driver of the destination port, the edge, and a `Capabilities` call on that port (its page leaves it to the first destination with an edge).
- A JWKS helper library (Q3).

## Roads not taken

- **Move sluis v1's exports (copies of secrets into OpenBao).** Retired by sluis ADR 0041; a block that copies secrets out of a product would bring back two writers for one value.
- **The block reads the store port directly.** It would bypass the registry, the rules hook and the exportable mark, and see driver keys instead of addresses.
- **The block in Go.** Its host is Rust; a Go block would cost sluis a hop for every read.
- **Build from the watch's events.** A missed or repeated event would make a document wrong instead of late; exporter@'s rule (read after the event) stays.
