# 0053. A block moves in at its second consumer, its origin adopts it, and an unused piece leaves the release table

Status: accepted, 2026-12-17. Amends [0008](0008-blocks.md): its line "a block moves into atoom at its second consumer" gets two more rules, one for what happens to the copy it leaves behind and one for a helper, and a third rule covers a piece with no consumer. Follows the way [0034](0034-step-b10-store-valkey-is-dropped.md) dropped `store/valkey`.

## Context

[Record 0008](0008-blocks.md) says: "A block moves into atoom at its second consumer. Until then it lives in the repository of its first consumer." The [plan](../plan.md) uses the same rule for `export`, which "is built when a second consumer is named" (step B11).

The rule has worked forwards. `token` and `state` moved in when a second consumer was waiting ([0013](0013-what-moves-from-sluis.md)), and a shared remote-JWKS verifier moved in when three codebases each held a copy of the same rules ([0046](0046-a-shared-remote-jwks-verifier-with-token-profiles.md)).

It has not worked backwards. A review on 2026-12-17 found two gaps:

- **The origin does not adopt.** When atoom ships a block, the product it came from keeps its own copy. `seal` is the case in the review: atoom shipped it, and a product went on with its copy. Nothing in 0008 asks the origin to move, so two copies stay, and atoom's has one consumer fewer than it was built for.
- **Helpers and test doubles have no rule.** A small helper or a test double that has no contract of its own is not a block, so "second consumer" was never applied to it. Products keep their own copies.

A third gap runs the other way. Several pieces of atoom have no consumer at the products' current pins. The consumers are the products audit, session, quota and sluis v2. Their pins are in their repositories, not here, so the list below says "no consumer at the products' pins as of 2026-12-17", as the review reported it, and the first release that follows tests it.

| Piece | What it is | Record | Expected |
| --- | --- | --- | --- |
| The driver registry (`driver`) | A host's registry of drivers by name | [0037](0037-driver-selection-and-registration.md) | Picked up: session and audit move to 0.21 |
| `store/scoped` | A scoped handler of the item port | [0043](0043-a-scoped-handler-of-the-item-port.md) | Picked up: session and audit move to 0.21 |
| `socket/jwks` | The shared remote-JWKS verifier | [0046](0046-a-shared-remote-jwks-verifier-with-token-profiles.md) | Picked up: session and audit move to 0.21 |
| `key/yubikey` | The card driver over direct USB, a library with no release row yet | [0033](0033-the-card-driver-lives-in-atoom.md) | Picked up: sluis's card host |
| `source/ssm` | The Systems Manager source driver | [plan, B9](../plan.md#b9-in-detail) | Candidate for marking |
| `socket/spiffe` | The workload name form of the network listener | [0047](0047-socket-spiffe-follows-the-canonical-workload-name-form.md) | Candidate for marking |
| The Rust `policy` crate (`atoom-policy`) | The Rust loader of the policy bundle | [0019](0019-the-policy-bundle-and-its-loader.md) | Candidate for marking |
| The `Count` verb of the `state` block | The counter kind of the state block | [0041](0041-the-counters-of-the-state-block.md) | Candidate for marking |
| The Lambda zip of `store/memory` | The extension zip of the memory store | [0038](0038-how-a-driver-runs-as-a-lambda-extension.md) | Leaves the release table now |

"Expected" is a forecast from the products' plans, not a measurement. Only the last row is decided here. Its reason is not about consumers. The memory store declares `lossy` ([0017](0017-the-memory-store-is-lossy.md)), and on Lambda each execution environment holds its own map, which is lost when the environment is recycled. A consumer would lose state with no error. A zip makes that easy to do, and the tarball and the image are enough for tests.

The one earlier case is Valkey. [Record 0034](0034-step-b10-store-valkey-is-dropped.md) found no consumer, marked step B10 as dropped in the plan, took Valkey off the pages that listed it as planned, and left the way back open: a consumer that needs it starts with a record of its own. `store/valkey` was never built, so it had no row to take out of the release table. This record makes that a rule for a piece that is built.

## Decision

### 1. A block moves in at its second consumer, and its origin adopts it

- **The rule of 0008 stands:** a block moves into atoom at its second consumer.
- **Its origin adopts atoom's copy within two of its own releases.** The origin is the product whose copy moved. The two releases count from the first release of the origin after the atoom release that carries the block.
- **Or it records why not.** A reason is a line in the origin's own decision records, and a link from the atoom page of the block. A reason that has gone is a reason to adopt.
- **The two copies are not kept in step by hand.** Until the origin adopts, the block's kit is the only claim that the two agree.

### 2. A helper or a test double with no contract moves in at its second copy

- **A helper is code with no proto of its own:** a client wrapper, a test double, a fixture builder. It moves into atoom when a second product holds a copy of it, and the second copy is the trigger, as the second consumer is for a block.
- **It goes where its users would look:** in the library of the port or the block it serves, or in a package of its own with the thin dependencies of [0003](0003-libraries-with-thin-dependencies.md).
- **The rule of 1 applies to it:** the products adopt it within two of their releases, or record why not.
- **A test double is test support** and follows the isolation rule of the [architecture](../architecture.md): no program imports it.

### 3. A piece with no consumer at two consecutive releases is marked, and leaves the release table

- **A piece** is a library, a driver, a block, a helper, or one form of distribution of a driver (a zip, a package, an image).
- **No consumer** means that no product's pin of atoom, read at the release, imports or runs it. The list is made when a release is prepared and goes into its section of the [changelog](../../CHANGELOG.md).
- **Two consecutive releases with no consumer mark it.** The mark is a line at the head of the piece's README ("No consumer since vX.Y.Z") and the same line in [packages](../packages.md).
- **A marked piece leaves the release table.** Its row goes from [`drivers.tsv`](../../tools/release/drivers.tsv), or its column changes (the `lambda` column of a driver whose zip leaves), and the release stops building, packaging and publishing it. Its code stays in the tree, builds and passes its kit, as now. A thin main that has no row needs a line in the exceptions of `tools/release/check-table.sh`, which the first marked driver adds.
- **It may come back** with a consumer. The row returns in the change that names the consumer, and the mark goes.
- **Marking is not deleting.** Deleting the code of a marked piece is a decision of its own, in a record.

### The first review

- **The pieces expected to be picked up** (the driver registry, `store/scoped`, `socket/jwks`, `key/yubikey`) are checked at the next release, 0.21.0.
- **The candidates** (`source/ssm`, `socket/spiffe`, the Rust `policy` crate, `Count`) are read at the next two releases, 0.21.0 and 0.22.0. A candidate with no consumer at both is marked with 0.22.0, and its row, if it has one, leaves with that release.
- **No removal is decided here,** except the Lambda zip of `store/memory`: its zip leaves the release table, and the `lambda` column of its row becomes `-`.

## Consequences

- **One copy of a block, not two.** The block's origin carries atoom's copy after a bounded time, or its reason is written down.
- **Helpers have a rule.** A copy that two products hold is a candidate for atoom, and a first copy stays where it is.
- **The release table says what has a consumer.** A reader of it, and of the pages of [packages](../packages.md), sees what is released because someone uses it.
- **Smaller release.** A marked driver stops costing a tarball, two packages, an image and a zip in each release.
- **Changes this record names, made after it:** the `lambda` column of `store-memory` in `drivers.tsv`; the [packages](../packages.md) page, whose Lambda column names nine drivers and will name eight; a note in the status of [0038](0038-how-a-driver-runs-as-a-lambda-extension.md); the exceptions list of `check-table.sh`, when the first driver is marked.
- **The count of consumers is the maintainer's work at each release.** It is a list read from the products' pins, and it can be wrong by a pin that moved after the read. A mark that was wrong comes off with the next release in which a consumer shows.
- **A product that has not adopted is named,** in the release's section of the changelog, so that the gap is seen.

## Roads not taken

| Road | Why not |
| --- | --- |
| Keep 0008 as it is | It moves a block in and says nothing of the copy it leaves. The review found two copies of a block, and a helper held by two products |
| Remove the unused pieces at once | Four of the nine are expected at the next pin bumps, and a removal needs a count that two releases make. A piece that returns costs more than one that waits two releases |
| Remove nothing, mark nothing | A release table that lists a piece nobody uses builds, packages and publishes it for nothing, as 0034 found for Valkey |
| No rule for helpers | A helper with no contract is not a block, so 0008 never reached it. Products would keep a copy each. A second copy is the same signal that a second consumer is for a block |
| A first-consumer rule: move a block in at its first consumer | A first consumer alone has not shown what is general. The second one does, as 0008 says |
| Count one release, not two | A pin bump takes a release or more to arrive, and one release would mark pieces whose consumer is a bump away |
| Delete a marked piece at once | A piece may come back with a consumer. The code and its kit stay, and only its release goes |
| Keep the Lambda zip of `store/memory` and warn in its page | A warning in a page is not read by the host that links the zip; the loss of state on Lambda is silent |
