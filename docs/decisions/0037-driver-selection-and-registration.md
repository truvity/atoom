# 0037. Driver selection and registration: a host binds drivers by name from a registry it builds, checks each binding at start, and keeps its presets

Status: proposed, 2026-12-03, with five choices for the owner below, each with a recommendation. Issue [#96](https://github.com/truvity/atoom/issues/96). It follows [0021](0021-drivers-know-no-deployment-shapes.md) and supersedes nothing.

## Context

Issue #96 asks for parity with sluis v1's driver selection (sluis v1.79.3): named presets that chose an adapter per concern, a refusal at start of an adapter that was not built, and a way for a fork to register an adapter package. It is done when the driver contract says how a host finds and binds a driver, refuses one that is not there, and how a third party adds a driver of its own, with a test for each.

**What sluis v1 had** (`internal/port`, its `master` branch):

- **A registry of adapters per concern** (state, secrets, blobs, signing, trigger, schedule, audit). Each built-in adapter called `Register` in an `init` function on a process-wide `Default` registry with a `Descriptor`: its name, concern, summary, what it requires of the platform (AWS, Kubernetes, OpenBao), the runtimes it works on, and a `Factory` that decoded its settings strictly (an unknown key is an error naming it).
- **A catalogue of planned adapters**, so that a lookup of a name not built yet answered "planned" and the start refused it with that reason, and a generated matrix of every adapter for the documentation.
- **Presets**, named sets of one adapter per concern (`server`, `k8s-minimal`, `k8s-openbao`, `aws-serverless`, `aws-hybrid`, `k8s-aws`), chosen by a decision tree over the platform's answers (AWS? Kubernetes? OpenBao? where sluis runs), with a renamed preset kept as a deprecated alias.
- **A fork** added an adapter by importing a package whose `init` registered it.

**What atoom has.** Every driver is a library and a thin main ([0003](0003-libraries-with-thin-dependencies.md)): a Go host calls the library's `New(Options)` and mounts the handler in process (`socket.InProcess`, [0009](0009-connectrpc-in-process.md)), or dials a driver's socket; a Rust host does the same with `atoom_socket`. `key/route` routes a key call to a client per purpose. Each port's `Capabilities` (where it has one) says what a driver offers, and consumers refuse a weaker binding ([0012](0012-store-durability.md)): the state block refuses a `lossy` store for its durable class at start. A third party's driver is any program that serves the contract and passes the kit (each port's page, "A driver of your own"). There is no registry by name, no common start check, and no presets.

**What 0021 settles.** A driver or library of atoom knows nothing of the installation it runs in: no environment names, no product names as switches, no defaults that differ by stage. sluis v1's presets are deployment shapes by definition (AWS, Kubernetes, OpenBao, Lambda): they cannot be atoom's. In sluis's next shape, named installations already replace them, in sluis's configuration and its `sluis config check`.

**The consumers.** sluis (Rust host; store@, key@ and the other actors bind drivers per installation). A sign-in service of the group, a Go host that binds `key/awskms`, the `seal` block (with `Mac`), `store/dynamodb` (and `store/postgres` later), `transport/nats` and `source/file` or `source/appconfig`, chosen per installation, on Lambda and on a cluster. For that host the choices below decide what its configuration may name, what fails at its start, and what its Lambda function links.

## Decision

1. **Presets are the host's.** atoom ships no named preset and no decision tree over platforms (Q1 A). A host that wants presets keeps them in its own configuration, as sluis's named installations and the sign-in service's own configuration do.
2. **A registry is a value the host builds**, per port, in Go first (Q2 A, Q5 A): module `github.com/truvity/atoom/driver`, `driver.NewRegistry[C]()` for a port's client type `C`, and `reg.Add(driver.Entry[C]{Name, Port, Open})`, where `Open(ctx, settings) (C, func(), error)` builds the driver in process (or dials its socket) from settings decoded strictly: a key the driver does not know is an error naming it. There is no process-wide default and no `init` registration: a host adds exactly the drivers it links, so a Lambda function links only those (Q3).
3. **Each driver module offers its entry** beside its `New` (`dynamodb.Entry()`, `awskms.Entry()`, `nats.Entry()` and so on), with its settings type. The entry's name is the driver's id ([packages](../packages.md): `store-dynamodb`), never a shape. A **socket entry** (`driver.Socket[C](name, port)`) binds any driver that serves the port on a socket, whatever language it is written in.
4. **A missing driver is refused at start**, by `reg.Open(ctx, name, settings)`: a name not added is `driver.ErrUnknown`, naming the port and the names that are added. atoom keeps no catalogue of planned drivers; a host that wants "planned" in its message keeps that list itself.
5. **Every binding is checked at start** (Q4 A): after `Open`, the registry calls the port's `Capabilities` where the port has one and checks what the host requires of that binding (`driver.Require`: for the store port a durability, `tail_log`, `counter`; for the key port the declared purposes), and refuses the start naming the binding, the claim and what the driver declared. A socket that does not answer at start is refused the same way, not at the first call. A port with no `Capabilities` (blob, transport, index, destination) is checked by one call that the port names as harmless, or not at all, as the port's page says.
6. **A third party adds a driver** by writing a module that serves the port, passing the port's kit, and exporting an `Entry`; the host adds it to its registry like any other. A driver in another language is bound by a socket entry. atoom's own drivers have no privilege the third party lacks.
7. **The registry knows no shape** ([0021](0021-drivers-know-no-deployment-shapes.md)): no runtimes, no "requires AWS" or "requires Kubernetes" flags, no defaults by stage. What a driver needs is in its settings and its page.
8. **Tests, one for each part of the issue:** `driver` has tests for an unknown name refused with the list, settings with an unknown key refused, a binding whose `Capabilities` is weaker than required refused at start, a socket that does not answer refused at start, and a third party's entry (a test module outside atoom's driver tree, served on a socket and in process) bound and passing the store kit.
9. **Additive.** A new module and one function per driver module; no contract changes. The release that carries it raises the minor version ([0015](0015-versioning-and-consumption.md)).

## Choices for the owner

**Q1. Where presets live.**

- **A. In the host only; atoom ships none.** Pros: what [0021](0021-drivers-know-no-deployment-shapes.md) says; sluis's named installations already do it; the sign-in service names its own drivers per installation. Cons: two hosts that want the same set each write it.
- **B. atoom ships neutral presets by capability** ("a strict store with a log", "an AWS set"). Pros: less configuration per host. Cons: an "AWS set" is a deployment shape inside atoom, against 0021; neutral names drift into shapes.
- **C. atoom ships a preset file format (data), with no presets in it.** Pros: hosts share a format. Cons: a format with no content to keep stable, and each host's configuration already has one.
- **Recommendation: A.**

**Q2. The registry's shape.**

- **A. A value the host builds and passes, with no global and no `init` registration** (Rules 2 and 3). Pros: the binary links only what the host adds (a smaller Lambda function); no hidden registration by import; tests build their own registry. Cons: the host lists its drivers in code.
- **B. v1's way: a process-wide default registry filled by `init` in each driver package.** Pros: importing a package is enough. Cons: importing a module registers it whether used or not; registration order and duplicate names surface at run time; global state in a library.
- **C. No registry: atoom gives only the start check (Rule 5); the host chooses drivers in its own code.** Pros: smallest. Cons: each host writes its own name lookup and its own refusal of a missing driver, and the issue's "refuse a missing driver" is not atoom's to test.
- **Recommendation: A.**

**Q3. What a Lambda function links.**

- **A. Only the drivers its host adds** (a consequence of Q2 A). Pros: the sign-in service on Lambda links `key/awskms`, `store/dynamodb` and `source/appconfig` and nothing else. Cons: none known.
- **B. Every driver of a port, chosen at run time by configuration.** Pros: one binary for every installation. Cons: a larger function, and libraries (PostgreSQL, NATS) in a function that never calls them.
- **Recommendation: A.** A host that wants one binary for several installations adds several drivers on purpose.

**Q4. When a binding is checked.**

- **A. At start: open, `Capabilities`, the host's required claims** (Rule 5). Pros: a missing or weaker driver fails the start, not the first sign-in; the same check on every host. Cons: a start depends on every driver answering.
- **B. At the first call.** Pros: a start does not wait. Cons: a broken binding is found by a user's request.
- **Recommendation: A.**

**Q5. Languages.**

- **A. Go first** (the sign-in service and audit are Go hosts), and the Rust registry when sluis asks; sluis keeps its own installation config, and Rules 4 to 6 hold for it through the Rust `Capabilities` checks it already has. Pros: the consumer that exists now gets it. Cons: Go and Rust differ for a while.
- **B. Go and Rust together.** Pros: one shape in both. Cons: built for a Rust host that has not asked.
- **Recommendation: A.**

## Consequences

- Each driver module gains `Entry()` and an exported settings type; its page gains a "Binding" paragraph. Each port's page states what `driver.Require` can check for it.
- The sign-in service names its drivers in its configuration and adds them to a registry; a name it did not add, a driver that does not answer, or a store that is weaker than it requires fails its start with a message that names the binding. Moving its store from `store/dynamodb` to `store/postgres` is one more entry and a configuration change, not new selection code.
- sluis keeps its named installations and `sluis config check`; it may take the Go registry for its Go parts and the Rust one later (Q5).
- The issue's done-when is met by Rules 2 to 6 and the tests of Rule 8.

## What is not decided here

- A `Capabilities` call on the blob, transport, index and destination ports ([plan](../plan.md), "Open").
- A generated matrix of every driver for the documentation; the [packages](../packages.md) table lists them today.
- How settings reach a host (a file, environment, a signed config kind): the host's.

## Roads not taken

- **Move sluis v1's registry as it was.** Its `Requires` and `Runtimes` are deployment shapes, and its `init` registration is global state.
- **Plugins loaded at run time** (Go `plugin`, shared objects). Fragile across builds, absent on several platforms, and unnecessary when a socket entry binds any process.
- **A catalogue of planned drivers in atoom.** It would make the registry name drivers that are not built; the plan and the packages page already say what is planned.
