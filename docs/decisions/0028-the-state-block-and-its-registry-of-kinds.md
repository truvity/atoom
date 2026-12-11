# 0028. The `state` block: a Rust library with a registry of kinds that each product declares, hooks for the host's rules, and counters as a later slice

Status: accepted, 2026-11-30 (the owner's answers: A on each of the nine questions below; step B7 of the [plan](../plan.md); the owner asked on 2026-11-30 to move it forward); partly superseded by [0030](0030-a-kind-of-either-scope.md), a third scope, and by [0031](0031-an-allow-to-the-callers-own-ids.md), an allow to the caller's own ids, and by [0032](0032-signed-config-and-secrets-in-the-state-block.md), config items typed by a Protobuf message instead of a JSON Schema and the verifier in the shared library `signed` instead of `policy`, and by [0041](0041-the-counters-of-the-state-block.md), a counter kind bound to a driver without `Add` refuses the start as well as the call

## Context

[0008](0008-blocks.md) names the `state` block: from sluis store@, in Rust, over the `store` and `source` ports, with "a registry of kinds that any product extends". [0013](0013-what-moves-from-sluis.md) moves sluis's record of the store here as the block "plus a record of its rules". Nothing more is decided about it. sluis's record of the store, accepted on 2026-11-21, already says store@ is "a thin host" of this block and lists what is atoom's: the store API, watch and its resume point, leases, signed-config loading and the durability of a driver. Until the block exists, store@ implements all of it in its own code.

Three consumers wait for it:

- **sluis store@** becomes its host.
- **sluis's limit check** (sluis's quota milestone, its record of limits on the request path) needs a counter that every limited request changes. The check compares a counter for a customer and a product in a period with a limit the product writes. The design starts from "one conditional update of one item per check, with the delta applied by the driver", aiming at about 100 checks a second on one counter. A read followed by a compare-and-set measured 27 to 88 a second on three-node rqlite, below that aim.
- **audit** declares four kinds in the registry: `AuditLog`, `AuditWitnesses`, `AuditCatalogue` and `Meter` (truvity/audit, records 0015 and 0023). They are signed config documents, and audit's pieces only read them. Today audit's Go loader reads them through the source port and `policy.VerifyDocument`. Its plan says B7 "adds a third path; the documents do not change".

What store@ holds today, on sluis `main` (about 10,000 lines of Rust in `actors/store/src`, 247 tests; the typed clients are in its kits):

| Part | Where in sluis | Generic or sluis's |
| --- | --- | --- |
| The service: `Get`, `List`, `Write` (a batch of create, update, delete, apply), `Watch`, `GetSignedConfig` | `proto/sluis/store/v2alpha1/store.proto`, `service.rs` | Generic in shape. The address type, the grant field and the rule checks are sluis's |
| Addresses and the driver key `<boundary>/<tenant or ->/<kind>/<id>` | `address.rs` | Generic; "boundary" is sluis's word for the instance's scope |
| The engine: the calls to a store driver | `engine.rs` | Generic |
| Watch: list then watch, resume point and epoch, the catching-up claim, bookmarks | `watch.rs` (about 1,100 lines), the Rust watch loop in the kit | Generic |
| The kind registry: name, segment, class, scope, treatment, TTL, indexes, writer, readers, flags | `kits/rust/sluis-registry` (generated from `kinds.yaml` and `actors.yaml`) | The kind's mechanics are generic; writer, readers and the rule matrix are sluis's |
| The rule check on every call: actor x kind x verb, self-scoped ids, the one writer | `service.rs` with the generated tables | sluis's |
| The sealed grant on a tenant-scoped write, opened by key@ | `grant.rs` | sluis's |
| The checks on a write: class, TTL within the kind's maximum, version, the sealed envelope, the kind's message | `service.rs`, `messages.rs` | Generic, but the message check reads sluis's generated types |
| Signed config: verify, payload under a strict profile, the snapshot all or nothing, `seq`, reload, the offline check | `config/` (about 3,800 lines), `yaml.rs` | Mostly generic. The checks of a set that read sluis's kinds (the slot plan, step-up, rate bounds) and `explain` are sluis's |
| The secret source, fetched on first use and held in memory | `secret.rs` | Generic |
| The bootstrap file, its pins and the destinations per class | `bootstrap.rs`, `install.rs` | The format is sluis's; what it carries (pins, one binding per class) is generic |
| Audit facts of a start, a reload and every refusal | `audit.rs` | The facts are sluis's; the events that cause them are generic |
| Typed clients: Rust `Store<K: Kind>`, Go `store.Client[T]` | `kits/rust/sluis-store`, `kits/go/store` | Generic |
| Layered reads with provenance | designed in sluis's kind registry and its store API page | Not built in store@ |
| Counters for the limit check | none | Not built |

atoom already holds parts the block needs: the store port with its change log, epoch and durability; the source port and its drivers; the signed document verifier in Go and Rust (`policy::document::verify`, record [0019](0019-the-policy-bundle-and-its-loader.md)); the `seal` block, whose envelope a sealed kind carries; the in-process helper of `socket` and the socket guard. The store port has no counter call: its `Transact` takes conditions on a key's absence or version, puts and deletes.

## Decision

### What moves, and what stays in sluis

**Moves into atoom as the block** (Rust, `blocks/state`):

- the service and its contract, with the address of an item, versions, the batch, `Get` with `if_none_match`, `List` by tenant or by a declared index, `Watch`, and `GetSignedConfig`;
- the registry of kinds: its types, the declaration format, the merge of several products' declarations, and the checks it drives;
- the checks of every write that need no product knowledge: the kind exists, its class allows the verb, the scope matches the address, the TTL is within the kind's maximum, the version, the index names are declared, a sealed kind carries a well-formed `seal` envelope;
- watch: list then watch, the resume point and its epoch, the catching-up claim and bookmarks;
- signed config: loading from the source port, verification through `policy`, the strict payload profile, the snapshot all or nothing, the `seq` rule, the reload, the offline check of a directory;
- the secret source, served to the readers the host's rules allow;
- the binding of each storage class to a store or source driver, refusing a `lossy` driver for the durable class ([0012](0012-store-durability.md));
- the typed clients, Rust and Go.

**Stays in sluis** (store@ as the host):

- the registry's content: sluis's kinds, actors, writers, readers and the generated rule matrix;
- the rule check, plugged into the block's rules hook;
- the sealed grant and its opening by key@;
- `MaintenanceMode` and the restore command's exception (a rule of the hook);
- the bootstrap file and its format, the caller's identity from sluis's transport, the checks of a config set that read sluis's kinds, `sluis config explain`;
- the audit facts and their rate bound, fed from the block's events.

### The block's contract

A new package `atoom.state.v1alpha1`, the shape of sluis's store service with sluis's names taken out:

```proto
service StateService {
  rpc Get(GetRequest) returns (GetResponse);          // one item by address
  rpc List(ListRequest) returns (ListResponse);       // a tenant's items of a kind, or by a declared index
  rpc Write(WriteRequest) returns (WriteResponse);    // create, update, delete or apply, all or none (at most 64)
  rpc Watch(WatchRequest) returns (stream WatchResponse);  // the changes of a kind from a resume point
  rpc GetSignedConfig(GetSignedConfigRequest) returns (GetSignedConfigResponse);  // the signed bytes of a config kind
  rpc Describe(DescribeRequest) returns (DescribeResponse);  // the registry in force: its kinds and who declared each
}

message Address { string tenant = 1; string kind = 2; string id = 3; }  // the scope is the instance's, never on the wire
message WriteRequest { repeated Operation operations = 1; bytes authorization = 2; }  // opaque to the block; the rules hook reads it
```

- **The scope is the instance's.** One instance serves one scope, which the host names when it starts the block (sluis passes its boundary). The key a driver sees stays `<scope>/<tenant or ->/<kind>/<id>`, byte for byte what store@ writes today, so no item moves.
- **`authorization` replaces `grant`.** The block passes it to the rules hook and never reads it. sluis puts its sealed grant there.
- **The messages, enums and comments of sluis's contract keep their meaning:** `Consistency`, `Verb`, `ChangeType`, `Provenance` and `Layer` (`BUILT_IN`, `CONFIG`, `OPERATOR`, `TENANT`). `Provenance` is in the contract from the start and is empty until layered reads are built (below).
- **`Describe` is new.** A host and a tool see which kinds are in force and which product declared each.
- **The caller is the transport's**, as in sluis: the host names it (the socket guard's peer, a Lambda role) and passes it to the rules hook. No request field says who calls.
- `just check-vocabulary` extends to `blocks/state/proto`: no `boundary`, `grant`, `audit` or other product word in the contract's code.

### The registry of kinds

- **A product declares its kinds as data**, a `Declaration` message of the block: the product's name and its kinds. The Rust host builds it in code (sluis generates it from `kinds.yaml`), and the thin main reads it from a file.
- **A kind declares** its name (PascalCase) and segment (kebab-case), its class (`config`, `secret`, `durable`, `temp`), its scope (`scope` or `tenant`), its treatment (`plain`, `hashed`, `sealed`), a default and maximum TTL for a temp kind, its index names, whether it may be watched, whether it is self-scoped, and, for a config kind, its payload form (`items`, a mapping from id to item, or `opaque`, one item `default` with the bytes as they are, for Cedar text) and its schema.
- **The host merges declarations at the start.** A name or segment declared twice is a refusal of the start, naming both products. Each kind keeps its product. sluis's store@ merges sluis's declaration and audit's, so the four audit kinds leave sluis's `kinds.yaml`; audit ships its declaration with its release.
- **What the registry does not hold:** writers, readers, the rule matrix, personal or exportable flags, profiles. Those are each product's rules and live in its hook. A field joins the declaration when the block itself needs it (the export block, B11, may want `exportable`).
- **The registry is fixed for the life of the instance.** A new kind is a new declaration and a restart, as a new purpose of the key port is.

### Hooks

The host plugs in its rules as Rust traits, the way `seal` and `token` take a rules hook ([0008](0008-blocks.md)):

- **`Rules`**: called before any data is touched with the caller, the verb, the kind, the address (or the tenant for `List` and `Watch`) and the `authorization`. It answers allow, or a refusal with a rule name. There is no default allow: a host without a rules hook cannot start the block. sluis's hook is its generated matrix, the self-scoped ids, the one writer, the grant through key@, and `MaintenanceMode`.
- **`Values`** (optional): a check of a durable or temp value of a kind, for what the declaration cannot say (sluis's `messages.rs`: a `RateWindow` level within the release's largest bucket).
- **`ConfigSet`** (optional): a check of a whole config snapshot before it swaps (sluis's slot plan, step-up and rate bound rules). A refusal keeps the snapshot in force, as today.
- **`Events`**: the block reports a start, each load and reload with each document's kind, `seq` and SHA-384, and every refusal with its rule. The host turns them into its audit facts and applies its own rate bound. A failure of the hook never fails a call.

### Counters for the limit check

- **A counter needs a new call on the store port**, because the conditional update must happen in the driver (sluis's measurements). Proposed: an optional call `Add(key, delta, ceiling, expires_at)`, which adds `delta` to an integer the driver keeps beside the item and answers the new value, or refuses with `ceiling` when the sum would pass it, all in one conditional write. The driver keeps a number and still never knows what a kind means. `Capabilities` gains `counter`. The store kit gains its cases: concurrent adds never pass the ceiling and never lose a unit, the result after a crash, the TTL.
- **The block exposes it on a counter kind**: a new class `counter` in the declaration (temp or durable lifetime by its TTL), and a call `Count(address, delta, ceiling)` that runs the rules hook first. The key of a counter (customer and product, or tenant and client, by sluis's record of the limit counter) and the period in the id are sluis's.
- **When** it is built is the question "When counters are built", below.

### Layered reads and leases

- **Layered reads** are designed in sluis's kind registry (groups, combine rules, the direction rule on write) and not built in store@. They are a later slice of B7, designed against sluis's groups in a record of their own, after sluis's host change. The contract carries `Provenance` from the start so that the slice is additive.
- **Leases** stay where they are: a self-scoped kind with a fencing token in the value, as audit's writer and sluis use them over the store port. A lease call in the block is decided when a third consumer needs one.

### The Rust crate and the Go client

- **`atoom-blocks-state`** (`blocks/state`): the library, the service implementation over clients of the store and source ports, the hooks, the generated contract, and the Rust typed client `State<K: Kind>` moved from sluis's kit. It is linked in process by store@ ([0009](0009-connectrpc-in-process.md)), so sluis's hop does not change.
- **The Go module `github.com/truvity/atoom/blocks/state`**: the generated Go stubs and the typed client `state.Client[T proto.Message]` moved from sluis's Go kit. A Go consumer reaches the block over a socket. One implementation, in Rust ([0008](0008-blocks.md)).
- **A thin main, `atoom-block-state`**, released like `atoom-block-token` ([0020](0020-the-token-block-is-stateless.md)), for a host that is not Rust: it serves the block on a UNIX socket over store and source drivers on sockets, reads its declarations, publisher pins and bindings from files, and takes its rules from a small rules file (caller, kind, verbs) with the socket guard as the caller's identity. Whether it is in B7 is the question "A thin main in B7", below.
- **audit needs nothing new to keep working.** Its Go loader stays valid; under a sluis host its kinds are read through store@ as today; on a host of its own it may use the thin main.

### The kit

- **`blocks/state/conformance`**, a Rust kit run over `store/memory` and a source served from a directory, with its own declaration of test kinds (as the key kit declares its own purposes) and a rules hook of its own. A `--print-declaration` gives the declaration to a harness that runs the thin main.
- **Its cases are taken from store@'s tests**, made generic: the verbs and versions; TTL bounds; scope and tenant; deny by default; list then watch with no gap, the epoch refusal, the catching-up claim; the batch all or none; a refusal names its rule; config all or nothing, a bad signature, a `seq` that goes back, a reload that fails, the signed bytes unchanged; a lossy driver refused for the durable class; two declarations that collide. The counter's cases join with its slice.
- sluis keeps its own tests of its rules and grant over its hook.

### Versioning and release

- **The block is additive**: a new package `atoom.state.v1alpha1`, a new crate, module and release row. The store port's `Add` and `counter` capability are additive in `atoom.store.v1alpha1`. No existing contract breaks, so no consumer must move. The release that carries the first slice raises the minor version ([0015](0015-versioning-and-consumption.md)).
- **sluis moves at its next pin**, never the reverse: store@ links the crate, its kits re-export atoom's typed clients, and its wire changes from `sluis.store.v2alpha1.StoreService` to the block's contract.

### The order of the pull requests (after acceptance)

1. **The skeleton**: the proto and its stubs, the crate and the Go module, the registry types, the declaration and its merge, `Describe`, the hooks, `Get` and `Write` over the store port with the generic write checks, and the first kit cases over `store/memory`.
2. **`List` and `Watch`**: moved from store@ with their tests.
3. **Signed config and secrets**: the loader over the source port and `policy`, the strict profile, the snapshot, the reload, the offline check, `GetSignedConfig`, the secret source.
4. **The thin main and its release row** (as the thin main is in B7).
5. **Counters**: `Add` on the store port in `store/memory`, `store/rqlite` and `store/dynamodb`, its kit cases, the counter class and `Count` (when the question "When counters are built" says).
6. **The plan and the release.**

Layered reads follow in their own record.

## Consequences

- store@ shrinks to its bootstrap file, its rules hook, its grant, its config-set checks and its audit facts. The mechanics, and their tests, live in one place that audit and others can use.
- sluis's record of the store gains its "moved to" note, and sluis's store API page points here for what is the block's.
- The four audit kinds leave sluis's registry: audit declares them, and sluis's host merges audit's declaration.
- A store driver that serves counters must implement `Add` as one conditional write; until a driver does, `Count` on a counter kind bound to it refuses as unimplemented, never with a read and a compare-and-set.
- The thin main, when built, is a second kind of block release next to `atoom-block-token`.

## The owner's choices

The owner took the recommended pick of each choice (2026-11-30): A on each of the nine. The options are kept as they were put.

**1. What the first slice moves.**

- **A. The mechanics now (service, registry, watch, signed config, secrets, typed clients); layered reads and counters as later slices.** Pros: everything store@ runs today moves, with its tests; sluis's host change is one step. Cons: the limit check waits for a later slice.
- **B. Only the registry and signed config first; the item service later.** Pros: audit's declaration is served soonest. Cons: audit's Go loader already reads its documents, so it gains little; store@ hosts two halves for a while.
- **C. Everything, layered reads included, in one step.** Pros: one move for sluis. Cons: layered reads are not built anywhere and would be designed under the pressure of the move.
- **Pick: A. Taken.**

**2. A thin main in B7.**

- **A. Yes, after the service slices, with a rules file and the socket guard.** Pros: a Go host (audit, session) can use the block without a Rust host; follows `token`. Cons: a release row, packages and a rules-file format to keep.
- **B. Not in B7; the crate only, until a Go host asks.** Pros: less to build and release now. Cons: the block has one host until then, and "audit declares its kinds" holds only under sluis.
- **Pick: A, taken**, as the last slice of the mechanics, so that it can slip without holding the rest.

**3. How a product declares its kinds.**

- **A. As data: a `Declaration` message that a Rust host builds in code and the thin main reads from a file.** Pros: one form for every host and language; a product ships its declaration as a file of its release, as audit ships its index declaration; the block can check it. Cons: sluis generates one more output from `kinds.yaml`.
- **B. As Rust code: a `Kind` trait each product implements.** Pros: types at compile time. Cons: only a Rust host can declare; the thin main has no way to read audit's kinds.
- **Pick: A. Taken.** The typed clients stay typed: the client binds a kind's segment and message, the declaration describes it.

**4. How the block checks a kind's schema.**

- **A. Config kinds: a JSON Schema in the declaration, applied by the block to each item of a payload; durable and temp values: the host's `Values` hook.** Pros: sluis already generates JSON Schemas for its config kinds; audit's kinds have Protobuf messages from which the same is generated; a config document is checked the same way on every host. Cons: two mechanisms; a durable value's message is checked only where a host plugs a check.
- **B. A Protobuf descriptor set in the declaration, decoded dynamically for every kind.** Pros: one mechanism for every class. Cons: a dynamic Protobuf runtime in the block (buffa has none; another dependency), and the validation rules (protovalidate) have no Rust bridge.
- **C. No schema in the block; every check is the host's hook.** Pros: smallest block. Cons: audit's record 0015 expects the block to refuse a document that does not fit the kind's schema, and every host repeats the check.
- **Pick: A. Taken.**

**5. sluis's wire.**

- **A. store@ serves `atoom.state.v1alpha1` directly; sluis's `StoreService` is retired at its next pin.** Pros: one contract; the typed clients that every actor uses hide the change; the kit tests what actors call. Cons: every sluis actor is rebuilt on the new stubs in one sluis change.
- **B. store@ keeps serving `sluis.store.v2alpha1` and maps it onto the library.** Pros: no actor changes. Cons: two contracts for one service; the kit tests a contract no sluis actor calls; a mapping layer to keep.
- **Pick: A. Taken.** The shapes match field for field but for the address's boundary and the grant's name.

**6. The address and its scope.**

- **A. The instance's scope is a start option and never on the wire; the address is tenant, kind and id; the driver key is unchanged.** Pros: what sluis does (a request names no boundary); no data moves. Cons: a host that serves several scopes runs several instances.
- **B. The scope on the wire, checked by the rules hook.** Pros: one instance for several scopes. Cons: a caller could name another scope, and every rule must check it.
- **Pick: A. Taken.**

**7. When counters are built.**

- **A. In B7, as its fifth slice, after the mechanics and before the release that sluis's quota needs.** Pros: the limit check needs no step of its own; the port change and the block change land together. Cons: B7 grows by the port call in three drivers and their kit.
- **B. A step of its own after B7 (B7b), designed when sluis's first caller of the limit check writes its counters' shape (sluis's record of limits leaves it open).** Pros: the counter is designed with its caller's period and key. Cons: sluis's quota waits for one more atoom step.
- **C. No port call: counters over `Transact` (read, then a compare-and-set on the version).** Pros: no change to the store port. Cons: sluis measured 27 to 88 a second on three-node rqlite, below its aim of about 100 checks a second on one counter; it is a road sluis's record did not take.
- **Pick: A, taken**, with the call's exact shape settled in the slice's pull request against sluis's first caller.

**8. The block's own calls beyond sluis's.**

- **A. `Describe` only.** Pros: small; a tool and a host see what is in force. Cons: none known.
- **B. Also a `Declare` call at run time.** Pros: a product declares without a restart. Cons: the registry changes under running callers and rules; two hosts race.
- **Pick: A. Taken.**

**9. The name of the field that carries the host's authorization.**

- **A. `authorization`, opaque bytes the rules hook reads**, as the `token` block's hook sees "the authorization". Pros: neutral; one word across blocks. Cons: sluis renames `grant` in its clients.
- **B. Keep `grant`.** Pros: no rename. Cons: `grant` is sluis's concept and would fail the vocabulary rule.
- **Pick: A. Taken.**

## Roads not taken

- **The block in Go.** [0008](0008-blocks.md) puts it in the language of its main host, and store@ is Rust; a Go block would cost sluis a hop on every data call.
- **Each product keeps its own store mechanics.** audit and session would build addresses, the signed-config snapshot and watch again; sluis's record of the store already rejects it.
- **The rule matrix in the registry.** Writers and readers are each product's actors; a generic matrix would carry sluis's actor model into atoom, against [0021](0021-drivers-know-no-deployment-shapes.md).
- **The grant check in the block.** It depends on key@ and on sluis's grant format; the hook is where it belongs.
- **A query language over items.** Rejected by sluis for the same reasons: a new question is a new declared index.
