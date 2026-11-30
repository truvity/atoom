# The state block

The `state` block keeps items of declared kinds in the store port, per storage class, for a host that names its callers and supplies its rules ([record 0028](../../../docs/decisions/0028-the-state-block-and-its-registry-of-kinds.md)). It is the mechanics of sluis's store@, moved here so that every product uses one implementation: sluis's store@ is its host, and audit declares its kinds in it. The block is Rust, linked in process by its host ([record 0009](../../../docs/decisions/0009-connectrpc-in-process.md)); a Go consumer reaches it over a socket with the Go client.

What is built is the first slice: the contract, the registry, the hooks, `Get`, `Write` and `Describe` over the store port, the typed clients and the first cases of the kit. `List`, `Watch` and `GetSignedConfig`, and the reads of the config and secret classes, answer `unimplemented` until their slices.

## Addresses

An address is a tenant (empty for a kind with none), a kind's segment and an id of one or more parts separated by `/`. A part is 1 to 128 characters of lower-case letters, digits, `-`, `_` and `.`, and never `.` or `..`. The scope is the instance's: the host names it when it starts the block, and it is never on the wire, so a caller cannot name another one. The key at a store driver is `<scope>/<tenant | ->/<kind>/<id>`, at most 300 bytes, byte for byte the key sluis's store@ writes.

## The registry of kinds

Each consumer declares its kinds as data, a `Declaration`: its name and its kinds. The host passes every declaration at the start and the block merges them in order. A declaration with no name, a name given twice, a kind that is not well formed, and a kind name or segment that is declared twice refuse the start; a collision names both declarations. `Describe` answers the kinds in force and the declaration of each.

A kind declares:

| Field | |
| --- | --- |
| `name`, `segment` | PascalCase and kebab-case: `SessionChain`, `session-chain` |
| `class` | `config` and `secret` (read only, from the source port; later slice), `durable` and `temp` (the store port) |
| `scope` | `SCOPE_SCOPE`: the tenant is empty; `SCOPE_TENANT`: the tenant is a part, never `-` |
| `treatment` | `plain`, `hashed` (kept as plain) or `sealed` (the value is a seal envelope) |
| `ttl_default`, `ttl_max` | durable and temp kinds only; a temp kind declares one |
| `indexes` | the names of the declared indexes |
| `watchable` | the kind's writes go to the store's change log |
| `self_scoped` | the ids start with an owner's name; the rules hook checks whose |
| `payload`, `schema` | config kinds only: `items` or `opaque`, and the JSON Schema of an item (applied by the config slice) |

Who may read or write a kind is not in the registry: it is the host's rules hook.

## The storage classes

The host binds the durable class and the temp class each to a driver of the store port (`Binding`); the two may be one driver. A declared durable or temp kind whose class has no binding refuses the start. The durable class needs a driver that declares `strict` durability ([record 0012](../../../docs/decisions/0012-store-durability.md)): `lossy`, and a driver that declares none, refuse the start, unless the binding accepts a lossy driver on purpose (`Binding::allow_lossy_for_durable`), which is for tests over `store/memory` ([record 0017](../../../docs/decisions/0017-the-memory-store-is-lossy.md)). The temp class takes any.

## The calls

Every call names its caller through the host's `identify` function (the socket guard's peer, a header an in-process host sets, a Lambda role); a call it names none for is refused, `permission_denied` with the reason `rule`. Then the host's rules hook is asked, before any data is touched, on the call or on each operation of a batch.

- **`Get`** reads one item of a durable or temp kind: linearizable unless the caller asks for `FOLLOWER`; an absent or expired item is `not_found`/`absent`; `if_none_match` at the item's version answers `unchanged` with no item.
- **`Write`** is a batch of 1 to 64 operations, applied all or none by one store, so every operation is of one class. For each operation, in order: the address, the verb, the class (a config or secret kind is `permission_denied`/`rule`), the rules hook with the request's `authorization`, and an address given once. Then the shape: an `UPDATE` names `if_version`; the TTL is the kind's default or the one asked, within the kind's maximum, and the block sets the expiry; every index entry is a declared index; a sealed kind's value has the version byte and the length of a seal envelope (the purpose code is the host's to check); and the host's values hook accepts the value. A failed condition is `already_exists`/`taken` for a `CREATE` and `aborted`/`version` otherwise, with the path of the operation.
- **`Describe`** answers the registry in force to a caller the rules hook allows (the verb `describe`, with no kind).

A refusal carries the `atoom.common.v1alpha1.Refusal` detail with its reason and the path of the field at fault, never a value. The block's reasons are `address`, `batch`, `ttl`, `index`, `schema`, `version`, `taken`, `absent` and `engine` (a store that does not answer); a refusal of the rules hook carries the rule it names.

## The hooks

- **`Rules`** (required) answers allow, or a `Refusal` with a rule name (`Refusal::denied`), a dependency that is down (`Refusal::unavailable`), or any code and path. It sees the caller, the verb, the kind, the tenant, the id and, for a write, the `authorization` bytes the block never reads. There is no default allow.
- **`Values`** checks the value of each put of a durable or temp kind, after the block's own checks: a refusal is `invalid_argument`/`schema`.
- **`ConfigSet`** checks a whole config snapshot before it swaps; the config slice asks it.
- **`Events`** hears the start (the scope, the declarations, the stores) and every refusal (the caller, the verb, the kind, the code and the reason). The block waits for it; it never fails a call.

## The typed clients

`client::State<K: Kind>` in Rust and `state.Client[T]` in Go bind one kind by its segment and its Protobuf message, validate the address before the call and map the refusals to errors (`NotFound`, `Exists`, `Version`, `Unchanged`). They have `get` and the writes; the Go client also writes several items at once (`CreateAll`).

## The kit

`atoom_blocks_state::conformance::suite(store)` hosts the block in its own process over the store driver it is given, bound to both classes, with its own declaration of test kinds (`conformance::declaration()`) and rules, and calls it through the in-memory transport. Each run serves a scope of its own. Its cases, taken from store@'s tests: two declarations that collide, a lossy store refused for the durable class, a class with no binding, the start heard, deny by default, a refusal that names its rule, the authorization handed to the rules, the verbs and versions, `if_none_match`, the TTL bounds, an expired item, the scope and the tenant of an address, the key at the driver, two scopes over one store, the batch all or none and its shape, the declared indexes, the sealed envelope, the values hook, the read-only classes, `Describe`, the calls of the later slices, and the typed client. `just conformance-state` runs it twice over `store/memory` on a socket.
