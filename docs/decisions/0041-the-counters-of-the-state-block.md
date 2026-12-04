# 0041. The counters of the state block: a counter kind kept by its TTL, the verb `Count`, the counter read on the item

Status: accepted, 2026-12-04 (the owner's answers Q87 to Q93; step B7 of the [plan](../plan.md), the counters slice of [0028](0028-the-state-block-and-its-registry-of-kinds.md), Q7 A). Partly supersedes [0028](0028-the-state-block-and-its-registry-of-kinds.md): its consequence "until a driver does, `Count` on a counter kind bound to it refuses as unimplemented", where a counter kind bound to such a driver now refuses the start as well.

## Context

Record 0028 adds counters for sluis's limit check in two steps: the store port's `Add(key, delta, ceiling, expires_at)`, one conditional write in the driver, built and released in 0.13.0 with `Capabilities.counter` in `store/memory`, `store/rqlite`, `store/dynamodb` and `store/postgres`; then, in the block, "a new class `counter` in the declaration (temp or durable lifetime by its TTL), and a call `Count(address, delta, ceiling)` that runs the rules hook first", with "the call's exact shape settled in the slice's pull request". This record is that shape. The owner answered the open questions on 2026-12-04.

## Decision

1. **A counter kind** is a kind of the class `CLASS_COUNTER`. Its items have no value: each is a number that `Count` adds to.
2. **Storage and expiry bind by the TTL (Q88).** A counter kind that declares a TTL (`ttl_default` or `ttl_max`) is kept by the temp binding, and one that declares none by the durable binding; the start refuses a counter kind whose binding is absent, as for any kind. A `Count` may name a TTL of its own, within the kind's `ttl_max` (unset, the default is the maximum); above it, or on a kind with no TTL, it is `invalid_argument`/`ttl`. The TTL sets the expiry of the item the call makes; a live item keeps its expiry, as the port's `Add` does.
3. **A new verb, `Count` (Q89).** `Count(address, delta, ceiling, ttl, authorization)` answers the counter and the version after the add. `delta` is 1 or more and `ceiling` 0 or more, else `invalid_argument`/`counter` at the field; a kind that is not a counter is `invalid_argument`/`address` at `address.kind`, before the rules hook. The rules hook is asked with the verb `count` and the request's `authorization`, as for a write. The Rust hook's `Verb` gains `Count` and is marked `#[non_exhaustive]`, so the next verb is not a break.
4. **A counter is read on the item (Q87).** `Item` gains a typed field, `counter`, served by `Get` and `List`: the counter for a counter kind, 0 for any other. No read adds.
5. **A counter kind allows `Count`, `Get`, `List` and `DELETE` only (Q90).** At registration a counter kind that is `watchable` or declares an index is refused (and so is a sealed one: it has no value to seal); in the thin main's rules file a rule that allows `create`, `update`, `apply` or `watch` on a counter kind, or `count` on any other kind, is refused. At call time a write that puts (`CREATE`, `UPDATE`, `APPLY`) is `permission_denied`/`rule` at the operation's verb, a `Watch` is `invalid_argument`/`address` at `kind` (the kind is not watchable), and a listing by an index is `invalid_argument`/`index`.
6. **At the ceiling the call is refused `resource_exhausted`/`ceiling` (Q91)**, at the path `ceiling`, and nothing is added. The refusal does not carry the counter's value: its message is the reason and its one detail the `Refusal`.
7. **A store that does not serve counters (Q92)**, whose `Capabilities` says `counter: false` or which does not serve `Capabilities` at all (such a driver predates `Add`), refuses the start when a counter kind is bound to it, naming the kind and the binding. A driver that says it serves counters and then answers `Add` with `unimplemented` has the call refused `unimplemented`/`counter`. The block never counts with a read and a compare-and-set.
8. **Clients (Q93).** The Rust typed client has `State::count` (with `CountOpts`, the answer `Counted`, and `Error::Ceiling`), and `Item.counter`; the Go client has `Client.Count` (with `WithAuthorization` and `WithTTL`, the answer `Counted`, and `ErrCeiling`), and `Item.Counter`. The thin main's rules file takes the verb `count`, in `callers` and `rules` as every other verb, with no default allow.
9. **The kit holds it:** the binding by TTL and the start refused without it, a watchable or indexed counter kind refused, `Count` and the counter on `Get` and `List`, the ceiling and its refusal with no value, eight callers counting at once never past the ceiling and never losing a unit, the TTL within its bounds and an expired counter that starts again, the refusals of `Count`, the verbs a counter kind does not take, a store that serves no counter, the typed client, and, against the thin main, `count` over its socket and a rules file that writes a counter kind.

## Consequences

- sluis's limit check counts through the block with one call per check; its key and its period (in the id) are sluis's.
- A Rust host's `match` on `hooks::Verb` needs a wildcard arm, and its `StateService` implementations (a test double, say) gain `count`. `StartError` gains `Counter`; the typed client's `Item` gains `counter` and its `Error` gains `Ceiling`.
- A counter writes no change-log row, so no watcher sees it change; a reader reads it when it needs it.

## The owner's choices

- **Q87.** A counter is read through a typed field, `Item.counter`, served by `Get` and `List`; no read adds.
- **Q88.** Storage and expiry bind by TTL: temp with a TTL, durable without; an optional per-call TTL, refused above the kind's `ttl_max`.
- **Q89.** A new verb `Count`; the Rust `Verb` is `#[non_exhaustive]`.
- **Q90.** A counter kind allows `Count`, `Get`, `List` and `Delete`; `Write`, `watchable` and indexes are refused at registration or configuration and at call time.
- **Q91.** At the ceiling, `resource_exhausted`/`ceiling`, with no current value.
- **Q92.** A store driver that does not serve counters refuses the start when a counter kind is configured, and refuses the call.
- **Q93.** Rust and Go `count`, and the `count` verb in the rules file, with no default allow.

## Roads not taken

- **A counter as a field of a durable or temp kind's value.** The store keeps the counter beside the value, never in it, and a write of the value would start it again at 0 (the port's rule); a class of its own keeps the two apart.
- **The counter in the refusal at the ceiling.** It would tell a caller that is refused how close others are to a limit; a caller that needs it reads the item, under the rules of `get`.
- **A read that adds 0.** `Count` with a `delta` of 0 would be a second way to read, under the rules of `count`; the port refuses it, and `Get` reads.
- **Counting over a store without `Add`.** A read and a compare-and-set is the road record 0028 rejected (27 to 88 a second on three-node rqlite).
