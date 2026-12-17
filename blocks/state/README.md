# blocks/state

The `state` block ([record 0008](../../docs/decisions/0008-blocks.md), [record 0028](../../docs/decisions/0028-the-state-block-and-its-registry-of-kinds.md)): items of declared kinds, addressed by tenant, kind and id, kept in the [store port](../../store/docs/store-port.md) per storage class; the registry of kinds that each consumer declares as data and the host merges; the checks of every call that need no product knowledge; and the host's hooks for the rest. Moved from sluis's store@, which becomes its host. The page is [docs/state-block.md](docs/state-block.md).

Three slices of the block are built (record 0028, "The order of the pull requests"): `Get`, `Write` and `Describe`, then `List` and `Watch`, over the store port; then the config and the secrets over the source port ([record 0032](../../docs/decisions/0032-signed-config-and-secrets-in-the-state-block.md), as [record 0052](../../docs/decisions/0052-configuration-is-never-signed-and-the-signed-mode-is-removed.md) left it): each config kind's document is the plain payload its source serves, its JSON items read with [`strictjson`](../../strictjson/README.md), parsed into the kind's declared Protobuf message and validated with its protovalidate rules, served as the message's bytes, the snapshot all or nothing with its reload, the offline check, and each secret read by the name derived from its kind and id, `<segment>--<id>`. The thin main, `block-state`, serves the block on a UNIX socket for a host that is not Rust. Then the counters ([record 0041](../../docs/decisions/0041-the-counters-of-the-state-block.md)): a counter kind, kept by the temp or the durable binding by its TTL, and `Count`, one conditional `Add` of the store per call, refused at the ceiling. Then the lease form ([record 0042](../../docs/decisions/0042-the-lease-form-of-a-temp-kind.md)): a temp kind that declares `lease_hold`, whose version, a fencing token, only grows across the end of a lease and a release.

| | |
| --- | --- |
| Contract | `atoom.state.v1alpha1.StateService` ([state.proto](proto/atoom/state/v1alpha1/state.proto)): `Get`, `List`, `Write`, `Watch`, `Describe`, `Count`; the declaration (`Declaration`, `KindDeclaration`); Go stubs in `gen/`, Rust stubs in the crate (made by `build.rs`) |
| Library | Rust crate `atoom-blocks-state`: `start(Options::new(scope, rules, identify).declare(..).durable(Binding::new(..)).temp(..).config(ConfigBinding::new(source)).secrets(source))` returns the `StateBlock`; `StateBlock::router()` is the ConnectRPC handler, `StateBlock::config()` the `Reloader` (`reload`, `run`), to call in process (`atoom_socket::in_process`) or serve on a socket. The hooks are `hooks::Rules` (required; it answers `hooks::Allow::Any`, or `Allow::OwnIds` to narrow a call to the caller's own ids, [record 0031](../../docs/decisions/0031-an-allow-to-the-callers-own-ids.md)), `Values`, `ConfigSet` and `Events`; `registry::Registry` merges the declarations; `client::State<K>` is the typed client (with `count` for a counter kind), and `client::Watch<K>` its list-watch loop |
| Thin main | `block-state serve --socket P --scope NAME --declaration FILE... --rules FILE` with `--durable-socket`, `--temp-socket`, `--config-socket`, `--secrets-socket` as its kinds need, and the guard flags; `block-state check`, `block-state version` (`src/main.rs`, module `files`); released as `atoom-block-state` ([packages](../../docs/packages.md)) |
| Go | module `github.com/truvity/atoom/blocks/state`: the stubs, and the typed client `state.Client[T]` (`state.New(rpc, segment, newT)`: get, list, the writes and `Count`; no watch loop), for a Go consumer that reaches the block over a socket |
| Kit | module `atoom_blocks_state::conformance` (`suite(store)`, `declaration()`, `report`, and `thin_main(binary, store)`, the cases of the thin main), run by `just conformance-state` over `store/memory` on a socket (`tools/scripts/conformance-state.sh`) |

```rust
let block = atoom_blocks_state::start(
    Options::new("prod", MyRules, |ctx| my_caller(ctx))     // the scope is the instance's; the rules hook is required
        .declare(my_declaration())                         // each consumer's kinds, merged; a name or segment twice refuses the start
        .durable(Binding::new(atoom_socket::dial(durable)))  // must declare strict durability
        .temp(Binding::new(atoom_socket::dial(temp)))
        .config(ConfigBinding::new(atoom_socket::dial(config))) // each config kind's plain document, named by its segment
        .secrets(atoom_socket::dial(secrets)),             // each secret by its derived name, <segment>--<id>
)
.await?;
let reloader = block.config();                             // Some when a config kind is declared: tokio::spawn its run()
let client = atoom_socket::in_process(block.router());
```

Dependencies: the `store` and `source` ports (the bindings), `strictjson` (the strict JSON reader of a config document; record 0052), `common` (the refusal detail and the index entries), `socket` (the clients of the drivers and the in-memory transport; with its `cli` feature, the thin main's guard flags), the ConnectRPC and Protobuf runtimes, `clap` and `tracing-subscriber` for the thin main, and, for the config items, `prost-reflect` (dynamic messages and the Protobuf JSON mapping) and `prost-protovalidate` (the protovalidate rules, with CEL). The kit's typed config kind is built from [testdata/kit](testdata/kit) by `just state-kit-descriptors`.
