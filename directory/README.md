# directory

The port for reading a company directory: the tenant, accounts, groups, the direct members of a group, and whether an account is suspended. Read only. One contract, so that services that need the same answers share one reader of each provider.

| Module | What it is |
| --- | --- |
| `atoom.id/directory` | the port: the proto `atoom.directory.v1alpha1`, the Go stubs (`gen/`) and the Rust stubs (the crate `atoom-directory`), `NewHandler` that serves a driver, and the driver interface |
| `atoom.id/directory/conformance` | the conformance kit, with `directory-conformance` |
| `atoom.id/directory/google` | [Google Workspace](google/README.md) |
| `atoom.id/directory/entra` | [Microsoft Entra](entra/README.md) |
| `atoom.id/directory/memory` | [in memory](memory/README.md), for tests and development |

**Nested groups are not followed.** A group inside a group is listed as a member of kind `GROUP`; its own members are not part of the answer.

The calls, the rules, the refusals and how to serve it are in [the port page](docs/directory-port.md). The decision is [record 0062](../docs/decisions/0062-the-directory-is-a-connectrpc-port.md).
