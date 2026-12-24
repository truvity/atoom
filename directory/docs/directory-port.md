# The directory port

`atoom.directory.v1alpha1.DirectoryService` ([the proto](../proto/atoom/directory/v1alpha1/directory.proto)) reads one company directory: the tenant, accounts, groups and the direct members of a group. No call writes. The contract is `v1alpha1`: it may change until a second consumer has used it.

## Calls

| Call | Answer |
| --- | --- |
| `Capabilities` | the directory (`google`, `entra`, `memory`), the ID token claim that equals an account id (`sub` or `oid`), whether the lists are served, whether `GetTenant` names domains. Asks the directory nothing |
| `GetTenant` | the tenant id and, when declared, its verified domains. It asks the directory, so it proves the credential |
| `GetAccount(account)` | one account, by id or address |
| `GetGroup(group)` | one group with all its direct members, by id or address |
| `ListAccounts` (stream) | every account, suspended ones included, many to a message |
| `ListGroups` (stream) | every group with its direct members. A group takes one message, or several with the same id when it is large |
| `ListGroupsOf(account)` | the groups an account is a direct member of, without their members |

A reference is an id or an address, never both: an id has no `@` and an address has one.

## Rules

- **A full answer or an error.** A page that fails, is cut off, repeats or has the wrong shape is an error. A list is never returned short.
- **A stream that does not end cleanly is no answer.** A client that read some messages and then an error has nothing. `directory.ReadAccounts` and `directory.ReadGroups` keep this and join the messages of one group.
- **Only `absent` means not there.** Every other refusal says nothing about whether an account or a group exists.
- **Suspended is not absent.** A suspended (or archived) account is returned with its state.
- **Permanent ids everywhere.** Every account, group and member carries the directory's own id (Entra: the object id, never the per-application subject of a token). Keep the id: an address can be renamed and given to somebody else. A member whose provider gives no id has an empty one.
- **Direct members only; nested groups are not followed.** A group inside a group is a member of kind `GROUP`: neither opened nor dropped. **A caller that turns membership into access decides what that member means.** To give nothing through nested groups, leave members of that kind out: passing a group's address to code that expands it grants access to its members.
- **A member may be somebody unknown.** A member of kind `ACCOUNT` may be outside the directory and absent from `ListAccounts`. `EVERYONE` stands for every account of the company.
- **Addresses are lower-case.**
- **The calls are separate reads**, so a change in between can show in one and not in another. A group that disappears while `ListGroups` reads it ends the stream with `engine`.

## Refusals

A refusal is a Connect error with atoom's `Refusal` detail: a reason and, where it is about a field of the request, its path.

| Code | Reason | When | Try again |
| --- | --- | --- | --- |
| `not_found` | `absent` | the directory was asked and has no such account or group. `GetAccount` of a group's or a resource's address is this too | no |
| `unavailable` | `engine` | the directory could not be asked, or did not give a full answer: connection, server error, quota | later |
| `permission_denied` | `denied` | the directory refused the driver: the grant is missing or withdrawn | after a grant |
| `failed_precondition` | `bound` | `GetGroup` only: the group is larger than the limit the host set. It is never cut | with a higher limit |
| `invalid_argument` | `schema` | an empty reference, or one the directory cannot hold | no |
| `unimplemented` | `rule` | an optional call the driver does not serve | no |

A deadline of the caller ends a call with `deadline_exceeded`.

## Serving it

The host passes the credential to a driver in code; no driver reads an environment variable or a file to find one, and there is no default-credentials lookup. (The default HTTP transport of Go honours the proxy variables; a host that does not want that passes its own `HTTPClient`.)

In one process ([record 0009](../../docs/decisions/0009-connectrpc-in-process.md)):

```go
d, err := google.New(google.Options{Tokens: tokens})
path, h := directory.NewHandler(d, directory.HandlerOptions{MaxGroupMembers: 10000})
hc, stop := socket.InProcess(path, h)
client := directoryv1alpha1connect.NewDirectoryServiceClient(hc, "http://directory", call.ClientOptions()...)
groups, err := directory.ReadGroups(ctx, client)
```

Over a UNIX socket, the same handler goes to `socket.Serve`, and the caller guard of the socket applies. No driver has a released thin main yet.

## Drivers

| Driver | Directory | Domains | Guests |
| --- | --- | --- | --- |
| [`google`](../google/README.md) | Google Workspace, the Admin SDK Directory API | when the host asks | none |
| [`entra`](../entra/README.md) | Microsoft Entra, Microsoft Graph v1.0 | yes | yes |
| [`memory`](../memory/README.md) | what the host gave it | yes | yes |

A driver implements the Go interface `directory.Directory`, which `NewHandler` serves. Its errors (`ErrNoSuchPerson`, `ErrNoSuchGroup`, `ErrNotAllowed`, `ErrRateLimited`, `ErrUnavailable`, `ErrInvalid`) become the refusals above; consumers see the port only.

The HTTP drivers bound their work: `Limits.Concurrency` (8) requests are in flight at once over all calls of one driver; throttling and server errors are tried `Limits.Attempts` (5) times, waiting as long as the provider asks, up to `Limits.MaxDelay` (60 s). A context ends every wait. No error holds a credential or a token. A redirect is never followed, and a next-page link that leaves the API's root is refused. An absence is only the API's own answer: a failure of the token source or the token endpoint is never one.

## Testing

- The conformance kit, the module `atoom.id/directory/conformance`, holds a driver to this page through a client of the port: the full group, the nested group reported, suspended, absent, guest, the broken stream and each refusal. `directory-conformance --socket PATH` runs it against a served driver (`just conformance`); the cases that need a failure or a limit to be ordered run in each driver's tests, in process. The data is the package `atoom.id/directory/fixture`.
- `directory/directorytest` holds the Go interface of a driver to its contract.
- `google/googletest` and `entra/entratest` are simulated providers over HTTP, with faults to inject.

The last two are test support: only `_test.go` files import them.

The simulated servers show what a driver does with an answer. What a provider answers, what a grant lets through and how it pages are known only against a real tenant.
