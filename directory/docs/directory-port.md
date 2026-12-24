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

- **A full answer or an error.** A page that fails, is cut off, repeats or has the wrong shape is an error. A list is never returned short. Where a provider would leave something out and say nothing, the call is `denied`: `ListGroupsOf` of an Entra driver that is not said to read hidden members.
- **A stream that does not end cleanly is no answer.** A client that read some messages and then an error has nothing. `directory.ReadAccounts` and `directory.ReadGroups` keep this, join the messages of one group, and refuse a message with no group, no id or no account state.
- **Only `absent` means not there.** Every other refusal says nothing about whether an account or a group exists. Read the reason and not the code alone: a route that is not there is `not_found` too. `directory.IsAbsent(err)` does.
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
| `invalid_argument` | `schema` | in a read of one thing (`GetAccount`, `GetGroup`, `ListGroupsOf`): an empty reference, one the directory cannot hold, or one the provider calls wrong in its own error format | no |
| `unimplemented` | `rule` | an optional call the driver does not serve | no |

A deadline of the caller ends a call with `deadline_exceeded`.

`GetTenant`, `ListAccounts` and `ListGroups` ask about nothing the caller named: whatever the provider calls wrong or missing in them is `engine`, never `absent` or `schema`. A 400 that is not in the provider's error format (from a proxy, say) and a later page that is refused (an expired page token) are `engine` in every call.

A request the driver built from the directory's own id (the members of a found group, the groups of a found account) that the provider calls wrong is `engine`: the caller's request was not.

**The host's log.** A refusal carries none of the driver's error. `HandlerOptions.OnError(ctx, procedure, err)` is told of it, and of a panic of the driver, which the port answers with `engine`: the error kind, and of a `directory.Error` the operation, the HTTP status, the provider's code (also a `AADSTS…` code found in a token source's error) and a short class, `Class`: the driver's own words and what went wrong with the connection (DNS, TLS, connection refused, timeout). No provider's message and no cause's text is passed on. `Code` and `Class` are passed on as their author wrote them: the drivers here, or a host's own token source that returns a `directory.Error`, which must put no token, credential or person's address in either. `ObjectID` is the provider's opaque id of the group whose members could not be read, so that an operator can find it; an id that looks like an address is dropped. The client's refusal does not carry it. A panic is a `directory.PanicError` with the stack and without the panic's value. It is recovered, so nothing else logs it: **a host that sets no `OnError` sees nothing.**

**A host's own token source.** A source that keeps its token asks `directory.TokenRejected(ctx, token)` and fetches a new one when the API has just refused the one it holds.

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

The HTTP drivers bound their work: `Limits.Concurrency` (8) requests are in flight at once over all calls of one driver, and a request that waits to be tried again holds no place, so a throttled list does not hold up a read of one thing. Throttling and server errors, of the API or of the token source, are tried `Limits.Attempts` (5) times, waiting as long as the provider asks, up to `Limits.MaxDelay` (60 s). A token the API refuses (401) is asked for again once, and the token sources of `google` then drop the one they kept. A context ends every wait, and a host's `HTTPClient` without a timeout gets one of a minute. No error holds a credential or a token. A redirect is never followed, and a next-page link that leaves the API's root is refused. An absence is only the API's own answer: a failure of the token source or the token endpoint is never one.

## Testing

- The conformance kit, the module `atoom.id/directory/conformance`, holds a driver to this page through a client of the port: the full group with members of every kind, the nested group reported, suspended, absent, guest, the broken list of accounts, groups, members and an account's groups, a throttled directory and each refusal. `directory-conformance --socket PATH` runs it against a served driver (`just conformance`). Over a socket nobody can order a failure or a limit, so those cases do not run, and the command lists them at the end: they run in each driver's tests, in process. The data is the package `atoom.id/directory/fixture`; a directory with no member that stands for everyone passes `--without-everyone`.
- `directory/directorytest` holds the Go interface of a driver to its contract.
- `google/googletest` and `entra/entratest` are simulated providers over HTTP, with faults to inject.

The last two are test support: only `_test.go` files import them.

The simulated servers show what a driver does with an answer. What a provider answers, what a grant lets through and how it pages are known only against a real tenant.
