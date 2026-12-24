# The directory contract

## Calls

| Call | Answer |
| --- | --- |
| `People` | every person, suspended ones included |
| `Person(key)` | one person, or `ErrNoSuchPerson` |
| `Groups` | every group, without members |
| `Group(key)` | one group, or `ErrNoSuchGroup` |
| `Members(key)` | the direct members of one group, or `ErrNoSuchGroup` |

A key is the provider's id or an email address: a key with `@` is an address. There is no call that writes.

## Rules

- **A full answer or an error.** A page that fails, a page that is cut off, a repeated page and an answer of the wrong shape are errors. A list is never returned short.
- **Suspended is not absent.** A suspended person is returned with `Suspended` set. A deleted one is `ErrNoSuchPerson`.
- **A stable id beside the email.** `Person.ID` is the Google user id or the Entra object id (never the per-application subject of a token). Keep the id: an address can be renamed and given to somebody else.
- **Nested groups are not followed.** `Members` returns direct members. A nested group is a member of kind `group`: it is neither expanded nor dropped. **A caller that turns membership into access decides what that member means.** To give nothing through nested groups, take only members of the other kinds; passing a group's address on to code that expands it grants access to its members.
- **A member may be somebody unknown.** A member of kind `person` may be outside the directory and absent from `People`. A member of kind `everyone` stands for every person of the company.
- **Bounds.** `Limits.Concurrency` (8) requests are in flight at once, over all calls of one driver. Throttling and server errors are tried `Limits.Attempts` (5) times, waiting as long as the provider asks, up to `Limits.MaxDelay` (60 s); a longer wait fails at once. A context ends every wait.
- **The host passes the credential in.** No driver reads an environment variable or a file to find one, and there is no default-credentials lookup. (The default HTTP transport of Go honours the proxy variables; a host that does not want that passes its own `HTTPClient`.)
- **No secret in an error.** An error holds no credential and no token. The provider's message is kept, cut to 300 bytes, with the token removed. A redirect is never followed, and a link to a next page that leaves the API's root is refused.

## Errors

| `errors.Is` | Meaning | Try again |
| --- | --- | --- |
| `ErrNoSuchPerson` | the directory says there is no such person | no |
| `ErrNoSuchGroup` | the directory says there is no such group | no |
| `ErrNotAllowed` | 401, 403, a refused token request, or an answer the driver can see is not all of it for lack of a grant | after a grant |
| `ErrRateLimited` | throttling outlasted the retries | later |
| `ErrUnavailable` | no answer, a server error, or not a full answer | later |

An absence is only the API's own answer: a failure of the token source or the token endpoint, whatever its status, is never one.

A driver may have calls of its own beyond this contract: [`google`](../google/README.md) has `Tenant`, `GroupsOf` and `Probe`.

An error is at most one of these. Anything else (a key that is no key, a request the provider calls wrong, an address that several people hold, an error of the host's own token source) says nothing about whether a person or group exists. `errors.As` with `*directory.Error` gives the operation, the HTTP status and the provider's code.

The token request of the Google credentials is tried once: its failure is returned with its kind.

## A whole directory

`People` and `Groups` list; `Members` reads one group. A caller that wants every group's members calls `Members` for each, from as many goroutines as it likes: the driver bounds the requests. The calls are separate reads, so a change in between can show in one and not in another.

## Testing without a tenant

- [`memory`](../memory/README.md) holds what the test gives it.
- `google/googletest` and `entra/entratest` are simulated servers: the driver runs as it does against the provider, over HTTP, from a fixture of `directorytest`, with faults to inject (`Inject`) and answers to replace (`Override`).
- `directorytest.Run` is the conformance suite. Every driver here passes it, and a driver from elsewhere can.

These are test support: only `_test.go` files import them.

```go
server := googletest.New(t, directorytest.NewFixture())
d, err := google.New(server.Options())
server.Inject(directorytest.Down)
_, err = d.People(ctx) // errors.Is(err, directory.ErrUnavailable)
```

The simulated servers show what a driver does with an answer. What a provider answers, what a grant lets through and how it pages are known only against a real tenant.
