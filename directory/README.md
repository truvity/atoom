# directory

A read-only company directory: people, groups, the direct members of a group, and whether a person is suspended. One Go contract, so that two services that need the same answers share one reader of each provider.

| Module | What it is |
| --- | --- |
| `atoom.id/directory` | the contract: the interface `Directory`, its types and its error kinds. Standard library only |
| `atoom.id/directory/google` | [Google Workspace](google/README.md), the Admin SDK Directory API |
| `atoom.id/directory/entra` | [Microsoft Entra](entra/README.md), Microsoft Graph v1.0 |
| `atoom.id/directory/memory` | [in memory](memory/README.md), for tests and development |

No module here requires anything outside the standard library.

**Nested groups are not followed.** A group inside a group is listed as a member of kind `group`; its own members are not part of the answer.

This is a library and not a port: there is no Protobuf contract, socket or thin main ([record 0062](../docs/decisions/0062-the-directory-is-a-go-library.md)).

```go
tokens, err := google.ServiceAccountKey(keyJSON, "admin@example.com", google.TokenOptions{})
d, err := google.New(google.Options{Tokens: tokens})

members, err := d.Members(ctx, "eng@example.com")
switch {
case errors.Is(err, directory.ErrNoSuchGroup):     // there is no such group
case errors.Is(err, directory.ErrNotAllowed):      // a grant is missing
case errors.Is(err, directory.ErrRateLimited):     // ask later
case errors.Is(err, directory.ErrUnavailable):     // ask later
}
```

The contract, its errors and how to test against it are in [the directory page](docs/directory.md).
