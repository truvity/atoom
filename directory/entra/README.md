# directory/entra

The Microsoft Entra driver of the [directory contract](../docs/directory.md), over Microsoft Graph v1.0, standard library only. Nested groups are not followed.

## Credentials

The driver takes a `directory.TokenSource` of the host's for Graph (scope `entra.Scope`), for example from a workload identity. Application permissions:

| Permission | For |
| --- | --- |
| [`User.Read.All`](https://learn.microsoft.com/en-us/graph/api/user-list) | people, `accountEnabled`, and member persons |
| [`GroupMember.Read.All`](https://learn.microsoft.com/en-us/graph/api/group-list-members) | groups and their members |
| `Member.Read.Hidden` | only for groups of hidden membership; then set `Options.ReadsHiddenMembers` |

Without `ReadsHiddenMembers`, `Members` of a group with visibility `HiddenMembership` is `ErrNotAllowed`: the driver could not know that an answer is all of it.

## What the driver reads

| Call | Request |
| --- | --- |
| `People` | `/users` with `$select` (`accountEnabled` is returned only when selected), 999 a page |
| `Person` | `/users/{id or userPrincipalName}`; for an address, then a filter on `mail` or `proxyAddresses` |
| `Groups` | `/groups`, 999 a page |
| `Group` | `/groups/{id}`, or a filter on `mail` |
| `Members` | the group, then `/groups/{id}/members` with no query option |

- `Person.ID` is the object id. `Email` is `mail`, else the userPrincipalName. `Aliases` are the userPrincipalName (unless it is a guest's `#EXT#` form) and the `smtp:` proxy addresses.
- `Suspended` is `accountEnabled: false`. An answer without `accountEnabled` is an error, not "enabled".
- `Guest` is `userType` `Guest`. Guests are part of `People`.
- A security group with no mail has an empty `Email` and is found by id only.
- **Service principals are not listed as members** by v1.0 ([a known issue of Microsoft's](https://learn.microsoft.com/en-us/graph/known-issues)). They are not people, but the member list is short of them.
- Graph reads are [eventually consistent](https://learn.microsoft.com/en-us/graph/api/user-list): a change may show after a delay.
- A national cloud is reached with `Options.BaseURL`.
