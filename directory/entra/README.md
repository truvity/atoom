# directory/entra

The Microsoft Entra driver of the [directory port](../docs/directory-port.md), over Microsoft Graph v1.0. Nested groups are not followed. **Nothing here has been run against a real tenant.**

## Credentials

The driver takes a `directory.TokenSource` of the host's for Graph (scope `entra.Scope`), for example from a workload identity. Application permissions:

| Permission | For |
| --- | --- |
| [`User.Read.All`](https://learn.microsoft.com/en-us/graph/api/user-list) | people, `accountEnabled`, and member persons |
| [`GroupMember.Read.All`](https://learn.microsoft.com/en-us/graph/api/group-list-members) | groups and their members |
| `Organization.Read.All` | the tenant and its verified domains |
| `Member.Read.Hidden` | groups of hidden membership, and `GroupsOf`; then set `Options.ReadsHiddenMembers` |

Without `ReadsHiddenMembers`, `Members` of a group with visibility `HiddenMembership` is `ErrNotAllowed`, and so is `GroupsOf` for everybody: Graph leaves such groups out of `memberOf` and says nothing, so the driver could not know that an answer is all of it. Set it only when `Member.Read.Hidden` is granted: the driver cannot check that.

## What the driver reads

| Call | Request |
| --- | --- |
| `People` | `/users` with `$select` (`accountEnabled` is returned only when selected), 999 a page |
| `Person` | `/users/{id or userPrincipalName}`; for an address, then a filter on `mail` or `proxyAddresses` |
| `Groups` | `/groups`, 999 a page |
| `Group` | `/groups/{id}`, or a filter on `mail` |
| `Members` | the group, then `/groups/{id}/members` with no query option |
| `GroupsOf` | the person, then `/users/{id}/memberOf`, groups only |
| `Tenant` | `/organization` with `$select=id,verifiedDomains` |

- A listing of people with nobody in it is an error: a tenant has its administrator at least.
- An account's id is the object id (claim `oid`). Its address is the sign-in name (userPrincipalName); for a guest, whose sign-in name is of the `#EXT#` form, it is `mail`. `mail` and the `smtp:` proxy addresses are aliases.
- A group among an account's memberships that comes with its type and id alone cannot be read: `GroupsOf` is then `ErrNotAllowed`.
- A 404 is an absence only with the code `Request_ResourceNotFound`.
- `Suspended` is `accountEnabled: false`. An answer without `accountEnabled` is an error, not "enabled".
- `Guest` is `userType` `Guest`. Guests are part of `People`.
- A security group with no mail has an empty `Email` and is found by id only.
- **Service principals are not listed as members** by v1.0 ([a known issue of Microsoft's](https://learn.microsoft.com/en-us/graph/known-issues)). They are not people, but the member list is short of them.
- Graph reads are [eventually consistent](https://learn.microsoft.com/en-us/graph/api/user-list): a change may show after a delay.
- A national cloud is reached with `Options.BaseURL`.
