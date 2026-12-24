# directory/google

The Google Workspace driver of the [directory contract](../docs/directory.md), over the [Admin SDK Directory API](https://developers.google.com/workspace/admin/directory/reference/rest) (REST, v1), standard library only. Nested groups are not followed.

## Credentials

The driver takes a `directory.TokenSource`. The token needs the three read-only scopes of `Scopes()`: `admin.directory.user.readonly`, `admin.directory.group.readonly`, `admin.directory.group.member.readonly`.

| Way | How |
| --- | --- |
| A service-account key with domain-wide delegation, acting as an administrator | `ServiceAccountKey(keyJSON, subject, …)`. The key must be of type `service_account`; its `token_uri` is used |
| A refresh token from an administrator's consent | `RefreshToken(clientID, clientSecret, refreshToken, …)` |
| A service account acting as itself, holding a read-only admin role | a token source of the host's, and `Options.CustomerID` set to the Workspace's customer id |

The third way needs no key file and no delegation: an administrator assigns the service account a role with the privileges to read users and groups. It has **not been tried against a real tenant** by this library. `my_customer`, the default, names the tenant of the account the token acts as, and a service account acting as itself has none of its own, so name the id.

## What the driver reads

| Call | Request |
| --- | --- |
| `People` | `users.list`, `projection=basic`, 500 a page |
| `Person` | `users.get`: by id, primary address or alias |
| `Groups` | `groups.list`, 200 a page |
| `Group` | `groups.get` |
| `Members` | `members.list`, `includeDerivedMembership=false`, 200 a page |

- `Suspended` is true for a suspended and for an archived account.
- `Aliases` are `aliases`, `nonEditableAliases` and the addresses of the `emails` block. The last can hold addresses of other domains.
- A member's `type` `USER`, `GROUP`, `CUSTOMER`, `EXTERNAL` becomes `person`, `group`, `everyone`, `other`.
- `users.get` answering 400 "Type not supported: userKey" (a group or a resource) is `ErrNoSuchPerson`.
- A 403 whose reason is `rateLimitExceeded`, `userRateLimitExceeded` or `quotaExceeded` is throttling.
- A listing whose `kind` is not the expected one is an error.
