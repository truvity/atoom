# directory/google

The Google Workspace driver of the [directory contract](../docs/directory.md), over the [Admin SDK Directory API](https://developers.google.com/workspace/admin/directory/reference/rest) (REST, v1), standard library only. Nested groups are not followed.

## Credentials

The host passes the credential in, as one of two:

| Way | How |
| --- | --- |
| A refresh token from an administrator's consent to an OAuth client | `RefreshToken(clientID, clientSecret, refreshToken, …)`. The consent must cover the scopes below; one that covered more is fine |
| A service-account key with domain-wide delegation, acting as an administrator | `ServiceAccountKey(keyJSON, subject, …)`. The key must be of type `service_account`; its `token_uri` is used. The key's client id is granted the scopes below |

The scopes are the three of `Scopes()`, all read-only: `admin.directory.user.readonly`, `admin.directory.group.readonly`, `admin.directory.group.member.readonly`. `Tenant` needs a fourth, `ScopeDomains` (`admin.directory.domain.readonly`). With a key, name it in `TokenOptions.Scopes` and only after granting it: with domain-wide delegation one ungranted scope refuses the whole token request. A refresh token carries what was consented to, so a request for domains can be refused until the consent covers it.

## Beyond the shared interface

These are the Google driver's own; `directory.Directory` does not have them.

| Call | What it gives | Request |
| --- | --- | --- |
| `Tenant(ctx, account)` | The customer id and the verified domains | `users.get` of `account` for `customerId` (not `customers.get`, which needs one more scope), then `domains.list` |
| `GroupsOf(ctx, key)` | The groups a person is a direct member of; unknown key is `ErrNoSuchPerson` | `groups.list` with `userKey` |
| `Probe(ctx)` | Whether the credential reads now | `users.list`, one person |

`GroupsOf` needs the group scope only. Nested groups are not followed here either.

Under both lies `directory.TokenSource`, a function that returns an access token. A service account acting as itself with an admin role of its own could be fed through it; that is unproven and this library does not test it.

## The person's id and the sign-in

`Person.ID` is the directory's user id, returned beside `Email`. A host that signs people in with Google can compare it with the `sub` of that person's ID token and report only whether the two are equal. That they are equal for a real tenant is not proven here.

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
- A 403 whose reason is `rateLimitExceeded`, `userRateLimitExceeded` or `quotaExceeded` is throttling. `dailyLimitExceeded` is `ErrRateLimited` too and is not retried.
- A 404 is an absence only with the reason `notFound`; any other 404 is `ErrUnavailable`. An answer of the token endpoint is never an absence.
- A listing whose `kind` is not the expected one is an error.
