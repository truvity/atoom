# directory/google

The Google Workspace driver of the [directory port](../docs/directory-port.md), over the [Admin SDK Directory API](https://developers.google.com/workspace/admin/directory/reference/rest) (REST, v1), standard library only. Nested groups are not followed.

## Credentials

The host passes the credential in, as one of two:

| Way | How |
| --- | --- |
| A refresh token from an administrator's consent to an OAuth client | `RefreshToken(clientID, clientSecret, refreshToken, …)`. The consent must cover the scopes below; one that covered more is fine |
| A service-account key with domain-wide delegation, acting as an administrator | `ServiceAccountKey(keyJSON, subject, …)`. The key must be of type `service_account`; its `token_uri` is used. The key's client id is granted the scopes below |

The scopes are the three of `Scopes()`, all read-only: `admin.directory.user.readonly`, `admin.directory.group.readonly`, `admin.directory.group.member.readonly`. With `Options.Domains`, `GetTenant` names the verified domains and needs a fourth, `ScopeDomains` (`admin.directory.domain.readonly`). With a key, name it in `TokenOptions.Scopes` and only after granting it: with domain-wide delegation one ungranted scope refuses the whole token request. A refresh token carries what was consented to, so a request for domains can be refused until the consent covers it.

## The tenant

The tenant id is the customer id, read from a person's own record (not `customers.get`, which needs one more scope): the record of `Options.Account`, normally the administrator the token acts as, or without it of the first person of a one-person listing. With `Options.Domains`, `domains.list` follows. With `Options.CustomerID` set, a record of another customer is an error: the tenant named is the one the lists ask for. The two ids are compared exactly, case included: Google [documents `customerId`](https://developers.google.com/admin-sdk/directory/reference/rest/v1/users) as a string and says nothing of its case, so the driver does not guess that two spellings are one customer. Write the id as the directory returns it.

Under both credentials lies `directory.TokenSource`, a function that returns an access token. A service account acting as itself with an admin role of its own could be fed through it; that is unproven and this library does not test it.

## The person's id and the sign-in

An account's id is the directory's user id, returned beside its address; `Capabilities` names the claim `sub`. A host that signs people in with Google can compare the id with the `sub` of that person's ID token and report only whether the two are equal. That they are equal for a real tenant is not proven here.

## What the driver reads

| Call | Request |
| --- | --- |
| `People` | `users.list`, `projection=basic`, 500 a page |
| `Person` | `users.get`: by id, primary address or alias |
| `Groups` | `groups.list`, 200 a page |
| `Group` | `groups.get` |
| `Members` | `members.list`, `includeDerivedMembership=false`, 200 a page |
| `GroupsOf` | the person, then `groups.list` with `userKey`; a key that is no person's, a group's address included, is `absent` |

- `Suspended` is true for a suspended and for an archived account.
- `Aliases` are `aliases`, `nonEditableAliases` and the addresses of the `emails` block. The last can hold addresses of other domains.
- A member's `type` `USER`, `GROUP`, `CUSTOMER`, `EXTERNAL` becomes `person`, `group`, `everyone`, `other`. A member of no type or of any other type fails the call: it may be a person, and the list would be short.
- `users.get` answering 400 "Type not supported: userKey" (a group or a resource) is `ErrNoSuchPerson`.
- A 403 whose reason is `rateLimitExceeded`, `userRateLimitExceeded` or `quotaExceeded` is throttling. `dailyLimitExceeded` is `ErrRateLimited` too and is not retried.
- A 404 is an absence only with the reason `notFound`; any other 404 is `ErrUnavailable`. An answer of the token endpoint is never an absence.
- A listing whose `kind` is not the expected one is an error, and so is a listing of people with nobody in it: the account that reads is one.
