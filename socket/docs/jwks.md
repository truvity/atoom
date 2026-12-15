# Verifying a token against a remote key set: `socket/jwks`

`github.com/truvity/atoom/socket/jwks` (Go, standard library only; [record 0046](../../docs/decisions/0046-a-shared-remote-jwks-verifier-with-token-profiles.md)) verifies a JWT against the key set that an issuer publishes, under a profile the caller sets. It holds the rules once: the algorithm, the `typ` header, `iat`, the cap on `exp - iat`, the audience, the refusal of an ID token, a floor on the fetches that an unknown `kid` causes, a stale window, and a fetch client that cannot be turned on a private address. It says that a token is genuine and acceptable under the profile, and not what the caller is: reading the claims that name a workload stays in the caller (`socket/satoken` reads the `kubernetes.io` claims of a ServiceAccount token, and is the Kubernetes profile of this package).

## How a host picks the profile

A host decides, once, when it builds the verifier:

| Choice | Field | What to pick |
|---|---|---|
| The issuers | `Options.Issuers` | One entry per `iss` it trusts. By default the key set is found by the issuer's discovery document (`<issuer>/.well-known/openid-configuration`, whose `issuer` must be the entry's name exactly); `JWKSURI` names the key set instead (an API server inside a cluster); `StaticKeys` is a key set document used as it is, with no HTTP. `CAFile` and `BearerFile` are read at each fetch. |
| A key endpoint on a private address | `Issuer.AllowPrivate` | Only for an issuer whose key endpoint is on a loopback, private or shared address (an in-cluster API server, a test server). It is per issuer; link-local, multicast and unspecified addresses stay refused. |
| The audience | `Profile.Audiences`, `Profile.Audience` | The audiences the host accepts. `AudienceAny` (default): `aud` holds one of them. `AudienceExact`: `aud` is exactly one value and it is one of them, so a list with ours plus others is refused. `WithAudience(...)` on a call replaces the list for that call. |
| The algorithms | `Profile.Algorithms` | The subset of RS256, ES256 and ES384 that the issuer signs with; nothing else reaches a key. RSA keys must be 2048 bits or more; ES256 takes P-256 and ES384 takes P-384. |
| The `typ` | `Profile.Types` | `TypeATJWT` for an issuer that follows RFC 9068, `TypeJWT` for one that does not, `TypeAbsent` for no header. List only what the issuer sends: a wrong `typ` is how an ID token passes as an access token. |
| `iat`, the cap, the skew | `Profile.IATOptional`, `MaxLifetime`, `Skew` | `iat` is required unless the issuer omits it; the cap bounds `exp - iat` (24 hours by default); the skew is 60 seconds by default and at most 5 minutes. |
| Per issuer | `Issuer.Algorithms`, `Audiences`, `Audience`, `MaxLifetime`, `Skew` | Override the profile for one issuer: a cap of 300 s by default and 600 s for a cluster issuer. |

```go
v, err := jwks.New(ctx, jwks.Options{
	Profile: jwks.Profile{Audiences: []string{"seal-host"}, Audience: jwks.AudienceExact, Algorithms: []jwks.Algorithm{jwks.ES384},
		Types: []string{jwks.TypeATJWT}, MaxLifetime: 300 * time.Second},
	Issuers: []jwks.Issuer{{Name: "https://issuer.example"}, {Name: "https://cluster.example", MaxLifetime: 600 * time.Second}},
})
res, err := v.Verify(ctx, token)
// res.Issuer, res.Claims.Subject, res.Claims.ID, res.Raw["scope"]; errors.Is(err, jwks.ErrExpired)
```

`Ready()` (or `IssuerReady(name)`) says whether the key sets are in, for the readiness of a host; until then every token is refused with `ErrKeys`.

## What a refusal is

A refusal is a `jwks.Error`, a fixed word for the log and never the token; tell them apart with `errors.Is`: `ErrMalformed`, `ErrAlgorithm`, `ErrType`, `ErrIssuer`, `ErrKeys`, `ErrKid`, `ErrSignature`, `ErrAudience`, `ErrClaims`, `ErrExpired`, `ErrNotYetValid`, `ErrLifetime`, `ErrIDToken`. A token is checked in this order: size and strict base64url; the header (one strict JSON object, `alg`, `kid`, the `typ` allow-set, none of `crit`, `jku`, `jwk`, `x5u`, `x5c`); the issuer (with several issuers, `iss` is read from the unverified payload only to pick the key set, and one outside the set is refused before any key is looked for; with one issuer the signature is checked first, as `satoken` always did); the issuer's algorithms; the key; the signature; then `iss`, `aud`, `nonce` and `at_hash` (an ID token is refused), `exp`, `iat`, the cap, `nbf`.

## The key sets and the fetch

Each key set is fetched in the background and refreshed every 15 minutes, or at the answer's `Cache-Control: max-age` between 5 minutes and 24 hours. A token with an unknown `kid` causes one fetch that every waiting request shares, at most once per `UnknownKidFloor` (30 seconds) per issuer, so a flood of made-up kids does not reach the issuer; with a warm cache and a known `kid` a verification makes no network call. When a refresh fails the last good set is kept for `KeepLastGood` (24 hours), then the verifier refuses with `ErrKeys`. A set is bounded to 256 KiB and 64 keys.

The fetch is https only, follows no redirect, reads no proxy variable, has a timeout (10 seconds) and a body cap, and refuses loopback, private, link-local, multicast, unspecified and CGNAT addresses (and the NAT64 and 6to4 forms that embed an IPv4 address) on the address the name resolved to, on every connection attempt. The bearer file's token goes only to the host of the configured source.

## Testing a consumer

`Issuer{Name: "test-issuer", StaticKeys: jwksJSON}` verifies tokens signed by the test's own keys with no server and no clock of the network; `Options.Now` moves the verifier's clock.
