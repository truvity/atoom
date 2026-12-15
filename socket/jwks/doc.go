// Package jwks verifies a JWT against a key set that an issuer publishes (a remote JSON Web Key Set), under a profile that the caller sets
// (record 0046). It is the one place of the rules that every verifier of an access token needs: the algorithm, the typ header, iat, the
// cap on exp - iat, the audience, the refusal of an ID token, a floor on the fetches that an unknown kid causes, a stale window, and a
// fetch client that cannot be turned on a private address. It uses the standard library only.
//
// The package knows no token kind. A caller passes a [Profile] and the [Issuer]s it trusts, and the package enforces them; it says that a
// token is genuine and acceptable under the profile, and not what the caller is. Reading the claims that name a workload (the
// kubernetes.io claims of a ServiceAccount token, the claims of a cloud's workload token) stays in the caller's own code: see
// [github.com/truvity/atoom/socket/satoken], the profile of Kubernetes ServiceAccount tokens, which is built on this package.
//
// # Picking the profile
//
// A host chooses, once, at construction:
//
//   - the issuers: each by its iss, with discovery (<issuer>/.well-known/openid-configuration, the issuer in the document matched
//     exactly), or a configured JWKSURI, or StaticKeys (no HTTP: for a host that holds the keys and for tests); optionally a CA file and
//     a bearer file; and AllowPrivate when the key endpoint is on a private address (an in-cluster API server);
//   - the audiences, and the rule: AudienceAny (aud holds one of them; the default) or AudienceExact (aud is exactly one value, and it
//     is one of them: a list that holds ours plus others is refused);
//   - the algorithms from RS256, ES256 and ES384 (RSA keys of 2048 bits or more; P-256 with ES256, P-384 with ES384);
//   - the typ headers: TypeATJWT for an issuer that follows RFC 9068, TypeJWT for one that does not, TypeAbsent for no typ;
//   - whether iat is required (it is, unless Profile.IATOptional), the longest exp - iat, the clock skew and the largest token.
//
// The algorithms, the typ allow-set, the audiences (and their rule), the longest lifetime and the skew are defaults of the [Profile] that
// an [Issuer] may override: a cap of 300 s for most issuers and 600 s for a cluster issuer, ES384 for one issuer and RS256 for another,
// TypeAbsent for a cluster whose tokens carry no typ and TypeJWT for an issuer whose tokens say "JWT". Each issuer accepts exactly its
// own. The algorithms, the types and the audiences must be set on the profile or on every issuer. A call may also
// replace the accepted audiences with [WithAudience].
//
//	v, err := jwks.New(ctx, jwks.Options{
//		Profile: jwks.Profile{Audiences: []string{"seal-host"}, Audience: jwks.AudienceExact, Algorithms: []jwks.Algorithm{jwks.ES384},
//			Types: []string{jwks.TypeATJWT}, MaxLifetime: 300 * time.Second},
//		Issuers: []jwks.Issuer{{Name: "https://issuer.example"}, {Name: "https://cluster.example", MaxLifetime: 600 * time.Second}},
//	})
//	res, err := v.Verify(ctx, token) // res.Issuer, res.Claims.Subject, res.Raw["scope"]; errors.Is(err, jwks.ErrExpired)
//
// # What a refusal is
//
// A refusal is an [Error], a fixed word for the log, never the token; tell them apart with errors.Is. A token is accepted when, in this
// order: it is at most MaxTokenSize and three parts of strict base64url; its header is one strict JSON object (no duplicate member) with
// an alg that is RS256, ES256 or ES384 (anything else, none and HMAC among them, never reaches a key), a kid, a typ in the profile's
// allow-set, and none of crit, jku, jwk, x5u and x5c; with several issuers, iss (read from the still unverified payload, for the choice of
// keys only) is one of them; the issuer's profile accepts the algorithm; the key set has the kid, of that algorithm; the signature
// verifies; iss is the issuer; aud matches; the token has no nonce or at_hash (an ID token is not an access token); exp, and iat unless
// optional, are present, now < exp + skew, iat <= now + skew and exp - iat <= the longest lifetime; nbf, when present, is <= now + skew.
// With exactly one issuer the signature is checked before iss is compared, as satoken has always done; with several, an iss outside the
// set is refused before any key is looked for.
//
// # Starting, and fetching on demand
//
// [New] makes no request and starts nothing: a missing discovery document or key set is [ErrKeys] on each request, and never an error of
// New. The first request that needs a key set fetches it (one fetch, shared by the requests that wait for it; after a failure, at most
// one attempt in 30 seconds), and a set older than its refresh interval is refreshed by the first request that sees it, while that request
// goes on with the set it has. A host that wants to fail fast at startup calls [Verifier.Prefetch], which fetches every issuer's set and
// names the issuers that failed; one that wants the sets kept warm with no request calls [Verifier.Start]. The discovery document and the
// key set are fetched with no credential unless the issuer names a BearerFile.
//
// # Concurrency
//
// A [Verifier], [Verifier.Verify], [Verifier.VerifyRequest] and the [Middleware] are safe for use from many goroutines at once, per
// request, with the key sets shared: a fetch for an unknown kid (a key rotation) is made once while other requests go on verifying, and
// the requests that wait for it share its result.
//
// # In an HTTP server
//
// [Verifier.VerifyRequest] reads the token from a named header (the bare token, or "Bearer <token>") and verifies it; a header that is
// absent or empty is [ErrNoToken], apart from [ErrMalformed], so that a host that also accepts a client certificate can fall back to it.
// [Middleware] wraps a handler: it admits a request whose token verifies (and, with [WithCallers], whose (issuer, sub) is on the host's
// list), puts the [Result] in the request context ([FromContext]), and answers a refusal with a fixed body that echoes nothing: 401, 403
// for a caller that is not listed ([ErrCaller]), 503 while the keys are unavailable.
//
//	h := jwks.Middleware(v, "X-Workload-Token",
//		jwks.WithCallers(jwks.Caller{Issuer: "https://oidc.cluster-a.example", Subject: "system:serviceaccount:ns:sa"}))(next)
//	// in next: res, ok := jwks.FromContext(r.Context())
//
// # The key sets
//
// Each issuer's key set is refreshed every 15 minutes, or at the answer's Cache-Control max-age when it is
// between 5 minutes and 24 hours. A token with an unknown kid causes one fetch, shared by every request that waits for it, and at most
// one in UnknownKidFloor (30 seconds by default) per issuer, so a flood of made-up kids cannot make the verifier hammer an issuer. When a
// refresh fails, the last good set is kept for KeepLastGood (24 hours by default); past it, the verifier refuses with [ErrKeys]. With a
// warm cache and a known kid, a verification makes no network call. A set of more than MaxKeys keys or MaxKeySetSize bytes is refused.
//
// # The fetch client
//
// The fetch is https only, follows no redirect, reads no proxy variable, reads at most MaxKeySetSize bytes in FetchTimeout, and refuses
// loopback, private, link-local, multicast, unspecified and CGNAT addresses on the address the name resolved to, on every connection
// attempt (not on the name). [Issuer.AllowPrivate] allows loopback, private and CGNAT addresses for that issuer; no flag turns the other
// checks off.
package jwks
