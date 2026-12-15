# 0046. A shared remote-JWKS verifier with token profiles: one package, the caller sets the profile

Status: accepted, 2026-12-15 (owner decision, 2026-12-15; [issue #162](https://github.com/truvity/atoom/issues/162)). Builds on [0027](0027-a-network-listener-with-tls-and-workload-identity.md), whose `socket/satoken` is the first of its kind and is rebuilt on this package; it changes none of 0027's decisions. Built in [pull request #197](https://github.com/truvity/atoom/pull/197) and released in the next minor version, 0.18.0.

## Context

Three codebases verify a JWT access token against a key set that an issuer publishes, and each holds its own copy of the same rules:

- **`socket/satoken`** (record 0027) verifies projected Kubernetes ServiceAccount tokens for the network listener. It takes RS256 and ES256 (P-256 only), a `typ` that is `JWT` or absent, one issuer, the key set from the issuer's discovery document or a configured URL, an unknown `kid` fetched at most once in 30 seconds, and a stale set kept for 24 hours. It uses the standard library only.
- **session's bearer routes** verify an issuer's access token. session uses a general OIDC library and adds by hand the checks the library lacks: the `typ` header, `iat`, and a floor on refetch for an unknown `kid` ([issue #162](https://github.com/truvity/atoom/issues/162) has the places).
- **The sluis exchange** verifies subject tokens of several issuers, with ES384, ES256 and RS256, an audience list, a floor of 30 seconds per issuer for an unknown `kid`, and an egress client that follows no redirect and refuses private ranges. It is built on a JOSE library.

New consumers need the same check, and each would copy it a fourth time:

- **a product's gate sidecar** that checks workload tokens issued by a cloud's token service. It is needed by about 2027-01-05;
- **the audit seal host and its reader**, which take several issuers, an audience the caller chooses, and ES384;
- **session's bearer routes**, which stop carrying the checks by hand;
- **later, the sluis exchange**.

A token with the wrong `typ` is the way an ID token passes as an access token, and an unknown `kid` is the way a caller makes a verifier hammer an issuer. These two rules should be written and tested once.

## Decision

### Where it lives

**A new package of the `socket` module, proposed name `socket/jwks`** (the name is settled in the pull request, as 0027 did for `satoken`). It sits beside `socket/satoken` and `socket/spiffe`, and the name says what it holds: the verification of a token against a remote JSON Web Key Set. It is not named for a token kind (`bearer`, `access`) because the caller chooses the kind.

The `socket` module is already listed in [tools/isolation/shared.txt](../../tools/isolation/shared.txt), so the package needs **no new module, no new tag and no new isolation entry**. It depends on **the standard library only**: `crypto/rsa`, `crypto/ecdsa`, `encoding/json`, `net/http`. The module gains no dependency.

### What the caller sets: the profile

The package knows no token kind. The caller passes a profile, and the package enforces it:

- **Issuers**, several, keyed by `iss`. Each has either discovery (`<issuer>/.well-known/openid-configuration`, the issuer in the document matched exactly) or a configured `jwks_uri`, and optionally a CA file and a bearer file, as `satoken` has them. A token whose `iss` is not among them is refused before any key is looked for.
- **Audience**: one, or a list the caller accepts; the caller chooses it.
- **Algorithms**: an allow-set from RS256, ES256 and ES384. An RSA key must be 2048 bits or more; an EC key must be P-256 (with ES256) or P-384 (with ES384). `none`, the HMAC family and every other algorithm never reach a key.
- **`typ`**: an allow-set from absent, `JWT` and `at+jwt`.
- **`iat`**: required or optional.
- **The cap on `exp - iat`**, and **the skew** for the clocks of the two sides.
- **The maximum token size.**
- **Refusal of ID tokens**: a token that carries `nonce` or `at_hash` is refused.
- **Forbidden headers**: `crit`, `jku`, `jwk`, `x5u` and `x5c` are refused, as `satoken` refuses them.
- **Strict JSON** for the header and the claims: one object, no duplicate name, strict base64url.

A refusal is a fixed word for the log, never the token, as in `satoken`.

### The key sets

- **A refetch floor for an unknown `kid`, per issuer**: one fetch that every waiting request shares, at most once in the floor (30 seconds by default).
- **A refresh interval bounded by `max-age`**: a default interval, moved to the answer's `Cache-Control: max-age` between a lower and an upper bound.
- **A keep-last-good stale window**: when a refresh fails the last good set is kept for a window (24 hours by default), and a verifier that holds no set recent enough refuses with a word that says so.
- The size of a key set and the number of its keys are bounded.

### The fetch client is hardened

As in the sluis egress, and by default:

- **https only**, no redirect followed, no proxy variable read;
- **a cap on the body** and **a timeout**;
- **private, loopback, link-local, multicast, unspecified and CGNAT addresses are refused**, checked on the address the name resolved to, on every connection attempt, not on the name.

**An issuer entry may allow a private address explicitly.** An in-cluster API server as an issuer needs it, and the host that configures such an issuer says so in its configuration, per issuer. No flag turns the other checks off.

### What it returns

The verified claims, as a generic map or struct, with the issuer that matched. **Profile-specific identity extraction stays in the profiles**: reading `kubernetes.io` and `sub` into a `Workload` stays in `socket/satoken`; a gate sidecar maps its cloud token's claims into its own identity; the audit seal host reads its own claims. The package says that a token is genuine and acceptable under the profile, and not what the caller is.

### `socket/satoken` is rebuilt on it

`socket/satoken` becomes the Kubernetes ServiceAccount profile of this package: one issuer, RS256 and ES256, `typ` `JWT` or absent, `iat` required, the lifetime cap, and the extraction of the `kubernetes.io` claims. **Its tests pass unchanged**, and its behaviour does not change; that is the proof that the extraction took nothing out. The listener's hook (`socket.TokenAuthenticator`) does not change.

### The tests

A test set for the profiles a consumer needs: `at+jwt`, `JWT` (an issuer that does not follow RFC 9068), a missing `iat`, `exp - iat` over the cap, an ID token refused, an unknown `kid` that cannot make the verifier hammer the issuer, an issuer outside the set, an algorithm outside the profile, a redirect from the key endpoint, a key endpoint on a private address with and without the explicit allowance, and a stale set. The page of the package says how a host picks the profile.

## Consequences

- **The first gate consumer** (a product's gate sidecar for cloud-issued workload tokens) takes the package with its own profile: its issuers, its audience, ES256 or RS256 as the cloud signs. It is needed by 2027-01-05; the build is [pull request #197](https://github.com/truvity/atoom/pull/197) and the release is a minor one, 0.18.0.
- **The audit seal host and its reader** take it with several issuers, the audience they choose and ES384. Each maps the claims to the role of its caller in its own code.
- **session's bearer routes** drop the checks they carry by hand (the `typ` header, `iat`, the floor on refetch) and take the package with an `at+jwt` or `JWT` profile of its issuer.
- **The sluis exchange moves onto it later**, as a rewrite in sluis's repository and not as atoom's work. Until then it keeps its own verifier; the two agree on the rules above, and the exchange's tests are the first check that the package is enough for it.
- **`socket/satoken` shrinks** to a profile and the extraction of its claims. The listener and the seal kit through the network listener are the tests that nothing changed.
- **One more public surface in the `socket` module**, and one more thing to keep strict. The package is added in a minor version (0.x), and the existing surface does not change.
- **The Rust half** of the module (`atoom-socket`) stays as 0027 left it: a Rust consumer of this verifier is a step of its own, when one asks.

## Roads not taken

- **A new Go module for the verifier.** Not taken: more tags and more isolation work for a package that the `socket` module already carries the rules for, and no consumer wants the verifier without the module's other parts.
- **A JOSE library** (the one the sluis exchange and the seal block use). Not taken: the `socket` module is standard library only (0027), and the package needs verification of three algorithms and a key set, which the standard library does.
- **Extending `socket/satoken` in place.** Not taken: it is Kubernetes-specific (one issuer, the `kubernetes.io` claims, a pod binding), and a gate sidecar or a bearer route would import the name of a profile that is not theirs.
- **Moving the sluis exchange's code.** Not taken: it is tied to sluis's configuration, its signer and its store. The rules move into the package by being written once; the exchange follows with a rewrite of its own.
