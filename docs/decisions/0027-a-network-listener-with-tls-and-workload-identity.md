# 0027. A network listener for the socket: TLS, and a workload-identity authenticator (Kubernetes projected ServiceAccount tokens)

Status: accepted, 2026-11-30 (the owner's answers: Q1 A, Q2 A, Q3 A, Q4 A, Q5 A, Q6 A, Q7 A, Q8 B; step B16 of the [plan](../plan.md))

## Context

- **Every atoom server today is a UNIX socket** guarded by the kernel's peer credentials ([socket guard](../socket-guard.md), [0018](0018-a-hosts-rule-on-the-socket-guard.md)). The guard says what it is not: "not authentication between hosts. It is for a UNIX socket on one machine."
- **audit's seal host moves into a pod of its own.** truvity/audit's `audit-seal` hosts atoom's `seal` block and decides each call by the role of the caller's uid (`seal.Decide`, its records [0020](https://github.com/truvity/audit/blob/master/docs/decisions/0020-the-writer-moves-here-first-and-reads-nats-jetstream.md#the-seal-host) and [0024](https://github.com/truvity/audit/blob/master/docs/decisions/0024-the-seal-host-of-audit-and-who-creates-a-pseudonym-key.md)). It ran as a container beside the writer, in the same pod. On 2026-11-30 the owner decided, in audit's usage track, that on Kubernetes `audit-seal` runs as its own pod, apart from the writer. The writer then reaches the seal over the network, and a uid no longer names it. audit's record 0031 (being written) names this step as its dependency, and its choice C1 (owner, 2026-11-30) is "TLS and a projected ServiceAccount token".
- **The clusters.** One cluster kind gives pods their cloud identity by EKS Pod Identity, another (Talos) by IRSA; the charts support both. Either way every pod has a projected ServiceAccount token from its cluster's API server. With IRSA the cluster's issuer, its discovery document and its key set are public, because the cloud's token service fetches them; an EKS cluster's issuer is public too. atoom names neither: the issuer and the key-set URL are the host's configuration ([0021](0021-drivers-know-no-deployment-shapes.md)).
- **sluis plans the same check** for its own Kubernetes runtime. sluis is Rust. One design serves both.
- **Both sides of the first consumer are Go.** `audit-seal` (`seal/cmd/audit-seal` in truvity/audit) serves the seal port in Go, and `audit-writer` is a Go client of it. The seal block itself is Go ([blocks/seal](../../blocks/seal/README.md)).
- **What the host sees today.** A host's rule gets a `socket.Peer` (uid, gid, pid): through `AllowFunc` before the message is decoded, and through `PeerFromContext` in a handler (audit-seal's `Rules` read it inside the block's rules hook). Over TCP there is no peer credential: `PeerFromContext` has nothing to say.
- **The token block cannot verify these tokens as it is.** Its `Verify` takes a header of exactly `alg`, `kid` and `typ`; a Kubernetes token's header has `alg` and `kid` and no `typ`. It verifies against the block's purposes' keys or keys handed in per call, fetches no key set, and checks no claim ([the token block](../../blocks/token/docs/token-block.md#verification)). It is also a block on the seal port: `socket` is the plumbing that blocks are built on, and may not require one ([tools/isolation](../../tools/isolation/shared.txt)).

## Decision

### What is built

1. **A TCP listener with TLS** in Go, that serves the same handler as `socket.Serve`, behind the same guard: the deny handlers that answer before the message is decoded, the default deadline, the correlation id, `OnRefused`. The server certificate and key come from files and are reloaded when they change.
2. **An authenticator hook.** For every request, after the TLS handshake and before the message is decoded, the server asks the host's authenticator, which reads the request's headers (and the TLS state) and returns a caller identity or a refusal. The identity goes into the request's context, where a rule and a handler read it as they read a peer today.
3. **A caller identity type** that holds either a UNIX peer or a workload, without changing `Peer`, `AllowFunc`, `PeerFromContext` or the Rust `Allow::check` (Q3).
4. **A built-in authenticator for projected Kubernetes ServiceAccount tokens**, verified in the process against the cluster's key set (Q4, Q5): `Authorization: Bearer <token>`, one configured issuer and audience.
5. **A matching client**: dial with TLS (a CA file, an optional server name) and attach a token read from a file at each call, since the kubelet rotates it.
6. **Tests and a test-support package** with a fake issuer, so that a consumer tests its host without a cluster (Q7).

The order of the checks for one request on the network listener:

```text
TLS handshake (TLS 1.3, server certificate; Q6)
 -> the Authorization header: absent, too large or not "Bearer"        -> unauthenticated, reason "token"
 -> the authenticator: signature, iss, aud, time, kubernetes.io claims  -> unauthenticated, reason "token"
 -> the host's rule on the Caller and the procedure                    -> permission_denied, the rule's reason ("caller" when empty)
 -> the Caller in the context; default deadline; correlation id; the handler
```

A refusal is answered in the shape of the protocol the caller spoke, as today, and no byte of the message is read. `unauthenticated` tells a client to get a new token; `permission_denied` tells it that this identity may not call.

### Where it lives, and in which language (Q1, Q2)

- **In the `socket` Go module** (`github.com/truvity/atoom/socket`): `socket.ServeTLS(ctx, cfg, path, h)` beside `socket.Serve`, with its own `TLSConfig` (below), and `socket.DialTLS(...)` beside `socket.Client`. The guard, the deny handlers, the deadline and the correlation middleware are unexported in that package; a sibling there reuses them with no new public surface.
- **The token verifier is a package of the same module**, `socket/satoken` (the name is settled in the pull request), standard library only: `crypto/rsa`, `crypto/ecdsa`, `encoding/json`, `net/http`. The module gains no dependency.
- **Go first.** Both sides of the first consumer are Go. The Rust half (`atoom-socket`: a TLS listener over `rustls`, the authenticator hook as a layer before the router, the same verifier) is out of scope of this step and becomes a step of its own when a Rust consumer needs it (sluis's Kubernetes runtime). Its design follows this one; the identity type is shaped below so that Rust can take it without a break.

### The caller identity (Q3)

Go, additive:

```go
// Caller is who called: a UNIX peer the kernel reported, or a workload an authenticator verified.
type Caller struct {
    Kind     CallerKind // CallerUnix or CallerWorkload
    Peer     Peer       // CallerUnix: the kernel's peer credentials
    Workload Workload   // CallerWorkload: what the authenticator verified
    Remote   string     // CallerWorkload: the remote address, for the log only
}

type Workload struct {
    Issuer         string // the token's iss, equal to the configured issuer
    Namespace      string // kubernetes.io.namespace
    ServiceAccount string // kubernetes.io.serviceaccount.name
    ServiceAccountUID string
    Pod, PodUID    string // kubernetes.io.pod: always present (Q4)
    Node, NodeUID  string // kubernetes.io.node, when the cluster sets it
    TokenID        string // jti, when the cluster sets it: for the record of a call, not for a rule
}

func (w Workload) String() string // "sa:<namespace>/<name>", for logs and for a host that keys its rules by that name

func CallerFromContext(ctx context.Context) (Caller, bool)

// AllowCaller is the host's rule over a Caller: on the UNIX socket and on the network listener alike.
func AllowCaller(admit func(c Caller, procedure string) (refuse string)) Allow
```

- **`Peer` does not change**, and **`PeerFromContext` keeps its meaning**: it is false on the network listener. A host rule written for uids never sees a workload as uid 0, which would read as root: it fails closed.
- **`AllowFunc` keeps its signature.** On the network listener, `AllowSameUID`, `AllowUIDs`, `AllowAnyUID` and `AllowFunc` are refused at the start (they decide by uid); only `AllowCaller` serves there. On the UNIX socket `AllowCaller` is asked with a `Caller` of kind `CallerUnix`, so one rule serves both listeners.
- **A host maps the identity to its names**, as it maps a uid today. audit-seal maps `sa:<namespace>/<name>` to its roles (`--caller sa:<ns>/<name>=writer`), and its `Rules` read `CallerFromContext` where they read `PeerFromContext`. atoom holds no registry ([0018](0018-a-hosts-rule-on-the-socket-guard.md), roads not taken).
- **The authenticator hook** is an interface, so that a host can bring its own and Q8's SPIFFE authenticator fits the same slot:

```go
type Authenticator interface {
    // Authenticate reads what the request carries before its body (headers, TLS state). It returns the workload, or an error whose
    // text is a fixed word for the log ("expired", "audience", "signature", "kid", ...), never the token.
    Authenticate(ctx context.Context, h http.Header, tls *tls.ConnectionState) (Workload, error)
}
```

- **Rust, later**: `Caller` an enum `Unix(Peer) | Workload(Workload)` marked `#[non_exhaustive]`, `Allow::check_caller(rule)` beside `Allow::check`, which stays. `Allow` gains a variant: a break of the Rust API that the Rust step carries ([0015](0015-versioning-and-consumption.md)); this step does not touch Rust.

### The token check (Q4, Q5)

The verifier takes: the issuer (exact string), the audience, the key-set source (Q5), the clock skew (default 60 s, at most 5 min), and the longest lifetime it accepts (default 24 h). It checks, in order, and any failure is the one refusal `unauthenticated` / `token`:

| What | Rule |
| --- | --- |
| Size | the header value at most 16 KiB; three parts of strict base64url |
| Header | one strict JSON object; `alg` is `RS256` or `ES256` (what a kube-apiserver signs with); `kid` present; `typ` absent or `JWT`; no `crit`, `jku`, `jwk`, `x5u`, `x5c` (keys come only from the key set) |
| Key | the key set has the `kid`, of the header's algorithm (an RSA key of 2048 bits or more) |
| Signature | verifies over the signing input |
| `iss` | equal to the configured issuer |
| `aud` | a string or an array; it contains the configured audience. The audience is the host's, one per service (`audit-seal`, not the API server's), so that a token made for one service is not accepted by another |
| `exp`, `iat` | both present; `now < exp + skew`; `iat <= now + skew`; `exp - iat <= ` the longest lifetime. A projected token asks 10 minutes to 1 hour; the lifetime bound refuses the legacy, never-expiring Secret tokens and the year-long tokens of the API server's extended expiration |
| `nbf` | when present, `nbf <= now + skew` |
| `sub` | `system:serviceaccount:<namespace>:<name>`, equal to the `kubernetes.io` claims |
| `kubernetes.io` | `namespace` and `serviceaccount.{name,uid}` present and non-empty; `pod.{name,uid}` present: the token is bound to a pod (Q4) |

- **Pod binding is required, its liveness is not checked.** Every projected token is bound to its pod. Checking that the pod still exists needs the API server (TokenReview); a local verifier accepts a token of a deleted pod until its `exp`. The short lifetime bounds that. The node claim, when the cluster sets it, is carried into `Workload` and not checked.
- **Revocation** is the token's lifetime and the key set: deleting a ServiceAccount does not revoke its tokens for a local verifier, rotating the cluster's signing key does.
- **The clock** comes from the host (`Options.Now`), as in the other libraries, so the tests move it.

**The key set.** The verifier keeps the key set of the issuer in memory:

- **Fetched at the start, in the background.** Until the first key set is in, the listener answers `unavailable` (reason `keys`), so that a client retries and the pod's readiness can say it is not ready (the host's readiness reads `Ready()`). A host that wants a failed start instead checks `Ready()` with its own deadline.
- **Refreshed** every 15 minutes, or at the `Cache-Control: max-age` of the answer when it is between 5 minutes and 24 hours.
- **An unknown `kid`** makes one refetch, shared by every waiting request, at most once per 30 seconds; a `kid` still unknown after it is a refusal. A flood of made-up kids costs one fetch per 30 seconds.
- **A failed refresh keeps the last good set** for at most 24 hours (configurable), and logs every failure; after that every call is `unavailable` / `keys`. A key that leaves the set leaves at the next refresh.
- **The fetch** is HTTPS only, with a timeout of 10 s, a body of at most 256 KiB, the system's roots or a CA file, and optionally a bearer token file (for a key set that the API server serves to authenticated callers, below).

**Where the key set comes from (Q5)**, by what each cluster kind needs:

| Cluster | Issuer | What the verifier needs |
| --- | --- | --- |
| EKS (Pod Identity) | the cluster's public OIDC issuer | egress to the issuer over HTTPS; the system's roots. Pod Identity itself does not use the issuer, but the API server still signs projected tokens with it |
| Talos (IRSA) | the issuer the cluster is configured with, published where the cloud's token service can read it | the same: egress to the published issuer and its key set; or, without egress, the API server's own `/openid/v1/jwks` inside the cluster, with the cluster's CA file and the pod's own token (the default `system:service-account-issuer-discovery` binding lets any ServiceAccount read it) |

### TLS (Q6)

- **The server certificate** and key are PEM files (`--tls-cert`, `--tls-key`), typically a Secret volume written by cert-manager. The server reads both every 30 seconds and on a failed handshake, and takes the new pair only when the two match and the certificate is valid now; otherwise it keeps the old pair and logs. The handshake reads the current pair (`GetCertificate`), so a rotation needs no restart and drops no connection.
- **TLS 1.3 only**, on both sides. Both sides are Go; nothing older needs to connect.
- **ALPN `h2` and `http/1.1`**: Connect unary, Connect streaming and gRPC, as on the UNIX socket.
- **The client** takes a CA file (re-read every 30 seconds, so that a CA rotation needs no restart), an optional server name (the address's host by default), and the token file. It has no switch that skips verification. It reads the token file at each call (the kubelet replaces it atomically; a read is a small file in a tmpfs) and sends `Authorization: Bearer`. A token file that is missing or empty fails the call on the client, before anything is sent.
- **No client certificate** in the SA-token mode. With Q8's SPIFFE authenticator the server asks for one and verifies it against a trust bundle file, reloaded the same way.
- **Limits**: `ReadHeaderTimeout` 10 s as today, the header size bounded (the token's 16 KiB with room), and the HTTP/2 stream limits of Go's defaults.

### Refusals and the observer

- **`OnRefused` is reused.** `Refused` gains `Caller` (with `Kind` and `Remote`; the workload only when the authenticator verified one, so an unverified claim is never handed on as an identity) and `Detail`, the fixed word of the authenticator's failure (`missing`, `malformed`, `signature`, `kid`, `issuer`, `audience`, `expired`, `not_yet_valid`, `lifetime`, `claims`, `keys`). Both are additive fields.
- **The guard logs every refusal** as today, with the remote address and the detail, never the token or a claim that did not verify. The client is told only the reason (`token`, `keys`, or the rule's), not the detail.
- **The record of a refusal is the host's**, as [0018](0018-a-hosts-rule-on-the-socket-guard.md) says: audit-seal writes its refusals where it writes them today. `Workload.TokenID` (`jti`) lets it tie a call to a token in the API server's own audit log.

### Configuration for a thin main or a host

`socket.TLSFlags` registers the flags on a `flag.FlagSet`, as `socket.Flags` does for the UNIX socket: `--listen ADDR`, `--tls-cert`, `--tls-key`, `--token-issuer`, `--token-audience`, `--token-jwks-url` (default: the issuer's discovery, Q5), `--token-jwks-ca`, `--token-jwks-bearer-file`, `--token-max-lifetime`. No environment variable. A host names its callers itself (audit-seal: `--caller sa:<ns>/<name>=ROLE`). atoom's own thin mains do not gain the network listener in this step; a host that serves a driver over the network links it, as audit-seal links the seal block.

### Tests (Q7)

- **The guard's tests gain the network cases**, over a real TCP listener on the loopback with TLS, in the style of `socket/socket_test.go` and `socket/rule_test.go`: for each row of the token table, a token that breaks it is refused `unauthenticated` / `token` and the handler is shown not to have run, in the Connect unary, Connect stream and gRPC shapes; a good token reaches the handler with the `Caller` in its context; `AllowCaller` refuses with its reason; `OnRefused` is told with its detail; the uid kinds of `Allow` are refused at the start; an unknown kid is fetched once and then found; a flood of unknown kids makes one fetch per interval; a failed refresh keeps the last set and then answers `keys`; a rotated server certificate is served without a restart; a rotated token file is sent at the next call; the client refuses a server whose certificate the CA did not sign or whose name does not match.
- **A test-support package**, `socket/sockettest` (the name is settled in the pull request): a fake issuer on `httptest` with discovery and a key set, a token minter with every claim settable, a CA and a server pair. A consumer's tests (audit-seal's role table, over the network) use it. It is test support, and the isolation rule keeps product packages from importing it.
- **One port kit runs through the network listener** in atoom's CI: the seal kit against the seal block served by `ServeTLS` with a fake issuer, to show that a whole port works behind it unchanged.
- **Interoperability with a real cluster** (a token of a kind cluster) is a test of the consumer's deployment, not of atoom ([0014](0014-what-atoom-proves.md)).

### Versioning

The Go API only grows: new functions, new types, new fields of `Refused`. The UNIX socket and the wire do not change. The release is a minor release named for the step (B16), as the next minor after the one in flight. The Rust step, when it comes, carries its own break of `Allow`.

### The order of the pull requests

1. **This record**, docs only.
2. **The identity and the listener**: `Caller`, `CallerFromContext`, `AllowCaller`, the authenticator interface, `ServeTLS` with the certificate reload, `DialTLS` with the token file, `Refused`'s new fields, the network cases that need no token check (a fake authenticator), and the socket guard page's new section.
3. **The token verifier**: `socket/satoken`, the key-set cache, `TLSFlags`, the test-support package, the token cases.
4. **The SPIFFE authenticator** (Q8 B): the trust bundle, the client certificate, the URI SAN.
5. **The seal kit over the network listener**, the plan (B16 built), then the release.

## Consequences

- audit-seal serves its port on TCP with TLS, and decides by `sa:<namespace>/<name>` with the rules it has (`seal.Decide`); audit-writer dials it with a CA file and its projected token. audit's record 0031 names the release.
- A host keeps its names and its rules; atoom verifies the token and hands the identity on.
- The `socket` module grows a second listener and a verifier. Its README and the socket guard page describe both; "not authentication between hosts" becomes "the UNIX socket is not authentication between hosts; the network listener is".
- The verifier depends on the issuer's key set being reachable: egress to a public issuer, or the in-cluster key set with the pod's own token.
- sluis's Rust runtime waits for the Rust step, which follows this design.

## The owner's choices

The owner took the recommended pick of each choice (2026-11-30): Q1 A, Q2 A, Q3 A, Q4 A, Q5 A, Q6 A, Q7 A, Q8 B. The options are kept as they were put.

**Q1. Where it lives.**

- **A. In the `socket` Go module: `ServeTLS` and `DialTLS` beside `Serve` and `Client`; the verifier a package of the same module (`socket/satoken`).** Pros: reuses the unexported guard, deny handlers, deadline and correlation code with no new public surface; one import and one page for a host; no new dependency. Cons: a module named for the UNIX socket now holds a network listener; the module grows.
- **B. A new module `socket/net` (or `listen/tls`) that requires `socket`.** Pros: the name says what it is; a UNIX-only host does not link it. Cons: `socket` must export its deny handlers, deadline and correlation middleware for a sibling, a public surface that only atoom needs; two modules to pin; a shared-library entry in the isolation rules.
- **Pick: A. Taken.** The module is the host plumbing of atoom, and the plumbing is the same on both listeners.

**Q2. The languages.**

- **A. Go only now; Rust as a step of its own when sluis needs it.** Pros: both sides of audit are Go; the Rust half is designed here and built against a real consumer. Cons: two releases before sluis has it; the Rust break of `Allow` waits.
- **B. Go and Rust together.** Pros: one release, one design proven twice. Cons: about twice the work before audit can deploy; the Rust half has no consumer to test against yet.
- **Pick: A. Taken.**

**Q3. The identity type in the context.**

- **A. A `Caller` beside `Peer`** (unix peer or workload), `CallerFromContext`, `AllowCaller`; `Peer`, `PeerFromContext` and `AllowFunc` unchanged, and the uid kinds refused on the network listener. Pros: no caller breaks; a uid rule fails closed on the network; one rule can serve both listeners. Cons: two ways to read the caller in Go for a while; hosts move to `CallerFromContext` to serve the network.
- **B. Workload fields added to `Peer`.** Pros: one type. Cons: a network caller is a `Peer` with uid 0, which an old rule reads as root; every rule must learn to look at a new field to stay safe.
- **C. Only a `WorkloadFromContext`, no union.** Pros: the least code. Cons: a host writes two rules, one per listener, and its rules hook asks both.
- **Pick: A. Taken.**

**Q4. Which claims bind the token.**

- **A. iss, aud, exp, iat, nbf, the lifetime bound, `sub` agreeing with `kubernetes.io`, and the pod binding required; the node claim carried, not checked; no liveness check.** Pros: refuses legacy Secret tokens, unbound TokenRequest tokens and over-long tokens; all local, no API server. Cons: a token of a deleted pod is accepted until it expires (at most its lifetime, 1 hour for a default projected token).
- **B. As A, without requiring the pod binding.** Pros: accepts a token from `kubectl create token` for a test. Cons: a token minted by anyone with `serviceaccounts/token` rights, outside any pod, is accepted.
- **Pick: A. Taken.**

**Q5. Where the key set comes from.**

- **A. The issuer's discovery by default, a configured key-set URL to override it, with an optional CA file and bearer token file for the fetch.** Pros: works on both cluster kinds with a public issuer by configuring only the issuer; the override reaches the in-cluster key set where there is no egress. Cons: one more fetch at the start; the discovery document chooses the key-set URL (still under the issuer's TLS).
- **B. A configured key-set URL only, no discovery.** Pros: one URL, explicit and auditable; no document to trust. Cons: the host writes the URL (the issuer's path layout) into its configuration; nothing checks that the URL belongs to the issuer.
- **C. A key-set file mounted in the pod, no fetch.** Pros: no network from the seal pod. Cons: every rotation of the cluster's signing key is a configuration change, and a missed one refuses every caller.
- **Pick: A. Taken.**

**Q6. TLS.**

- **A. TLS 1.3 only, server certificate files reloaded, a CA file at the client, no switch to skip verification.** Pros: the least to configure wrong; both sides are Go. Cons: a client stuck on TLS 1.2 cannot connect (none today).
- **B. TLS 1.2 and 1.3.** Pros: older clients. Cons: a cipher list to keep; no client needs it.
- **Pick: A. Taken.**

**Q7. How it is tested.**

- **A. The guard's tests gain the network cases, a test-support package with a fake issuer for consumers, and the seal kit run once over the network listener.** Pros: every refusal proven where it is written; consumers test without a cluster; one port shown end to end. Cons: the kits do not each gain a network mode.
- **B. Every port kit gains a network mode** (dial with TLS and a token). Pros: every driver is shown behind the listener. Cons: the listener is the same code for every port, so the extra runs prove nothing more; every kit's harness grows.
- **Pick: A. Taken.**

**Q8. ServiceAccount tokens or SPIFFE workload certificates.** audit's C1 (owner, 2026-11-30) currently says TLS and a projected ServiceAccount token. The options the owner saw then included mTLS with workload certificates, but not in the frame of the architecture's identity rule (ID-18: doors carry mTLS with workload certificates, not a mesh) and of csi-driver-spiffe, which the estate runs. This choice is put again so that it is made knowingly. If the owner picks C here, audit follows with a record that supersedes its C1.

- **A. ServiceAccount tokens only.** Pros: what audit's C1 says; the kubelet projects the token into every pod with no extra component; the identity is the API server's own statement; sluis plans the same. Cons: a bearer token, replayable by whatever sees it, within its audience and lifetime (TLS and a per-service audience limit who sees it); a key-set fetch, so egress or the in-cluster key set; the server still needs a certificate, from cert-manager or another CA, and the client a CA file: the PKI is there either way; it does not follow ID-18 as written.
- **B. Both, behind the one authenticator hook: ServiceAccount tokens first (audit's C1), then a SPIFFE authenticator (mTLS, a client certificate from csi-driver-spiffe, identity from its URI SAN `spiffe://<trust-domain>/ns/<ns>/sa/<name>`, verified against a trust bundle file).** Pros: atoom serves both consumers' choices; the SPIFFE half is small (standard-library X.509, no fetch, no egress) and gives the same `Workload`, so a host switches by configuration; audit deploys on C1 now and can move to ID-18 without code. Cons: one more pull request; two modes to test and document.
- **C. SPIFFE workload certificates only, no tokens.** Pros: follows ID-18; no bearer secret on the wire; no key-set fetch; the server certificate comes from the same issuer as the clients'. Cons: needs csi-driver-spiffe and its issuer on every cluster where a caller or audit-seal runs, and a trust bundle distributed to each; the CA's key is a high-value secret in each cluster unless it is held outside; overrules audit's C1, so audit writes a superseding record; sluis's plan changes too.
- **Pick: B. Taken.** The hook makes the two a host's configuration, and the SPIFFE half is the smaller of the two. Which one audit deploys first is audit's C1 (tokens, today). The honest weighing for the deployment: if csi-driver-spiffe runs on both cluster kinds where audit-seal and its callers run, SPIFFE certificates are the better fit (ID-18, no bearer token, no egress), and the PKI cost is one audit pays for the server certificate anyway; if it does not, tokens are the only one that works everywhere today.

## Roads not taken

- **The TokenReview API.** The API server checks the token, including that the pod still exists. Not taken: a call to the API server for every request (or a cache that loses the liveness it was for), RBAC for `tokenreviews` (`system:auth-delegator`) in the seal's pod, and the API server in the hot path of every seal call. A host that needs liveness can bring an authenticator of its own through the hook.
- **A service mesh** (sidecar or ambient mTLS, identity from the mesh). Ruled out by ID-18, and the identity would live outside the process that decides.
- **Extending the token block to verify these tokens.** Its header rule (exactly `alg`, `kid`, `typ`) is part of its contract, it checks no claim, fetches no key set, and is a block that `socket` may not require. Loosening `typ` there weakens a rule that its own tokens rely on.
- **A shared JWS parser in `common` for the token block and the verifier.** Not now: the two hold different header rules, and the parser is small. A later change may share the strict JSON and base64url parts once both are built.
- **A JOSE library** (`go-jose`, which the seal block requires). Not taken for `socket`: the module stays on the standard library, and the verifier needs only RS256 and ES256 verification and a key set.
- **atoom's thin mains on the network.** Not in this step: no consumer runs a thin main across hosts. A host that needs it links the listener.
- **Cluster kinds in atoom** (an EKS mode, a Talos mode). Not taken by [0021](0021-drivers-know-no-deployment-shapes.md): the host passes an issuer and a key-set source.
