# The socket guard

Every thin main of atoom serves its driver on a UNIX socket, and every one of them guards that socket the same way, in Rust (the crate [`atoom-socket`](../socket/README.md)) and in Go (the module `github.com/truvity/atoom/socket`, the same directory). This page says what the guard does, what the flags are, and what it leaves to the host. The guard is atoom's, so that a consumer such as sluis runs atoom's own programs and writes no host of its own around them.

The guard knows no names. It knows a **uid**, which the kernel reports for each connection, and nothing of who that uid is in any registry: a host that names its callers maps the uid it is handed to a name of its own. The refusal, the flags and the defaults are the same for every driver.

## What it does

1. **Admits only the allowed uids.** For each connection the server reads the peer's credentials from the kernel once (`SO_PEERCRED` on Linux; `LOCAL_PEERCRED`, which is what `getpeereid` answers, on macOS and FreeBSD). Every call on it is checked **before its message is decoded**: a caller whose uid is not in the allowed set is refused with the Connect code `permission_denied` and the [refusal](../common/docs/refusal.md) reason **`caller`**, and the handler never runs. The answer has the shape of the protocol the caller spoke (Connect unary, Connect stream, gRPC), and carries the `Refusal` as an error detail in every shape (in the gRPC shape, in `grpc-status-details-bin`), so no caller parses the message; no byte of the request is parsed. The refusal is logged (reason and uid, and in Rust the procedure; never a payload).
2. **Gives the socket its group and mode.** `--socket-gid` sets the group and `--socket-mode` the mode. The socket is made under a temporary name, given its group and then its mode, and renamed, so it is never reachable at its final name with a wider mode or another group than asked for. A failure leaves no socket behind. The process must be a member of the group; a gid of 0 is refused.
3. **Stamps the version.** Every main with subcommands answers `version`, and every main `--version`, with the version of the build: `<name> <version>` (`store-memory` and `destination-memory`, which have no subcommands, answer `--version` only). The Rust mains take it from `ATOOM_VERSION` at build time, and the version of the workspace without it; the Go mains take it from `-ldflags "-X main.version=..."`, and the module version without it. It is not put on the wire: no call carries it.
4. **Hands the peer to the handler.** A handler that needs the caller reads the peer the guard found: Rust `atoom_socket::peer(ctx.extensions())` (`Peer { uid, gid, pid }`), Go `socket.PeerFromContext(ctx)`. The pid is not known on macOS (`None`, `0`). Only the spool uses it today: its `Emit` names the emitter from the peer (below).

## A host's own rule, and the observer of refusals

A host that names its callers (a registry of uids, a call graph between them) does not write a guard of its own: it hands its rule to the same guard ([record 0018](decisions/0018-a-hosts-rule-on-the-socket-guard.md)).

- **The rule.** Rust `Allow::check(|peer, procedure| ...)`, Go `socket.AllowFunc(func(p socket.Peer, procedure string) string { ... })`. It is asked for every call, with the whole peer the kernel reported (uid, gid, pid) and the procedure, before the message is decoded. It admits the call (`Ok(())` in Rust, `""` in Go) or names the reason of the refusal: the call is then answered `permission_denied` with a [refusal](../common/docs/refusal.md) of that reason, in the shape of its protocol, and the handler never runs. An empty reason is `caller`. A connection whose credentials cannot be read is refused with `caller` without asking the rule. The procedure is the path the caller sent: it names what was asked, never who asked. The rule runs on the task or goroutine of the request, so it decides from what it is handed and does not block. A nil Go rule admits nobody.
- **The observer.** Rust `ServerConfig::on_refused` (`ServerConfig::new(path).with_on_refused(|r| ...)`), Go `Config.OnRefused`. It is told of every call the guard refuses, whatever refused it (a uid outside the set, or the host's rule), with the reason, the peer (Go `Known` is false when it could not be read) and the procedure; never a byte of the message. It runs before the refusal is answered, on the request's own task or goroutine, so it must not block: a host that writes the refusal somewhere or counts it past a rate hands it to a task of its own. The guard logs every refusal either way.

- **What the handlers learn.** The rule decides and changes nothing. A host whose handlers need what it knows of the caller (the name of the uid) adds it after the guard: in Rust with `ServerConfig::with_interceptor(i)`, an interceptor that runs for the admitted calls only, before the message is decoded, and puts it in the request's extensions; in Go with a middleware around the handler it gives `socket.Serve`, which runs behind the guard, and puts it in the request's context.

What a uid is called, which names may call which service, and how refusals are audited stay the host's: the guard runs the rule, it does not hold one.

## The flags

The same four on every main that serves a socket (`serve`, or the main itself where it has no subcommand):

| Flag | Meaning |
| --- | --- |
| `--allow-uid UID` | A uid that may call the socket. Repeat it for several. **Exactly** these uids are admitted: the uid of the process is not implied by a list, so list it to admit it. |
| `--allow-any-uid` | Do not check the caller's uid: any process that can open the socket may call, and the file mode is the only guard (what every thin main did before the guard). It excludes `--allow-uid`. |
| `--socket-gid GID` | The group of the socket, so that the members of the group can open it. With it the default mode is 0660. Not 0. |
| `--socket-mode MODE` | The mode of the socket, octal, at most 0777. The default is 0600, or 0660 with `--socket-gid`. |

A bad value is a usage error: exit status 2, nothing started.

A main with a **second socket** has a flag of its own for the callers of that socket, which defaults to the callers of `--allow-uid`; the group and the mode are shared:

| Main | First socket (`--allow-uid`) | Second socket |
| --- | --- | --- |
| `index-sqlite` | `--socket`, the write side | `--read-socket`, the read side: `--read-allow-uid UID` |
| `transport-spool` | `DIR/emit.sock`, the emitters | `DIR/receive.sock`, the consumer: `--receive-allow-uid UID` |

## The default, and why

**The default is the uid the process runs as.** This is the secure choice, and it does not change what a thin main did before: its socket was mode 0600, so only its owner could open it, and the owner is the same uid. The one difference is root, which the file mode let through and the guard refuses unless `--allow-uid 0` names it. A consumer that relied on a wider mode (`--socket-mode` on a Go main, a socket in a group) now says who may call, with `--allow-uid`, or says it wants the old behaviour, with `--allow-any-uid`. The conformance kits and the tests run as the uid of the main, so they pass unchanged.

On a system where the credentials cannot be read (anything but Linux, macOS and FreeBSD), a server that checks the uid refuses every call, and only `--allow-any-uid` serves.

## The two walls

The file mode and the group are the first wall: a process that cannot open the socket never reaches the server. The guard is the second: a process that can open it (a member of the group, or root) still has to be an allowed uid. A deployment gives a driver's socket to its owner by setting the group to one the owner is in, the mode to 0660, and `--allow-uid` to the owner's uid. The driver's own uid is then not an allowed caller unless it is listed.

## The emitter of the spool

`transport-spool` needs to know who emits (`<name>@<emitter>`). The thin main by default gives every message the one `--emitter` name. With `--emitter-name UID=NAME` (repeatable) it names its callers from the peer: a message from the uid carries `NAME@EMITTER`, and one from another admitted uid carries `uid<N>@EMITTER`. The emitter is the peer's, never a field of the message; a call with no peer is refused as `caller`. The mapping from a uid to a name is the deployment's, which is why it is a flag and not a registry.

## The network listener (Go)

[Record 0027](decisions/0027-a-network-listener-with-tls-and-workload-identity.md) adds a second listener to the Go module, for a host whose callers run on other machines (a pod of its own on Kubernetes): `socket.ServeTLS(ctx, cfg, path, handler)` beside `socket.Serve`, and `socket.DialTLS(cfg)` beside `socket.Client`. The handler, the deny handlers, the default deadline, the correlation id and `OnRefused` are the ones of the UNIX socket; what changes is who the caller is.

- **TLS 1.3 only**, ALPN `h2` and `http/1.1` (Connect unary, Connect streaming and gRPC). The server certificate and key are PEM files (`TLSConfig.CertFile`, `KeyFile`), read at the start, again every 30 seconds and after a failed handshake; a new pair is taken only when the two match and the certificate is valid now, otherwise the old pair is kept and the failure logged. A rotation needs no restart and drops no connection.
- **The authenticator.** For every request, after the handshake and before the message is decoded, `TLSConfig.Authenticator` (the interface `socket.Authenticator`) reads the headers and the TLS state and returns a `socket.Workload` or an error whose text is a fixed word (`missing`, `malformed`, `signature`, `expired`, ...). An error is answered `unauthenticated` with the reason **`token`**; the word `keys` (no key set to verify with) is answered `unavailable` with the reason **`keys`**, so that the client retries.
- **The caller.** A verified caller is a `socket.Caller` of kind `CallerWorkload` (the workload and the remote address); on the UNIX socket a `Caller` is of kind `CallerUnix` around the `Peer`. `socket.CallerFromContext` reads it in a handler on both listeners. `Peer`, `PeerFromContext` and `AllowFunc` do not change, and `PeerFromContext` is false on the network listener, so a rule written for uids never reads a workload as uid 0. `Workload.String()` is `sa:<namespace>/<name>`, the name a host keys its rules by.
- **The host's rule.** `socket.AllowCaller(rule)` is asked with the `Caller` and the procedure, on both listeners; it admits with `""` or names the reason of a `permission_denied`. It is the only `Allow` that `ServeTLS` takes: `AllowSameUID` (the zero value), `AllowUIDs`, `AllowAnyUID` and `AllowFunc` decide by uid and are refused at the start.
- **The observer.** `Refused` gains `Caller` (on the network listener of kind `CallerWorkload` with the remote address, and with the workload only when the authenticator verified it, a refusal of the host's rule) and `Detail` (the authenticator's word). The guard logs each refusal with the remote address and the detail, never the token or a claim that did not verify; the client is told only the reason.
- **The client.** `socket.DialTLS(socket.DialConfig{Address, ServerName, CAFile, TokenFile, CertFile, KeyFile})` dials `Address` with TLS 1.3 and verifies the server's certificate against `CAFile` (read again every 30 seconds) and against **`ServerName`, a name separate from the dialled address**: a client that dials `seal.<ns>.svc:8443` while the certificate names `seal.<ns>.<zone>` sets `ServerName` to the latter, and a certificate valid only for the dialled host is then refused. Without `ServerName` the certificate must name the host of `Address`. There is no switch that skips the verification. The token file is read at each call (the kubelet replaces it atomically) and sent as `Authorization: Bearer`; a missing or empty file fails the call before anything is sent. Only an `https` URL is sent.

### Projected ServiceAccount tokens

`socket/satoken` (standard library only) verifies a projected Kubernetes ServiceAccount token in the process; `socket.TokenAuthenticator(v)` hands it to the listener. `satoken.New(ctx, satoken.Options{Issuer, Audience, JWKSURL, JWKSCAFile, JWKSBearerFile, Skew, MaxLifetime, KeepLastGood, Now, Logger})` checks, in order, and refuses with the word in brackets:

| What | Rule |
| --- | --- |
| Header of the request | `Authorization: Bearer <token>` (`missing` when absent), at most 16 KiB (`malformed`) |
| Shape | three parts of strict base64url (`malformed`) |
| JWS header | one strict JSON object; `alg` `RS256` or `ES256`; `kid` present; `typ` absent or `JWT`; no `crit`, `jku`, `jwk`, `x5u`, `x5c` (`malformed`) |
| Key | the key set has the `kid`, of the header's algorithm, an RSA key of 2048 bits or more (`kid`) |
| Signature | verifies (`signature`) |
| `iss` | the configured issuer, as an exact string (`issuer`) |
| `aud` | a string or an array that holds the configured audience, one per service (`audience`) |
| `exp`, `iat` | both present (`claims`); `now < exp + skew` (`expired`); `iat <= now + skew` (`not_yet_valid`); `exp - iat` at most the longest lifetime, 24 h by default (`lifetime`) |
| `nbf` | when present, `nbf <= now + skew` (`not_yet_valid`) |
| `sub`, `kubernetes.io` | `sub` is `system:serviceaccount:<namespace>:<name>` and agrees with `kubernetes.io`; the namespace, the ServiceAccount's name and uid, and the pod's name and uid are present: the token is bound to a pod (`claims`). The pod's liveness is not checked; the node is carried, not checked |

The skew is 60 s by default and at most 5 min. **The key set** comes from the issuer's discovery document (`<issuer>/.well-known/openid-configuration`, whose `issuer` must be the configured one) or from `JWKSURL` (the API server's `/openid/v1/jwks` inside a cluster without egress, with the cluster's CA as `JWKSCAFile` and the pod's own token as `JWKSBearerFile`, sent only to the configured host). Each fetch is https only, 10 s, at most 256 KiB. It is fetched at the start in the background; until it is in, every call is `unavailable` / `keys` and `TLSConfig.Ready()` (and `Verifier.Ready()`) is false, for the pod's readiness. It is refreshed every 15 minutes (or at the answer's `max-age` between 5 minutes and 24 hours), and a failed fetch is tried again after 30 seconds. An unknown `kid` makes one fetch, shared by every request that waits, at most once per 30 seconds; a `kid` still unknown after it is refused. A failed refresh keeps the last good set for 24 hours (`KeepLastGood`), then every call is `unavailable` / `keys`. Revocation is the token's lifetime and the key set: a rotated signing key leaves at the next refresh.

### SPIFFE workload certificates

The second authenticator of the hook (record 0027, Q8 B): `socket/spiffe` (standard library only, no fetch) verifies the workload certificate a client presents in the handshake, as csi-driver-spiffe issues it, and `socket.SPIFFEAuthenticator(v)` hands it to the listener, which then asks the client for a certificate (it does not require one at the handshake, so that a call without one is refused in the shape of the protocol and told to the observer). `spiffe.New(ctx, spiffe.Options{TrustDomain, BundleFile, Now, Logger})` reads the trust bundle file (PEM) at the start and again every 30 seconds. A certificate is accepted when it is valid now (`expired`), chains to the bundle for client authentication with the other certificates the client sent as intermediates (`signature`), and, read only then, is not a CA and has exactly one URI name of the form `spiffe://<trust-domain>/ns/<namespace>/sa/<name>` (`malformed`) of the configured trust domain (`issuer`). No certificate is `missing`. Every refusal is `unauthenticated` / `token`, as for a token. The `Workload` has the namespace, the ServiceAccount and the issuer `spiffe://<trust-domain>`, and so the same name `sa:<namespace>/<name>`: a host's rule does not change when it moves from tokens to certificates. The client presents its certificate with `DialConfig.CertFile` and `KeyFile` (read again every 30 seconds, at the next connection), with or without a token file.

**The flags** of a host: `socket.TLSFlags` registers `--listen`, `--tls-cert`, `--tls-key`, `--token-issuer`, `--token-audience`, `--token-jwks-url`, `--token-jwks-ca`, `--token-jwks-bearer-file` and `--token-max-lifetime` on a `flag.FlagSet`, and `TLSFlags.Config(ctx)` makes the `TLSConfig` with the verifier. `--spiffe-trust-domain` and `--spiffe-bundle`, given together and with no `--token-*` flag, select the SPIFFE authenticator instead: the configuration selects tokens or certificates, one of them; the host sets `Allow` with `AllowCaller` and names its callers itself (`--caller sa:<ns>/<name>=ROLE`, for example). No environment variable is read.

**The test support**, `socket/sockettest`: `NewIssuer` is a fake issuer on `httptest` (discovery, key set, an RSA and a P-256 key, failing on demand, a required bearer, a `max-age`, a count of fetches) with a minter whose every header field and claim is settable (`Issuer.Claims`, `Issuer.Mint`); `NewCA` is a CA that writes CA files and certificate pairs. A consumer tests its host over the network with no cluster.

The order of the checks of one request:

```text
TLS handshake (TLS 1.3, the server certificate)
 -> the authenticator                       -> unauthenticated, reason "token" (unavailable, reason "keys")
 -> the host's rule on the Caller           -> permission_denied, the rule's reason
 -> the Caller in the context; default deadline; correlation id; the handler
```

## What the guard is not

- **Not an identity.** A uid says which process owner called, not which program or which person. Two programs of one uid are one caller.
- **The UNIX socket is not authentication between hosts.** It is for one machine. Between machines a host serves the [network listener](#the-network-listener-go), which is: it verifies a workload's identity before the message is decoded.
- **Not a naming scheme or a call graph.** What a uid is called, and which names may call which service, is the host's (sluis's registry and call graph); the guard decides whether a uid is in the set it was given, or asks the rule the host gave it ([above](#a-hosts-own-rule-and-the-observer-of-refusals)).
- **Not on the admin socket of the card driver.** `yubikeypiv` has a second socket, the admin socket that takes the PIN, with its own rule (`--admin-uid`, default root, mode 0600, Linux only). It is unchanged.

## Using the guard in a host of your own

The libraries do not depend on the guard: a driver's `router()` (Rust) or `Handler()` (Go) is the same value either way. A host that serves it picks the guard up from the socket library:

- Rust: `atoom_socket::serve(cfg, router, shutdown)`, with `ServerConfig { socket, mode, socket_gid, allow, default_deadline, on_refused, .. }` (built with `ServerConfig::new(path)` and the `with_*` methods: `with_allow`, `with_on_refused`, `with_interceptor`); `ServerConfig::new(path)` is mode 0600, no group of its own, `Allow::SameUid`, no observer and no interceptor of the host. `Allow` is `SameUid`, `Uids(Vec<u32>)`, `Any` or `Check` (the host's rule, made by `Allow::check`). With the feature `cli`, `atoom_socket::cli::GuardArgs` is the four flags for a `clap` command (flatten it into a derive parser, or `augment_args` a builder command) and `GuardArgs::config(socket)` makes the `ServerConfig`.
- Go: `socket.Serve(ctx, cfg, path, handler)`, with `socket.Config{Socket, Mode, GID, Allow, OnRefused, DefaultDeadline}` and `socket.AllowSameUID()`, `socket.AllowUIDs(...)`, `socket.AllowAnyUID()`, `socket.AllowFunc(rule)`. A host with several services mounts them on its own `http.ServeMux` and serves the mux at `/`. Its signature fits the `Host.Serve` of the key and store drivers. `socket.Flags` registers the four flags on a `flag.FlagSet`.

## How it is tested

The guard is tested where it is written (`socket/src/tests.rs`, `socket/socket_test.go`, the host's rule and the observer in `socket/rule_test.go`, the network listener in `socket/tls_test.go`) over a real socket: the process is its own caller, so "a caller of another uid" is a server told that only another uid may call (the technique of sluis's kit), and the refusal is read back as `permission_denied` with the reason `caller` and the handler is shown not to have run. The group is set to the process's own group, and a group the process is not in is refused and leaves nothing behind (not run as root, which may chown to any group). Each main has a test of its own that proves it wires the flags: the binary (Rust) or `run` (Go) is started with `--allow-uid`, `--socket-gid` and `--socket-mode`, a call is refused or admitted, and a bad flag is a usage error. A real second uid needs root and is not tested.

The network listener is tested over a real TCP listener on the loopback with TLS, with a fake authenticator (`socket/tls_test.go`) and with the token verifier against the fake issuer (`socket/tls_token_test.go`: every row of the token table is refused `unauthenticated` / `token` in the three shapes with its detail and the handler not run, and the listener answers `unavailable` / `keys` before the first key set). With the SPIFFE authenticator (`socket/tls_spiffe_test.go`): a workload certificate reaches the handler as its `Workload`, a client without one, with one of another CA, of another trust domain or with another kind of ID is refused in the three shapes, the host's rule decides on it, a rotated client certificate is presented at the next connection, and the flags select one authenticator; `socket/spiffe` has each rule and the bundle's reload. `socket/satoken` has the table row by row, the key set's rules (an unknown kid fetched once and then found, a flood of made-up kids making one fetch per 30 seconds, a failed refresh keeping the last set and then answering `keys`, the key-set URL with a CA and a bearer file, a discovery document of another issuer refused) in its own tests. With the fake authenticator: a verified caller reaches the handler with its `Caller` and no peer; an unverified one is `unauthenticated` / `token`, and an authenticator without keys `unavailable` / `keys`, in the Connect unary, Connect stream and gRPC shapes, with the handler shown not to have run and the observer told the detail; the host's rule refuses with its reason; the uid kinds of `Allow` are refused at the start; a rotated server certificate is served without a restart (and a pair that does not match, or is not valid yet, is not taken); a rotated token file is sent at the next call; the client refuses a server whose certificate its CA did not sign, whose name is not the configured server name, or that is valid only for the dialled host when a server name is set. One port kit runs through the network listener: the seal block's kit, against the block served by `ServeTLS` behind the token verifier and a fake issuer, called by a client of `DialTLS` that dials the loopback with a server name the certificate carries (`blocks/seal/network_test.go`). `socket/sockettest` is the test support: a TEST ONLY CA that writes CA files and certificate pairs.
