# Changelog

One version for the whole repository (decision 0005): every release tags every library at the new version, and each section says which
libraries changed. `just release-prepare X.Y.Z` writes the section.

<!-- release-prepare: new sections go below this line -->

## Unreleased

### Added

- **The root layer of the key port, and its KMS driver** ([record 0048](docs/decisions/0048-a-root-layer-encrypt-and-decrypt-with-an-encryption-context.md); new calls on the wire, no Rust half; breaking for a Go type that implements the generated interfaces, see Upgrade). `atoom.key.v1alpha1.KeyStoreService` gains `Encrypt`, `Decrypt`, `GenerateDataKey` and `GenerateDataKeyPairWithoutPlaintext`, the message `EncryptionContext` (`domain`, `installation`, `scope`, `purpose`, `generation`: the five fields are the whole key set) and, for a purpose, the algorithm `ROOT` (a symmetric root key; the cipher is the store's) with the operations `encrypt` (the encrypting calls) and `decrypt`, so that a host splits the minter from the server by what it declares. A call whose operation the host did not allow is refused as `Sign` and `Ecdh` are. New refusal reasons: `context` (an empty domain, installation, scope or purpose), `plaintext` (none, or over 4096 octets), `blob` (a blob that does not open under this root and context) and `spec`. `purpose.Declaration` accepts `ROOT` with `encrypt` and `decrypt` and refuses `sign` and `agree` on it and `encrypt` and `decrypt` on the other algorithms. `key/awskms` serves a `ROOT` purpose over a symmetric KMS key (`SYMMETRIC_DEFAULT`, `ENCRYPT_DECRYPT`) found by its alias or identifier, with the context as the KMS `EncryptionContext`; it never makes a root, whatever `CreateKeys` says. `key/route` routes the four calls by purpose. `key/software`, `key/yubikeypiv` and `key/yubikey` serve no root: the four calls are `unimplemented` and a `ROOT` purpose in their declaration is refused at the start. `key/conformance` gains seven cases that run only for a store that serves a `ROOT` purpose (`Case.Root`), `RootDeclaration()` and `key-conformance --print-declaration --root`. See [the root layer](key/docs/key-port.md#the-root-layer).

### Changed

- **`key/awskms`: the driver's lock is no longer held across a call to KMS.** `Service.load` held its mutex through `DescribeKey`, `CreateKey`, `CreateAlias` and `GetPublicKey`, so one slow lookup of a key stopped a `Sign` of every other purpose that needed the lock. The lock now guards the table of read keys only; two calls that read one purpose at once both ask KMS and the one that stores first wins. The fake KMS (`internal/kmsfake`, not exported) gains symmetric keys, the four calls with the encryption context bound for real and key rotation. If two calls make the same purpose's key at once (`CreateKeys` on), each asks `CreateKey`: the alias decides the winner, and the loser schedules its own key for deletion, as two replicas already did.

### Upgrade (breaking)

- **`key/gen` (Go):** the generated `KeyStoreServiceHandler` and `KeyStoreServiceClient` interfaces both gain `Encrypt`, `Decrypt`, `GenerateDataKey` and `GenerateDataKeyPairWithoutPlaintext`. A key port implemented outside this repository either embeds `keyv1alpha1connect.UnimplementedKeyStoreServiceHandler`, which answers the four calls `unimplemented`, or implements them. A type that implements the client interface (a wrapper around the client, or a test double) stops compiling until it has the four methods too; a client made by `keyv1alpha1connect.NewKeyStoreServiceClient` has them already. The wire is unchanged for the existing calls.

## v0.18.0 - 2026-12-15

One version for the whole repository: every library is tagged 0.18.0, changed or not.

Libraries that changed since v0.17.0:
- `key/slotplan`
- `key/yubikeypiv`
- `socket`

0.18.0 is a breaking minor of `socket`: `socket/spiffe` accepts only the canonical workload name, with the cluster in it ([record 0047](docs/decisions/0047-socket-spiffe-follows-the-canonical-workload-name-form.md)), and the new `socket/jwks` verifies JWTs against remote key sets under a profile the caller sets ([record 0046](docs/decisions/0046-a-shared-remote-jwks-verifier-with-token-profiles.md)); `socket/satoken` is rebuilt on it and keeps its surface. `key/slotplan` and `key/yubikeypiv` changed in their documentation only.

### Added

- **`socket/jwks`: a shared remote-JWKS verifier with token profiles** ([record 0046](docs/decisions/0046-a-shared-remote-jwks-verifier-with-token-profiles.md), [issue #162](https://github.com/truvity/atoom/issues/162); standard library only, no new dependency, no Rust half). `jwks.New(ctx, jwks.Options{Profile, Issuers, ...})` and `Verifier.Verify(ctx, token, opts...)` verify a JWT against the key set of one of several issuers keyed by `iss` (discovery with an exact issuer match, a configured key-set URL, or `StaticKeys` with no HTTP), under the caller's profile: the audiences and their rule (any, or exactly one value), the algorithms from RS256, ES256 and ES384 (RSA of 2048 bits or more; P-256 with ES256, P-384 with ES384), the `typ` allow-set (absent, `JWT`, `at+jwt`), `iat` required or optional, the cap on `exp - iat`, the skew, the token size, the refusal of an ID token (`nonce`, `at_hash`), the forbidden headers (`crit`, `jku`, `jwk`, `x5u`, `x5c`) and strict JSON and base64url. The algorithms, `typ` allow-set, audiences, cap and skew can be set per issuer. The result holds the matched issuer, the typed standard claims and the raw claims; a refusal is a fixed `jwks.Error` word (`errors.Is(err, jwks.ErrExpired)`), never the token. A key set is refetched for an unknown `kid` at most once per floor (30 seconds) per issuer by one shared fetch, refreshed within the answer's `max-age`, kept 24 hours when a refresh fails, and bounded to 256 KiB and 64 keys; a warm cache makes no network call on the verify path. The fetch is https only, follows no redirect, reads no proxy variable, and refuses loopback, private, link-local, multicast, unspecified and CGNAT addresses on the resolved address at dial time; `Issuer.AllowPrivate` allows loopback, private and CGNAT addresses for one issuer. `New` makes no request (a missing discovery document or key set is `ErrKeys` on a request); `Prefetch` fails fast at startup and `Start` keeps the sets warm. For a plain `net/http` server: `Verifier.VerifyRequest(r, header)` (`ErrNoToken` for an absent or empty header, apart from `ErrMalformed`) and `Middleware(v, header, opts...)` with `FromContext`, `WithCallers` (an optional list of `(issuer, sub)` pairs; 403 `ErrCaller`) and fixed 401, 403 and 503 answers that echo nothing; everything is safe for many goroutines. See [jwks](socket/docs/jwks.md) for how a host picks the profile.

### Changed

- **`socket/spiffe`: BREAKING, a workload certificate is accepted only in the canonical form `spiffe://<trust-domain>/k8s/<cluster>/ns/<namespace>/sa/<sa>`** ([record 0047](docs/decisions/0047-socket-spiffe-follows-the-canonical-workload-name-form.md); Go only; the wire does not change). The path has seven elements, `k8s`, `ns` and `sa` at fixed places, each of `<cluster>`, `<namespace>` and `<sa>` a segment as a Kubernetes name may be. The form with no cluster, `spiffe://<trust-domain>/ns/<namespace>/sa/<sa>`, is refused as `malformed`. `spiffe.Options` gains `Cluster`, required: the verifier admits the workloads of that one cluster, a certificate that names another is refused as `issuer` (as another trust domain is), and an empty or malformed `Cluster` is an error at `spiffe.New`, not a pass. `spiffe.ID` and `socket.Workload` gain `Cluster` (empty for a token). `Workload.String()` stays `sa:<namespace>/<name>`, with no cluster, so a host's rules keyed by it keep working: a verifier admits one cluster, so the name is not ambiguous on its listener, and a rule that must name the cluster reads `Workload.Cluster`. `socket.TLSFlags` gains `--spiffe-cluster`, which goes with `--spiffe-trust-domain` and `--spiffe-bundle`. The tests and the socket guard page follow; no other part of the repository reads the form. The Rust half has no SPIFFE authenticator and does not change.

- **`socket/satoken` is rebuilt on `socket/jwks`** as the Kubernetes ServiceAccount profile (one issuer, RS256 and ES256, `typ` `JWT` or absent, `iat` required, the lifetime cap); the extraction of the `kubernetes.io` claims stays in it. Its tests pass unchanged, its exported surface and `socket.TokenAuthenticator` do not change, and its refusal words are the same. Two differences of the fetch: the key endpoint's redirects are no longer followed (satoken followed up to three https redirects), and a key endpoint on a link-local address (the metadata address) is refused; loopback and private addresses stay allowed, as the API server of a cluster is on one.

### Upgrade (breaking)

- **`socket/spiffe` and `socket.TLSFlags` (Go):** a host that builds `spiffe.Options` sets `Cluster` (`spiffe.New` refuses it empty), and a host that registers `socket.TLSFlags` and selects SPIFFE gives `--spiffe-cluster NAME` beside `--spiffe-trust-domain` and `--spiffe-bundle` (the three go together). The certificates the host serves must carry the canonical name in their one URI name: an issuer that writes `spiffe://<trust-domain>/ns/<namespace>/sa/<sa>` (as csi-driver-spiffe does by default) is configured to write `spiffe://<trust-domain>/k8s/<cluster>/ns/<namespace>/sa/<sa>`, or its certificates are refused as `malformed`. A host that compares `spiffe.ID` values with `==` or builds one in a test adds the `Cluster` field. **Transition:** the certificates that a csi-driver-spiffe installation writes still carry the no-cluster form `spiffe://<trust-domain>/ns/<namespace>/sa/<sa>`, and this verifier refuses them as `malformed`. Do not turn on the `--spiffe-*` flags against such certificates until they are retired; until then, callers prove themselves with the projected ServiceAccount token verifier (the `--token-*` flags).

## v0.17.0 - 2026-12-12

One version for the whole repository: every library is tagged 0.17.0, changed or not.

Libraries that changed since v0.16.1:
- `blob`
- `blob/s3`
- `blocks/seal`
- `blocks/state`
- `blocks/token`
- `driver`
- `key/software`
- `key/yubikeypiv`
- `source/appconfig`
- `source/file`
- `store`
- `transport`
- `transport/conformance`
- `transport/nats`
- `transport/sqs`

0.17.0 is additive: the seal block's `Rewrap` can remove the wraps of the recipients that are no longer listed (new fields of the contract, one new operation, one new fact, one new reason), and the release is cut by the release bot, as 0.16.1 was.

### Added

- **`blocks/seal`: `Rewrap` can also remove the wraps of the recipients that are no longer listed** (additive; no record: [record 0040](docs/decisions/0040-one-wrap-method-for-the-seal-block.md) already has the recipients' list and `Rewrap`, and this makes the wraps match the list). `RewrapRequest.remove_unlisted` and `RewrapResponse.removed` (new fields of the contract), so a host with one recipient per node drops a node, or a lost card, with the call that adds wraps, and can run it again and again with the same list. For each data key this instance opens it writes the wraps of the listed recipients first and then removes the others'; it never removes its own wrap, never leaves a key with no wrap (the delete of a key is one transaction guarded by the version of this instance's own wrap), leaves a key it has no wrap of, and is refused with `failed_precondition`/`recipients` when the host gave the block no list, and with `unavailable`/`wrap` for a list that is empty or without this instance. The host's rules see a new operation, `seal.OpRewrapRemove` (`rewrap_remove`), after `rewrap`; the facts gain `seal.EventUnwrap` (`wrap.remove`); there is a new reason `seal.ReasonRecipients`. Changed with it: `Rewrap` drops the cached keys whose wrap for this instance is gone before it reads the list, so an instance removed from the list forgets its keys at its next pass, though that pass is refused. The store port is unchanged. See [Removing a recipient](blocks/seal/docs/seal-block.md#removing-a-recipient).

## v0.16.1 - 2026-12-11

One version for the whole repository: every library is tagged 0.16.1, changed or not.

Libraries that changed since v0.16.0:
- `blob`
- `blob/s3`
- `blocks/seal`
- `blocks/state`
- `blocks/token`
- `common`
- `destination`
- `driver`
- `index`
- `key`
- `key/awskms`
- `key/conformance`
- `key/pinrelease`
- `key/pivattest`
- `key/slotplan`
- `key/software`
- `key/usbccid`
- `key/yubikey`
- `key/yubikeypiv`
- `policy`
- `signed`
- `socket`
- `source`
- `source/appconfig`
- `source/file`
- `source/ssm`
- `store`
- `store/dynamodb`
- `store/postgres`
- `transport`
- `transport/nats`
- `transport/sqs`

0.16.1 repairs the release step of 0.16.0 (below), moves the Go toolchain to go1.27.5 for two standard-library advisories, takes the routine dependency updates, and is the first release that the release bot cuts. v0.16.0 has no GitHub release, because its release step hit GitHub's secondary rate limit twice; its tags, Go modules and images are published and are not touched.

### Fixed

- **The release uploads its assets in batches, and a batch refused by the secondary rate limit is tried once more** (`tools/release/publish.sh`). v0.16.0's release run (2026-12-10) made the draft with about 400 assets in one `gh release create` and GitHub answered HTTP 403 "You have exceeded a secondary rate limit" part way through, twice, which left a half-filled draft and no GitHub release (the tags, Go modules and images of v0.16.0 are published). The draft is now made with the notes only; the assets follow with `gh release upload` in batches of 40 (`RELEASE_UPLOAD_BATCH`) with 45 seconds between them (`RELEASE_UPLOAD_PAUSE`); a batch that gets the secondary rate limit waits 120 seconds (`RELEASE_UPLOAD_RETRY_WAIT`) and is uploaded once more with `--clobber`; a second failure or any other error fails the step. The checks of the draft, the exact asset set, the publication and the immutability are unchanged. [`docs/release.md`](docs/release.md) gains "When the release step fails" (delete the half-filled draft by id, run the job again).
- **The Go toolchain is go1.27.5, which fixes two standard-library advisories**: GO-2026-7052 (`encoding/json`) and GO-2026-7038 (`net/http`, HTTP/2). The `toolchain` directive of every Go library, `go.work`, `versions.yaml` and the checksums of the release toolchain (`tools/release/go-toolchain.sha256`) all say go1.27.5, so the advisory check scans the fixed standard library.

### Changed

- **Releases are cut by the release bot** (decision 0045). When the release pull request (`chore: release vX.Y.Z`) merges, the bot tags the merge commit with one annotated, unsigned `vX.Y.Z` after the checks of that commit are green, and the release workflow's new `tag-modules` job tags every Go library at the same version. The heading of a release in this file is now `## vX.Y.Z - <date>`, which the bot reads; `just release-prepare` writes it and the scripts that read a heading still accept the old form. `just release-tag` stays as the break-glass way, and the release rehearsal now covers the module tags.
- **Dependencies are updated**: the non-major updates of the Rust lock file (two crates take a patch release) and the toolchain directive above.

## 0.16.0 - 2026-12-10

One version for the whole repository: every library is tagged 0.16.0, changed or not.

Libraries that changed since v0.15.0:
- `blocks/state`
- `driver`
- `key`
- `key/awskms`
- `key/pivattest`
- `key/slotplan`
- `key/software`
- `key/yubikey`
- `key/yubikeypiv`
- `source`
- `store`
- `store/conformance`
- `store/dynamodb`
- `store/memory`
- `store/postgres`
- `store/rqlite`

### Added

- **`store`, `blocks/state`: an idempotency key on `Add` and `Count`, so that a repeat adds nothing and answers the first answer** ([record 0044](docs/decisions/0044-an-idempotency-key-on-add-and-count.md), proposed). `AddRequest.idempotency_key` and `CountRequest.idempotency_key` (a string: empty, or 1 to 64 bytes of printable ASCII without a space; else `invalid_argument`/`idempotency_key`), and `AddResponse.replayed` and `CountResponse.replayed`. The scope of a key is the item; a repeat writes nothing and answers the counter and the version of the first answer, judged after the arguments and before the ceiling; the arguments of a repeat are not compared; a refusal at the ceiling is not remembered; a key is kept no longer than the counter (a put, a delete, the sweeper and an add over an expired item forget it), and within that life an item keeps its newest N keys and forgets the oldest, so an add is never refused for the number of keys it holds and a repeat of a forgotten key adds again (a counter is approximate). The key is one atomic write with the add. `Capabilities.counter_idempotent` (field 5) says that the driver serves it, and `counter_idempotent_keys` (field 6) the N it keeps (128 by default, 16 for `store/dynamodb`; at most 2N are kept); a driver that does not declare it answers an `Add` that names a key `unimplemented`/`idempotency_key`, and the block never sends a key to such a store (`Count` is refused the same way, without a call to the store). `store/memory` (a map and its order in the row), `store/rqlite` (a table `<ns>_keys`, in the add's one transaction, which deletes the keys past the newest N), `store/postgres` (a table `keys` ordered by an identity column, one statement under the key's advisory lock that also deletes the keys past the newest N, `Options.IdempotencyKeys`; a store made before it gains the table when the driver starts) and `store/dynamodb` (attributes `i#<key>`, `j#<key>` of the item and two lists of key names, in two generations of at most N: the add's one `UpdateItem` appends to the newer while it holds fewer than N, and the add that finds it full rolls it into the older and removes the older's attributes in one more conditional `UpdateItem`, once for every N new keys; the item keeps N to 2N keys; `Options.IdempotencyKeys`: 16 by default, at most 128) serve it. `driver.Require` gains `CounterIdempotent`. The Rust client has `CountOpts.idempotency_key` and `Counted.replayed`; the Go client `WithIdempotencyKey` and `Counted.Replayed`. The store kit gains eight cases (`counter_idempotent_declared`, `counter_idempotent_repeat`, `counter_idempotent_concurrent`, `counter_idempotent_keys`, `counter_idempotent_refusal`, `counter_idempotent_forgotten`, `counter_idempotent_newest`, `idempotency_key_is_checked`) and `no_idempotency_is_refused` for a driver that does not declare it, and the state kit four (`count_idempotent`, `count_idempotent_concurrently`, `count_idempotent_refusals`, `store_without_idempotency_refused`); `store-conformance` takes `--counter-idempotent`, and `store/scoped/scopedtest` the case `an_idempotency_key_is_per_scope`. The wire change is additive in `atoom.store.v1alpha1` and `atoom.state.v1alpha1`.
- **`driver`: the registry in which a Go host binds drivers by name** ([record 0037](docs/decisions/0037-driver-selection-and-registration.md), issue [#96](https://github.com/truvity/atoom/issues/96)). A new Go module `github.com/truvity/atoom/driver`: `driver.NewRegistry[C]()` for the client type of one port, `reg.Add(driver.Entry[C]{Name, Port, Arg, Open})`, and `reg.Open(ctx, name, settings, driver.Require{...})` or `reg.OpenSpec(ctx, "socket:/run/x.sock", ...)`, which open the driver from settings decoded strictly (`driver.Decode`: a key the driver does not know is an error naming it) and check the binding before they return. There is no registry of the process and no registration by import. `driver.Socket(name, port, newClient)` is the entry of any driver that serves the port on a UNIX socket, and dials at start. The check calls the `Capabilities` of the store, key and source ports and holds the answer to what the host requires (`Require`: a store's durability, `tail_log` and `counter`, a key store's purposes and attestation, a source's watch); a name not added is `ErrUnknown` (listing the names that are), a driver that does not open or answer `ErrUnreachable`, one that declares less than required `ErrRefused`, unknown or wrong settings `ErrSettings`, and the driver the check refused is closed. The entries of `key/software` (`key-software`), `key/awskms` (`key-awskms`), `store/postgres` (`store-postgres`) and `store/dynamodb` (`store-dynamodb`) are each module's new `Entry()` with its `EntrySettings`; the other Go drivers have none yet. Additive: a new module and one function and one settings type for each of the four drivers, no contract changes. `tools/isolation` learns the kind: the registry may require the ports and the shared libraries, only a driver module may require it. `store/postgres` quotes the schema name with `pgx.Identifier` (the same SQL for every name it accepts; a name was already checked against `[a-z_][a-z0-9_]*`), which a code scan could not see through when the name arrives as a setting. The end-to-end test, a host that binds `store/postgres` and `key/software` over the sockets of their thin mains with no AWS setting, runs in `conformance-store`.
- **`store/scoped`: a scoped handler of the item port, so that one tenant sees only the keys under its prefix** ([record 0043](docs/decisions/0043-a-scoped-handler-of-the-item-port.md), proposed; [#161](https://github.com/truvity/atoom/issues/161)). A Go package of the module `store`: `scoped.New(inner, prefix)` is a handler of `ItemService` over a client of any driver that puts the prefix before every key a call names (`Get`, `Add`, the conditions, puts and deletes of `Transact`, the prefix and page token of `Query`) and takes it off every key an answer holds; the rows of `TailLog` of keys outside the scope are dropped; an index entry is left alone; an answer with a key outside the scope is `internal`/`scope`. The prefix ends in `/`. The kit is the test support package `store/scoped/scopedtest`, run over `store/dynamodb` (DynamoDB Local), `store/postgres` (PostgreSQL) and a small store of its own. Additive: no change to the contract, a driver or the Rust crate.
- **`blocks/state`: the lease form of a temp kind, whose version only grows** ([record 0042](docs/decisions/0042-the-lease-form-of-a-temp-kind.md), the owner's option A on [#154](https://github.com/truvity/atoom/issues/154)). A lease's version, used as a fencing token, started again at 1 once the store had swept its expired item, so a holder that stalled past the TTL could write with a token larger than the new holder's. A temp kind that declares the new `KindDeclaration.lease_hold` (field 15, additive in `atoom.state.v1alpha1`; `leaseHold` in a declaration file) is a lease kind: the block writes its items with the store's expiry at the lease's end plus the hold, keeps the lease's end in a frame before the kind's bytes, and treats the item as absent after the end, so a `CREATE` continues the version of the expired item the store still holds (the store port's rule for an item past its expiry and not yet freed). The expired item is its own tombstone: nothing changes in the store port or in a driver, so it holds on every temp driver, DynamoDB's native time to live and `store/memory` included. `lease_hold` has no default and is the declarer's (how long a holder may go on acting after its lease has ended); the registry refuses one on a kind that is not temp, a zero one, one shorter than the kind's longest TTL, and a lease kind with an index. `DELETE` of a lease kind ends the lease and keeps the item for the hold, so a release does not restart the token; at a version the item is not at, or of a lease that is not there, it is `aborted`/`version`, and with no version it removes nothing. `Get`, `List`, `Watch` and `Write` answer the kind's bytes and the lease's end as `expires_at`; an item with no frame ends at the store's expiry, so no migration is needed. A page of a listing of a lease kind can be short with a token that goes on. `Kind::lease_hold` and `Kind::is_lease` in the Rust registry. The kit gains the kind `lease` and six cases (`lease_kind_declared`, `lease_token_grows_after_expiry`, `lease_token_grows_after_release`, `lease_one_taker_wins`, `lease_listed_and_watched`, `lease_item_from_before_the_form`) and the thin main's `thin_main_lease`.
- **`key/yubikey`: the YubiKey driver over direct USB, first slice** (records [0026](docs/decisions/0026-one-yubikey-driver-over-direct-usb.md) and [0033](docs/decisions/0033-the-card-driver-lives-in-atoom.md), B17). A new Go module, pure Go with no cgo, Linux: a library that serves `KeyStoreService` and `UnlockService` for one YubiKey (firmware 5.7 or later), found by its serial (`Options.Serial`, required) among the cards nobody holds, over `key/usbccid` and `key/pivattest`. It holds `ES256`, `ES384` and `ECDH-P384` in the declared slots; it makes a key (only with `AllowFactoryDefaults`, with the factory management key) with the declared PIN and touch policies and serves a key the card holds only when its attestation states exactly those policies, the slot, the card's serial and a firmware at or above the floor. A lost session wipes the PIN and locks the driver; the next call finds the card again. A bounded queue and a budget on every exchange. Not yet: `CardService`, RSA, the PIN release (`unimplemented`), a thin main. The kit passes over a simulated card (the RS256 cases skipped).
- **`key`: the PIN and touch policies of a card key, `PinHold` and `Lock`** (record 0026). `purpose.Declaration` gains `pin_policy` (`never`, `once`, `always`) and `touch_policy` (`never`, `always`), checked with the declaration and read by card drivers only. `PurposeInfo` gains `touch`. `UnlockRequest` gains `hold` (`PIN_HOLD_OPERATION`, the default: the PIN serves one operation of a key with PIN policy always; `PIN_HOLD_SESSION`: for the session, refused with `pin_session` when such a key needs no touch), and `UnlockService` gains `Lock`. Additive fields of `v1alpha1`.
- **`key/pivattest/pivtest`: the management key, keys, signing, agreement, attestation and touch.** The model answers the AES management key (mutual authentication, SET MANAGEMENT KEY, its metadata, an optional touch), GENERATE of P-256 and P-384 keys with their policies, GENERAL AUTHENTICATE that signs and agrees under them, GET METADATA of a key slot and ATTEST through the test's `Options.Attest`; `Touch` and `NoTouch` say what the next wait for a touch gets. The new rules that were guessed are `assumed: R40` to `R46`.

## 0.15.0 - 2026-12-05

One version for the whole repository: every library is tagged 0.15.0, changed or not.

Libraries that changed since v0.14.0:
- `blob/s3`
- `blocks/seal`
- `blocks/state`
- `key`
- `key/awskms`
- `key/pivattest`
- `key/software`
- `key/usbccid`
- `socket`
- `source/appconfig`
- `source/file`
- `source/ssm`
- `store`
- `store/dynamodb`
- `store/memory`
- `transport/nats`

### Added

- **`blocks/state`: the counters** ([record 0041](docs/decisions/0041-the-counters-of-the-state-block.md); the fifth slice of B7, over the store port's `Add` of 0.13.0). A new class `CLASS_COUNTER`: a counter kind's items have no value, each a number; one that declares a TTL is kept by the temp binding and one that declares none by the durable binding (`Kind::store_class`), and the registry refuses a counter kind that is watchable, declares an index or is sealed. A new call `Count(address, delta, ceiling, ttl, authorization)` runs the rules hook with the verb `count`, then one `Add` of the store, and answers the counter and the version; a `delta` below 1 or a `ceiling` below 0 is `invalid_argument`/`counter`, a TTL above the kind's `ttl_max` (or on a counter kind with none) `invalid_argument`/`ttl`, a kind that is not a counter `invalid_argument`/`address` at `address.kind`, and a sum past the ceiling `resource_exhausted`/`ceiling`, which adds nothing and carries no value of the counter. `Item.counter` shows the counter on `Get` and `List` (0 for any other kind). A counter kind takes `Count`, `Get`, `List` and a `DELETE` only: a `CREATE`, `UPDATE` or `APPLY` of it is `permission_denied`/`rule` at the verb, and a watch is refused as for any kind that is not watchable. The start is refused (`StartError::Counter`) when a counter kind is bound to a store whose `Capabilities` says `counter: false` or that does not serve `Capabilities`; an `Add` answered `unimplemented` is `unimplemented`/`counter`. The Rust client has `State::count` (`CountOpts`, `Counted`, `Error::Ceiling`) and `Item.counter`; the Go client has `Client.Count` (`Counted`, `ErrCeiling`) and `Item.Counter`; the thin main's rules file takes the verb `count`, and refuses a rule that allows `create`, `update`, `apply` or `watch` on a counter kind or `count` on another kind (at `serve` and at `check`). The kit gains nine cases (`counter_kind_declared`, `count_and_read`, `count_at_the_ceiling`, `count_concurrently`, `count_ttl`, `count_refusals`, `counter_kind_takes_no_write_or_watch`, `store_without_counters_refused`, `typed_count`) and the thin main's `thin_main_count`. The wire change is additive in `atoom.state.v1alpha1`.
- **`blocks/state`: the thin main `block-state`, released as `atoom-block-state`** (record 0028, the fourth slice of B7). It serves the block on a UNIX socket for a host that is not Rust, over store drivers (`--durable-socket`, `--temp-socket`) and source drivers (`--config-socket` with the keys of `--publishers`, `--secrets-socket`) on sockets. It reads each product's declaration as the Protobuf JSON of `Declaration` (`--declaration`, repeatable; a key the message does not have is refused), the pinned keys as `{"publishers": [{"kid", "spki", "co_signs"}]}`, and a rules file (`--rules`): the callers, each a name for the uid the socket guard reports, and the rules, each a caller, a kind and its verbs, optionally its own ids only; there is no default allow, a uid the file does not name is refused, and a refusal names the rule `rules_file`. The events are lines of its log. `block-state check` holds the declarations, the rules and a directory of config documents to what a start would load (exit 3 when it fails). The library module `files` is what it reads (`parse_declaration`, `parse_publishers`, `RulesFile`, `LogEvents`). The kit gains `conformance::thin_main(binary, store)`, nine cases against the executable's socket, run by `just conformance-state`; the release table gains the row `block-state` (linux).
- **`socket`: the network listener in Rust** ([record 0027](docs/decisions/0027-a-network-listener-with-tls-and-workload-identity.md), the Rust half of B16). `serve_tls(TlsConfig, router, shutdown)` serves a ConnectRPC `Router` on TCP with TLS 1.3 over rustls (aws-lc-rs), the server certificate reloaded from its files, and an `Authenticator` run before the message is decoded (`unauthenticated` / `token`, or `unavailable` / `keys`). `Caller` (`Unix(Peer)` or `Workload`, `sa:<namespace>/<name>`) beside `Peer`, read with `caller(ext)`, and `Allow::check_caller(rule)`, the host's rule on both listeners. `satoken::Verifier` verifies projected Kubernetes ServiceAccount tokens against the issuer's key set by the rules and words of the Go `socket/satoken`; `TokenAuthenticator` hands it to the listener. `dial_tls(DialConfig)` is the client: TLS 1.3, a CA file, a server name apart from the dialled address, the token file read at each call. With the feature `cli`, `cli::TlsArgs` (the `--listen`, `--tls-*` and `--token-*` flags); with the feature `testing`, the fake issuer and a test CA. The SPIFFE authenticator is Go only for now ([socket guard](docs/socket-guard.md#the-network-listener-rust)).
- **Lambda extension zips of the drivers whose language differs from their function's** (the rest of step B9; [record 0038](docs/decisions/0038-how-a-driver-runs-as-a-lambda-extension.md), the owner's decision, which partly supersedes 0010; [packages](docs/packages.md#the-lambda-extension)). A release now carries `atoom-<id>_<version>_linux_arm64.zip` for `key/software`, `key/awskms`, `store/dynamodb`, `store/memory`, `source/file`, `source/appconfig`, `source/ssm`, `blob/s3` and `transport/nats`: arm64 only, one file, `extensions/atoom-<id>`, the executable of the linux/arm64 tarball byte for byte, mode 0755, the time of the commit, each with its `.sha256` and SPDX SBOM, in `SHA256SUMS`, the evidence and the attestation. `tools/lambdazip` writes them; `package.sh` makes each twice (in two time zones) and requires the same bytes; `check-dist.sh` holds each to the layout Lambda expects (`tools/release/check-lambda-zip.sh`); `drivers.tsv` has a `lambda` column. Untested on real Lambda: that is a later step with an owner go.
- **`socket`: the Lambda extension mode of a thin main** (Go `socket.LambdaMain`, Rust `atoom_socket::lambda` with the feature `cli`). Started by Lambda with no argument and `AWS_LAMBDA_RUNTIME_API` set, the nine thin mains above serve with the flags of `ATOOM_<ID>_ARGS` (a JSON array) on `/tmp/atoom/<id>.sock` unless they name `--socket`, register with the Extensions API for `SHUTDOWN` once their socket answers, and stop on `SHUTDOWN` as on SIGTERM. With arguments, or without the API, they run as before.

### Changed

- **`key/software`: the problems of a refused state directory name no path** (#68, the owner's decision). Each text of `*software.Problems` names what it is about and a word: `state directory: mode 0755, want 0700`, `key file of purpose "audit-log": not a P-256 key; …`, `a file in the state directory: not a key file`, `a key file in the state directory: not the file of a declared purpose`. A host may show them to people or send them on as they are, with nothing to strip. The paths go to the log only: one line `state refused` (warn, `path`, `problem`) for each problem, to `Options.Logger` for `New` and `Run` and to `slog.Default()` for `Check` (the thin main's `software check` writes them to the standard error). A state directory that cannot be created is an error with its cause (`errors.Is` still sees it) and no path either; the log has the path.
- **`key/usbccid/ccid`: `Open` refuses a reader that declares a message length above 64 KiB** (#83). A `dwMaxCCIDMessageLength` above `MaxMessageLength` (65536, one transfer of the `Port`) is `ErrBadClass`, naming the limit, where it was held to 64 KiB: such a reader may send a message as long as it declared, which one transfer cannot read, and the session was then lost in the middle of an exchange. A reader that declares 65536 or less is opened as before; the card readers this layer is for declare far less.

### Fixed

- **`socket`: a refusal in the gRPC shape carries its `Refusal` detail** (#117). On the UNIX socket listener and the TLS listener, a call refused before its handler (the guard, the authenticator, the host's rule) and answered in the gRPC protocol shape carried its reason only as the status message: the deny handler's codec encoded nothing, so `grpc-status-details-bin` was empty. It now carries the same `atoom.common.v1alpha1.Refusal` detail as the Connect shapes, and `refusal.Reason` reads it. The Rust server (UNIX socket) already did, and a test now holds it.
- **`key/usbccid/ccid`: the exact end of a budget is written down** (#82). The budget is checked before each transfer and never after one: at its exact end no further read is made, even of bytes already in the pipe, so a message whose first read ends exactly on the budget and that needs a second read ends the exchange with `ErrBudgetExhausted` (and the session); one nanosecond earlier it is read. The behaviour does not change; the package comment says it and a test holds both sides.
- **`key/pivattest`: a root that the clock refuses is reported as the clock** (#78). When the machine's clock is outside the validity of the pinned root (ended, or not yet valid) and no pinned PIV attestation intermediate is outside its own, the build of the verifier fails with `ErrClock`, naming the root and its validity, where it was `ErrNoAnchor`. A PIV attestation intermediate outside its validity is still named first, and a changed file is still a table error (`ErrPinTable`, `ErrAdmission`), never the clock. With the vendor's pinned files nothing changes; it shows with a table and files of the caller's own, whose root's validity ends before, or starts after, that of its PIV attestation intermediate.
- **`key/software`: `Ensure` after a lost race answers the key that won** (part of #68). When another writer (a second process on the same state directory) placed the key file of a purpose after the store started, the link of the new key failed and `Ensure` answered `internal`, reason `store`, like any fault. It now reads that file with the checks of the start and returns its key with `created` false, as the port says of a key that exists; a file there with a key of another kind is `failed_precondition`, reason `algorithm`, and the key is never replaced.
- **`key/software`: `Ensure` that lost the race to a key file it cannot use answers `already_exists`, reason `taken`** (#68). When the file that another writer placed is one the start would refuse for another reason than the kind of its key (its mode, its owner, not PKCS#8), `Ensure` answered `internal`, reason `store`, like a broken store; it is now `already_exists`, reason `taken`, field `purpose`, a reason that the key port gains, so that a host tells a lost race from a fault. The journal line `key file of another writer refused` has the purpose, the path and the problem; the answer has no path. Inside the driver it is the sentinel `ErrLostRace` (with `ErrAlgorithm` too for a key of another kind, which still answers `failed_precondition`, reason `algorithm`). The key is never replaced.

### Upgrade (breaking)

- **`key/software`:** the texts of `*software.Problems` and of the error of `New` for a state directory that cannot be created no longer hold a path (above). A host that read a path out of them, or matched on the form `<path>: <word>`, matches on the new texts or reads the paths from the log line `state refused`. The type and its field `Problems` do not change. `Ensure` that lost the race to an unusable key file is `already_exists`/`taken` where it was `internal`/`store`.
- **`blocks/state` (Rust):** `hooks::Verb` has a new variant, `Count`, and is `#[non_exhaustive]`: a `match` on it needs a wildcard arm (one that refuses a verb it does not know). The generated `StateService` trait has a new method, `count`: an implementation outside the crate (a test double) adds it, answering `unimplemented` if it has no counters. `StartError` has a new variant, `Counter`. The typed client's `Item` has a new field, `counter`, and its `Error` a new variant, `Ceiling`. The thin main's `RulesFile::check` refuses a rules file that allows a counter kind a verb it does not take.
- **`socket` (Rust):** `Allow` has a new variant, `CheckCaller`; a `match` on `Allow` needs an arm for it. `Refused` is `#[non_exhaustive]` and has the new fields `caller`, `remote` and `detail`: build it no longer with a struct literal outside the crate.

## 0.14.0 - 2026-12-02

One version for the whole repository: every library is tagged 0.14.0, changed or not.

Libraries that changed since v0.13.0:
- `blocks/state`
- `common`
- `policy`
- `signed`
- `socket`

### Added

- **`signed`, a shared library: the signed document's verifier, with no engine** ([record 0032](docs/decisions/0032-signed-config-and-secrets-in-the-state-block.md); Go module `github.com/truvity/atoom/signed`, Rust crate `atoom-signed`). The verifier of record 0019 (a JWS in the general JSON serialisation, ES384, `kid`, `seq` and `kind` in the protected header, the pinned `Publisher`s) and its strict JSON reader moved here from `policy` unchanged, so that the state block verifies signed config without linking Cedar. The vectors moved to `signed/testdata` and run in both languages here and, through the re-exports, in `policy`.
- **`blocks/state`: the third slice, signed config and secrets** ([record 0032](docs/decisions/0032-signed-config-and-secrets-in-the-state-block.md), the owner's answers of 2026-12-02). A config kind's document is read through the source port by the kind's segment, verified with `signed`, and its payload read under the strict profile: for the `items` form one JSON object of ids to items. A kind may declare its item's Protobuf message (`KindDeclaration.message_descriptors`, a `FileDescriptorSet`, and `message`, its full name): each item is parsed into it with the standard Protobuf JSON mapping (an unknown field is refused), validated with its protovalidate rules (standard and CEL, `prost-protovalidate`), and `Get`, `List` and `Watch` serve its binary encoding; a kind without one serves the item's canonical JSON, an `opaque` kind its payload. Every config kind loads at the start (any failure refuses it); a reload (`StateBlock::config()`, a `Reloader` with `reload` and `run`) swaps all or nothing under the `seq` rule and the host's `ConfigSet` hook; the events hook hears `Event::Loaded` and `Event::ConfigRefused`. `GetSignedConfig` answers the document's bytes, and refuses a caller allowed its own ids only and every caller of a self-scoped kind. A secret is read by the name derived from its kind and id, `<segment>--<id>`, on first use, and held in memory. `config::check_dir` is the offline check of a directory of `<segment>.jws` files. The bindings are `Options::config(ConfigBinding::new(source, publishers))` and `Options::secrets(source)`. The kit gains eleven cases of the slice (`config_*`, `signed_config`, `secret_by_derived_name`) and loses `later_slices_unimplemented`.

### Changed

- **`blocks/state`: the rules hook can allow a caller its own ids only** (the owner's decision of 2026-12-01, [record 0031](docs/decisions/0031-an-allow-to-the-callers-own-ids.md), which partly supersedes 0028's hooks). `hooks::Rules::check` answers `Result<Allow, Refusal>`: `Allow::Any` is the call as asked, and `Allow::OwnIds` narrows it to the ids under `<caller>/`, decided by the host per caller, kind and verb (sluis's readers of `Tunables` and `LogSettings`). The block refuses a `Get` or a write operation of another id with `permission_denied`/`rule` at its `id`, lists and watches the caller's own ids only, and refuses a listing by an index at `index`. The kind's `self_scoped` flag works as before. Breaking for a Rust host: its rules hook answers `Ok(Allow::Any)` where it answered `Ok(())`; the contract, the declaration and the clients do not change. The kit gains the case `own_ids_by_the_rules`.

### Removed

- **`common/call` and `socket`: a server reads the correlation id from `Atoom-Correlation-Id` only** (step B14 done, [record 0021](docs/decisions/0021-drivers-know-no-deployment-shapes.md); [call context](docs/call-context.md)). The fallback to the old name `Sluis-Correlation-Id`, read after the new one since 0.7.0, is gone, and with it the deprecated constants `call.HeaderCorrelationLegacy` (Go) and `call::HEADER_CORRELATION_LEGACY` (Rust). Clients of atoom have sent the new name only since 0.7.0.

- **`policy`: the signed document's names are the `signed` library's** (record 0032): `policy.VerifyDocument`, `policy.Compare`, `policy.PublisherFromSPKI`, `policy.Publisher`, `policy.Refused`, `policy.Verified`, `policy.Sequence` and its values are aliases, and `atoom_policy::{verify, sequence, Publisher, Refused, Verified, Sequence, hex, MAX_DOCUMENT, NotP384}` re-exports. A caller does not change; the text of a Go refusal is `signed document: step N: rule`, without the `policy: ` prefix.
- **`blocks/state`: `KindDeclaration.schema` is retired** (record 0032, superseding 0028's JSON Schema per config kind): it stays in the contract, deprecated, and a declaration that sets it is refused; a config kind declares its message instead. The registry also refuses a config or secret kind that is not of the scope `scope` or declares an index, and a secret kind that is watchable or self-scoped.

### Upgrade (breaking)

- **A caller that still sends only `Sluis-Correlation-Id` reaches the handler with no correlation id.** Send `Atoom-Correlation-Id` (a client of `dial` or `call.ClientOptions()` already does). Code that names `call.HeaderCorrelationLegacy` or `call::HEADER_CORRELATION_LEGACY` no longer builds; a host that reads the header itself reads `call.HeaderCorrelation` / `call::HEADER_CORRELATION`.
- **A host of `blocks/state` that declares a config or secret kind binds its source** (`Options::config`, `Options::secrets`), or the start is refused; a config kind starts only with every document present and valid. `registry::Kind::schema` is gone; `Kind::message()` names a typed kind's message. A config document is JSON (sluis v2 converts its strict YAML once: the standard Protobuf JSON mapping spells a duration `"3600s"`, a timestamp in RFC 3339, an enum by its name, bytes in base64).
- **A Rust host of `blocks/state` answers `Ok(hooks::Allow::Any)` from its rules hook where it answered `Ok(())`** ([record 0031](docs/decisions/0031-an-allow-to-the-callers-own-ids.md)); `Ok(hooks::Allow::OwnIds)` narrows the call to the caller's own ids.

## 0.13.0 - 2026-11-30

One version for the whole repository: every library is tagged 0.13.0, changed or not.

Libraries that changed since v0.12.0:
- `blob/s3`
- `blocks/seal`
- `blocks/state`
- `socket`
- `source`
- `source/ssm`
- `store`
- `store/conformance`
- `store/dynamodb`
- `store/memory`
- `store/postgres`
- `store/rqlite`
- `transport`
- `transport/nats`

### Added

- **`blocks/state`, the state block: its first slice** (step B7, [record 0028](docs/decisions/0028-the-state-block-and-its-registry-of-kinds.md); [the page](blocks/state/docs/state-block.md)). The contract `atoom.state.v1alpha1.StateService` is sluis's store contract with sluis's names taken out: the scope is a start option and never on the wire, `grant` is the opaque `authorization` that the host's rules hook reads, and `Describe` and the declaration of kinds are new; `Provenance` and `Layer` are in it from the start. The Rust crate `atoom-blocks-state` merges the declarations of kinds (a name or a segment declared twice refuses the start and names both), binds the durable and temp classes to drivers of the store port (a durable binding must declare `strict`, unless a test accepts `lossy` on purpose; a declared kind whose class has no binding refuses the start), and serves `Get`, `Write` (a batch of 1 to 64, all or none, one class) and `Describe` with the generic checks of store@ (the address and the scope, the verb, the TTL, the version, the declared indexes, the form of a seal envelope) and the host's hooks: `Rules` (required, no default allow), `Values`, `ConfigSet` and `Events`. The key at the driver is `<scope>/<tenant | ->/<kind>/<id>`, byte for byte store@'s. `List`, `Watch`, `GetSignedConfig` and the reads of config and secret kinds answer `unimplemented` until their slices. The typed clients are `client::State<K>` (Rust) and `state.Client[T]` in the new Go module `github.com/truvity/atoom/blocks/state`, which also holds the Go stubs. The kit (`atoom_blocks_state::conformance`, 23 cases taken from store@'s tests) runs over `store/memory` on a socket (`just conformance-state`, part of `just conformance`). `just check-vocabulary` also holds the block's contract to the words of audit and to sluis's `boundary` and `grant`. Nothing else changes, so no consumer must move.
- **`blocks/state`: `List` and `Watch`, the block's second slice** (step B7, [record 0028](docs/decisions/0028-the-state-block-and-its-registry-of-kinds.md); [the page](blocks/state/docs/state-block.md)), moved from sluis store@ with their tests. `List` pages a tenant's items of a durable or temp kind, or the items of a declared index, with an opaque page token bound to the caller and the query and good for five minutes; it passes `LINEARIZABLE` to the store when asked and keeps the weaker read otherwise; a listing of a watchable kind names the resume point and the epoch of its snapshot, the same on every page. `Watch` follows a watchable kind from a resume point: the state at delivery, a gone or expired item as a delete, a point of another epoch, of none or past the head refused as `resume_point_expired`, a bookmark every 30 seconds (`Options::bookmark_every`), the `caught_up` claim made from the rows delivered up to the head read linearizably at the opening and renewed each interval while the head is what the stream has delivered, never from a watch from now, and at most 16 watches per caller (`watch_limit`). A self-scoped kind is listed and watched under the caller's own ids only. The Rust client gains `list`, `list_linearizable`, `list_by_index_linearizable` and the list-watch loop `client::Watch<K>` (resyncs, reconnects with a backoff, the confirmation and its age); the Go client gains `List`. The kit grows to 55 cases, some over a rig in front of the store that can be down, lag, hold its tail back or show another epoch. `GetSignedConfig` and the config and secret classes still answer `unimplemented`. Nothing else changes.
- **`blocks/state`: a kind of either scope, `SCOPE_EITHER`** (the owner's decision of 2026-11-30, [record 0030](docs/decisions/0030-a-kind-of-either-scope.md), which partly supersedes 0028's two scopes). A kind declared `SCOPE_EITHER` belongs to a tenant but may be written with none as well (sluis's `DataKeyWrap`, `KeyRevocation` and `RateWindow`): `Get`, `Write`, `List` and `Watch` accept an empty tenant, kept under the scope's `-` slot (`<scope>/-/<kind>/<id>`, the key of a kind of the scope), and a named one, and the two are apart in a listing and a watch. A kind of a tenant still refuses an empty tenant, a kind of the scope a named one, and `-` is never a tenant. The registry accepts the value and `Describe` reports it. The wire change is additive (a new enum number in `atoom.state.v1alpha1.Scope`); the Rust and Go clients send an empty tenant or a part as before and need no change. The kit grows to 57 cases (`either_scope`, `either_scope_listed_and_watched`). Nothing else changes.
- **`blob/s3`: server-side encryption with a KMS key** ([#95](https://github.com/truvity/atoom/issues/95), v1 parity). `Options.SSEKMSKeyID` (the thin main: `--sse-kms-key-id KEY`) names a KMS key, and every `PutObject` of `Create` and `Put` then sends `ServerSideEncryption: aws:kms` and `SSEKMSKeyId` with it. Empty, the default, sends no encryption header, and the bucket's default encryption applies, as before. A key with blanks around it or a control character is refused with `ErrOptions` (a usage error in the thin main). The port's tag is still the SHA-384 the driver computes from the bytes, and the replace of a pointer still conditions on the ETag S3 answered, which under SSE-KMS is not the MD5 of the bytes. The key is the host's decision ([record 0021](docs/decisions/0021-drivers-know-no-deployment-shapes.md)). The fake S3 (`internal/s3fake`) records the encryption headers of each write and answers an ETag that is not the MD5 for an SSE-KMS object; a test proves both writes carry the headers when the key is named and none when it is not.
- **`store/postgres`**, a Go module of its own (step B6): the item port on PostgreSQL, for a host on Kubernetes with CloudNativePG or any PostgreSQL. A library (`Open`, `Settings`, `New`, `Handler`, `Run`, `EnsureSchema`, `CheckSchema`, `SchemaScript`, `SweepOnce`, `RunSweeper`) and a thin main, `store-postgres serve|create-schema|check|schema|version`, released as `atoom-store-postgres`. It keeps the change log (`tail_log: true`) and declares `strict`: every session commits with `synchronous_commit = on` and a server with `fsync` off is refused; a failover keeps acknowledged writes when the cluster has a synchronous standby, which is the host's. Four tables in a schema the host names; a `Transact` takes an advisory lock for every key it names, in one sorted order, under READ COMMITTED; the log's sequence is a counter in the meta row, so log rows commit in sequence order with no gap; reads go to the primary and a linearizable read on a standby is refused. The connection is a libpq connection string or explicit values, with TLS client certificates (`verify-full`) read again at each new connection; pgx is pinned below 5.13.0, which drops a file-backed client certificate when `TLSConfig` is replaced, and a test holds the certificate to the handshake. The store kit passes with `--durability strict` against PostgreSQL 18 in a container on two schemas (`conformance-store` requires it on Linux), and a crash test kills the server and finds every acknowledged write. The choices are accepted in [record 0029](docs/decisions/0029-the-postgres-store-driver.md).
- **`socket`: a network listener with TLS and workload identity** (step B16, [record 0027](docs/decisions/0027-a-network-listener-with-tls-and-workload-identity.md); Go only, additive; the UNIX socket and the wire do not change). `socket.ServeTLS(ctx, TLSConfig, path, handler)` serves a handler on TCP with TLS 1.3 only (ALPN `h2`, `http/1.1`) behind the same guard as `socket.Serve` (deny handlers, default deadline, correlation id, `OnRefused`); the server certificate and key are PEM files read again every 30 seconds and after a failed handshake, taken only when they match and are valid now. For every request, before its message is decoded, an `Authenticator` says who called: an error is `unauthenticated` with the reason `token`, the word `keys` is `unavailable` with the reason `keys`. The caller is a `socket.Caller` (kind `CallerUnix` around the `Peer`, or `CallerWorkload` with a `Workload` and the remote address; `Workload.String()` is `sa:<namespace>/<name>`), read with `socket.CallerFromContext` on both listeners; `socket.AllowCaller(rule)` is the host's rule on both, and the only `Allow` that `ServeTLS` takes (the uid kinds are refused at the start). `Peer`, `PeerFromContext` (false on the network listener) and `AllowFunc` do not change. `Refused` gains `Caller` and `Detail`. `socket.DialTLS(DialConfig{Address, ServerName, CAFile, TokenFile, CertFile, KeyFile})` is the client: TLS 1.3, the CA file read again every 30 seconds, no switch that skips verification, the server's certificate verified against `ServerName`, a name separate from the dialled address (the dialled host when it is empty), the token file read at each call and sent as `Authorization: Bearer` (a missing or empty file fails the call before anything is sent), https URLs only. Two authenticators behind the hook, selected by configuration: **`socket/satoken`** (standard library only; `socket.TokenAuthenticator`) verifies projected Kubernetes ServiceAccount tokens in the process: the header at most 16 KiB, strict base64url and JSON, `alg` RS256 or ES256, a `kid`, `typ` absent or `JWT`, no `crit`/`jku`/`jwk`/`x5u`/`x5c`, `iss`, `aud`, `exp` and `iat` with a 60 s skew and a 24 h longest lifetime, `nbf`, `sub` agreeing with `kubernetes.io`, the pod binding required and no liveness check; the key set from the issuer's discovery or a configured URL with an optional CA and bearer file, fetched in the background (`unavailable` / `keys` and `TLSConfig.Ready()` false until then), refreshed every 15 minutes or at `max-age` within 5 minutes to 24 hours, one shared refetch for an unknown kid at most every 30 seconds, the last good set kept for up to 24 hours. **`socket/spiffe`** (standard library only; `socket.SPIFFEAuthenticator`, record 0027) verifies the SPIFFE workload certificate a client presents against a trust bundle file read again every 30 seconds, and reads `spiffe://<trust-domain>/ns/<namespace>/sa/<name>` into the same `Workload`. `socket.TLSFlags` registers `--listen`, `--tls-cert`, `--tls-key`, `--token-issuer`, `--token-audience`, `--token-jwks-url`, `--token-jwks-ca`, `--token-jwks-bearer-file`, `--token-max-lifetime`, `--spiffe-trust-domain` and `--spiffe-bundle`. **`socket/sockettest`** is test support (standard library only): a TEST ONLY CA that writes CA files and certificate pairs, and a fake issuer with discovery, a key set and a minter whose every header field and claim is settable, so that a consumer tests its host over the network with no cluster. The seal block's kit runs once through the network listener (`blocks/seal`, `TestTheKitPassesThroughTheNetworkListener`). The `socket` module gains no dependency; the Rust half (`atoom-socket`) is a step of its own. The socket guard page has a section on the network listener.
- **`transport/nats`: a receive-only role.** A host that only consumes (a writer) states `Options.Role: nats.RoleReceive` (the thin main: `--role receive`) and names neither a subject to publish to nor an emitter, where it had to pass placeholders. Such a driver serves `Receive` and `Ack`, refuses `Emit` with `unimplemented` and the reason `unsupported` (the port's refusal for a call a server does not serve), and refuses `Emitter` or `Identify` in its options with `ErrOptions` (the thin main: `--emitter` with `--role receive` is a usage error). The stream and the durable consumer are still required. `Subject` is optional for it: with `Create` it is what a stream the driver makes captures; with `Create` and no subject the driver makes the consumer only, and a missing stream is a failure of the backend. `nats.ParseRole` and `Role.String` read and name the roles (`both`, `receive`). The default, `RoleBoth` (the zero value; `--role both`), behaves and is checked as before. The transport kit runs against the NATS driver a second time, split by role (an emitting thin main and a `--role receive` one on one stream). No Rust change: the Rust transport driver, the spool, already serves its sides on separate sockets, and NATS has no Rust driver.
- **`source/ssm`, the AWS Systems Manager Parameter Store driver of the source port** (step B9, its last driver). A Go module that a Lambda function or a Go service links in process, and a thin main `cmd/ssm` (`serve`, `check`, `version`), released as `atoom-source-ssm`. A secret source and a source of small values: a kebab-case name is the last segment of a parameter below the path the host gives (`Options.Path`, `--path`), or the parameter `Options.Parameters` maps it to; every read is one `GetParameter` with decryption, and nothing is kept between reads. `Capabilities` says `NONE` (Parameter Store tells a running process of no change; a host reads again on its own clock). The label is `<version>.<ms>`, the parameter's version and modification time, never a hash of the value, so a parameter deleted and made anew does not repeat a label. A value over 4 MiB (the file and AppConfig limit; a parameter holds at most 8 KB) is `bound`; a failure of Parameter Store, IAM or KMS is `engine`, with the service's text in the operator's log only. The source kit passes through the thin main over a fake Parameter Store (`internal/ssmfake`, the AWS JSON 1.1 protocol of `GetParameter`), in `just conformance`.
- **The store port's counter: `Add` and `Capabilities.counter`** (step B7, slice 5a; [record 0028](docs/decisions/0028-the-state-block-and-its-registry-of-kinds.md), "Counters for the limit check"). An optional call `Add(key, delta, ceiling, expires_at)` adds `delta` to a signed 64-bit counter the driver keeps beside the item's value and answers the counter and the version, in one conditional write; a sum that would pass `ceiling` is refused with `resource_exhausted` and the reason `ceiling` and writes nothing, and a `delta` below 1 or a `ceiling` below 0 is `invalid_argument` with the reason `counter`. An absent or expired item starts from 0 with the call's expiry (over an expired one the version continues), a live one keeps its value, indexes and expiry, a put starts the counter again at 0, and an add writes no change-log row. `DriverItem.counter` shows the counter on `Get` and `Query`. `Capabilities.counter` says whether a driver serves `Add`; one that does not answers `unimplemented`, never a read and a compare-and-set. The wire change is additive in `atoom.store.v1alpha1`; the Rust trait `ItemService` gains the method `add`, so a Rust implementer of the port adds it (answering `unimplemented` is enough), and a Go one that embeds `UnimplementedItemServiceHandler` needs nothing. `store/memory` serves it, and so do the other drivers (next entry). The store kit gains `counter_add_and_ceiling`, `counter_concurrent_adds` (eight callers, eighty adds of 1 against a ceiling of 50: each unit answered once, thirty refused), `counter_expiry` and, for a driver without it, `no_counter_is_refused`; `durability_before_crash` and `durability_after_restart` carry a counter for a driver that serves `Add`. `rules::check_add` and `rules::ceiling_refusal` are the checks every Rust engine shares. The exact shape is to be settled against sluis's first caller of the limit check.
- **`Add` in `store/rqlite`, `store/dynamodb` and `store/postgres`** (B7 slice 5a, the second part): each declares `counter: true` and passes the kit's counter cases against its real engine. `store/rqlite`: one request (a guard of the ceiling, the removal of the index entries of an expired item, an upsert with `RETURNING counter, version`), so one transaction and one Raft entry; the items table gains the column `counter`, and a table made before it gains the column at the next `serve` (`ALTER TABLE ... ADD COLUMN`, every row 0, no data moved; the schema version stays 2), while `check` refuses a table without it. `store/postgres`: one transaction in one round trip (the key's advisory lock, which a `Transact` takes too, the removal of the index entries of an expired item, one `INSERT ... ON CONFLICT DO UPDATE ... WHERE ... RETURNING`); the column `counter` is in the table it makes (the driver is unreleased). `store/dynamodb`: an add to a live counter is one conditional `UpdateItem` (`if_not_exists(c, 0) + delta`, on the condition that the item is live and at most `ceiling - delta`), and only the add that makes a counter costs a failed update, a read and a guarded put; the attribute `c` holds the counter, the role needs `dynamodb:UpdateItem`, and the interface `API` gains `UpdateItem` (`*dynamodb.Client` has it; a host that passes a client of its own adds it). A put sets the counter to 0 in all three. The crash tests of the rqlite and PostgreSQL drivers find the counter after the engine is killed.

### Changed

- The devbox Go is 1.27.4 (was 1.27.3), the release of the `toolchain` line of `go.work` and every `go.mod`, which already named go1.27.4; it fixes GO-2026-6859 in the standard library (`net/http`), which `govulncheck` reported against the devbox Go whenever the go command did not switch toolchains (`GOTOOLCHAIN=local`, or no download). The release build took go1.27.4 from go.dev already; no module changes.

### Fixed

- **The store kit's `version_never_decreases` no longer flakes on an engine that sweeps in the background** (issue [#14](https://github.com/truvity/atoom/issues/14), DynamoDB Local on arm64). No step writes an item already past its expiry: an expiring step gives an expiry 1 to 2 seconds ahead and the case waits it out, so the row is still held when the create over it runs. A run whose only fall is to version 1 at a create over an expired item may still have met a sweep and is made again under a key of its own, three runs at most; a driver that reuses versions without a sweep starts at 1 on every run and fails, and any other fall fails at once. A run of the case now waits 3 to 5 seconds for the two expiries. The one retry on DynamoDB Local stays.
### Upgrade (breaking)

- **Rust: `ItemService` has a new required method `add`** (the store port's counter). An implementation of the trait outside this repository must add it; one that has no counter answers `unimplemented` and declares `counter: false`.
- **`store/dynamodb` needs `dynamodb:UpdateItem`** in the IAM policy of its role, for `Add`.
- **`store/rqlite`'s table gains a `counter` column.** The driver's schema step adds it (`ALTER TABLE … ADD COLUMN counter`, every row 0); a database user without the right to alter the table must have it added by hand first.
- **`atoom.state.v1alpha1.Scope` gains `SCOPE_EITHER = 3`.** Wire-compatible (`buf breaking` passes); a client that switches on the scope should handle the new value.

## 0.12.0 - 2026-11-30

One version for the whole repository: every library is tagged 0.12.0, changed or not.

Libraries that changed since v0.11.0:
- `key`
- `key/pivattest`
- `key/usbccid`
- `key/yubikeypiv`

### Added

- **`key/pivattest`**, a Go module of its own: the check of a YubiKey PIV attestation, as a library with no cgo that builds and tests on every system, so that the card driver and any program that reads an attestation use one check ([record 0026](docs/decisions/0026-one-yubikey-driver-over-direct-usb.md)). `Verifier.Verify(slot, signer)`, `VerifyAt(now, slot, signer)` and `VerifyDER` check that a slot certificate chains to a pinned vendor certificate with the card's attestation certificate (slot f9) as the only possible intermediate, and read what it states: the firmware version, the serial number, the PIN and touch policy, the form factor, the slot from its common name, and the algorithm and key (`Evidence`, with a `Has` flag for each extension, because an absent extension is not an error and the caller decides: a missing or unknown fact is a refusal). A nil error proves the chain and no more. `Evidence.Generated` is true only for a chain of exactly three certificates (the slot certificate, the signer given and an admitted PIV attestation intermediate) with a slot read from the name, and `Evidence.AttestsKey(pub)` says that the evidence attests the key the caller actually uses, which is the first thing a caller checks; the package comment and the README list what a caller must check, in order (the key in use, the slot, the serial against the card's, the firmware floor, the policies, `Generated`, that the signer is this card's own f9 certificate, and that an attestation shows where a key was made, not that it is still in the slot). `Default` is the verifier over the vendor's pinned certificates (a failed build, for example with a clock before their validity, is not kept; a success is): "Yubico Attestation Root 1", two intermediates and the three "Yubico PIV Attestation" intermediates, six in all, each pinned by name and SHA-256 and listed in `docs/pins.md` with the vendor's address, validity and how to check it; the two vendor files are embedded byte for byte and `Default` fails when one is not the pinned one. `NewVerifierFromPEM` builds the same kind of verifier over a root and a bundle of a test PKI. The library gives the answers of the check the card driver made with piv-go (same chain options, same strictness and quirks), with six deliberate differences, each with a test: the caller's certificate is not changed, a nil argument is an error, `VerifyAt` takes the time and refuses the zero time (no entry point reads zero as "now"), the facts are read from the signed bytes (both certificates are read again from their `Raw`; a change to a field has no effect and a certificate with no `Raw` is refused), `Default` builds again after a failed build (the driver's own constructor kept a failed build for the life of the program), and a certificate longer than `MaxCertificateSize` (16 KiB; the vendor's are about 1 KiB) is refused with `ErrTooLarge` before it is parsed, on the one path every entry shares (piv-go has no limit; the files a verifier is built from have none either). A seventh follows from how `Default` is built: the library's verifier is built only when all three pinned PIV attestation intermediates are valid at the machine's clock, where the old check was built when at least one was (from 2024-12-01, the start of the validity of the first two; before that date the old check also built nothing); a machine whose clock stands from 2024-12-01 to before 2025-08-01, the start of the newest, now refuses every card, where the old check still trusted the other two. The refusal is the named error `ErrClock`, with the clock's time and the certificate's validity in its text, and it is not kept: the next call builds again. The older vendor root ("Yubico PIV Root CA Serial 263751", SHA-256 `63ece914e54dd87915f34033c85af4c0696ba1512f8add66ced738331207b546`) is not pinned: by the vendor's page as read on 2026-11-27, every firmware before 5.7.4 is expected to chain to it, so such a card is refused at the chain (in the driver, whose floor is 5.7.0, that is 5.7.0 to 5.7.3), as it is by the driver; that was not measured on a card. It requires no module and is listed in `tools/isolation/shared.txt`. The package `key/pivattest/attesttest` (test support) makes a TEST ONLY PKI and holds a corpus of 224 certificate cases and 23 constructions of a verifier, each with the answer of piv-go's check, replayed by the tests of every platform; it includes a PIV attestation intermediate and the root given as the slot certificate, each with three signers (an unrelated certificate, the card's own f9 certificate and the same certificate again), which verify as a chain of one certificate with `Generated` false. A differential test of the card driver (`key/yubikeypiv/internal/card`, build tag `atoom_card`) runs piv-go's check and the library live, and can record the answers again. The card driver uses the library (see Changed).
- **`key/pivattest/pivtest`**, test support in the module `key/pivattest` (never imported by a program, standard library only, no build constraint, no cgo): a simulated PIV application of a card at the level of command and response APDUs, so that the card driver of [record 0026](docs/decisions/0026-one-yubikey-driver-over-direct-usb.md) can be tested with no card or reader. This is the first part of it. `New(Options)` makes a `Card` with `PowerOn`, `Exchange(apdu) (resp, wait)` and `PowerOff`; it is a deterministic state machine that reads no clock and starts no goroutine. It answers SELECT, GET VERSION, GET SERIAL, VERIFY, CHANGE REFERENCE DATA and GET METADATA of the PIN and the PUK (with the counters, the default flags and the empty VERIFY that reads the counter and spends no try, as measured on two cards), GET DATA of objects that a test seeds with `PutObject` (`CertificateObject` wraps a DER certificate), and GET RESPONSE with `61xx` (`Options.ResponseMode`), over short and extended APDUs (`Options.NoExtendedAPDU`) and command chaining. The card state survives a power cycle and the session state does not. `Log` lists the commands received, with no PIN and no object body; `Forbidden` and `RequireNoForbidden` catch a driver that sends the reset (INS `FB`), the retry-counter setting (`FA`) or the key import (`FE`). Not in this part: the management key, PUT DATA, touch, key generation, signing, attestation, delete, move and RSA. A model is not a card: each rule that was guessed and not measured is marked `assumed: R<n>` in the source and listed in the package comment, and a green run proves a driver against the model, not against a card.
- **`key/usbccid/ccid`**: `Options.Clock` (the new interface `ccid.Clock`, one method `Now`) is the clock the reader measures the budget of an exchange, the drain before the first exchange of a session (`MaxDrainTime`, `DrainReadTimeout`) and the timeout of every transfer with; nil means the real clock (`time.Now`, with its monotonic reading), and the default behaviour is unchanged. The reader only reads the clock and never sleeps. The new package `key/usbccid/usbccidtest` (test support, no program imports it; standard library only, no build constraint) holds a virtual clock, `usbccidtest.Clock` (`NewClock`, `NewDefaultClock`, `Now`, `Advance`, `Set`; safe for use from several goroutines, never reads the machine's clock), so that a test moves time from inside its fake `Port` and holds, with no sleep, the exact timeout of a drain read, a drain with nothing left, and the edge of a budget. No new module and no new dependency.
- **`key/usbccid/usbccidtest`**: a simulated CCID reader at the level of the USB `Port`, so that a whole card driver, from the real `ccid.Reader` up, is tested with no hardware and no sleep. `NewDevice(clock, card, spec)` makes a device on the virtual `Clock`; `Device.Open` gives handles (`*Port`, which implements all six methods of `usbccid.Port`, several handles of one device sharing its claim and its IN pipe). A `Card` (`PowerOn`, `PowerOff`, `Exchange`; `EchoCard` is the trivial one) sits behind it, and `Spec` holds the knobs of the descriptors (two HID interfaces and one CCID interface at extended or short APDU level, a message length, a packet size, made-up ids). The device answers GetSlotStatus, IccPowerOn (a power cycle of the card), IccPowerOff and XfrBlock by the CCID 1.1 specification, with the chaining of extended APDU level in both directions, and a refused message with the failed command status and the error byte; its bulk pipes behave as usbfs does (a transfer ends at a full buffer or a short packet, overflow, the empty packet after a message of whole packets). Time is the virtual clock and nothing else: a read with nothing due moves it by exactly the timeout and fails with `usbccid.ErrTimeout` and `syscall.ETIMEDOUT`, a message due inside the window moves it to the due instant, a card's wait delays its answer. Faults are scripted (`HoldInterface`, `BusyUntil`, `InjectLate`, `FailNext`, `NotQuiet`, `OutCost`), `Log` lists the bulk calls with no payload byte, and a `Device` or a `Port` prints a fixed text that holds no payload. The package is test-only and its non-test source is checked against an allow-list (imports, identifiers, no goroutine, channel or machine clock). No new module and no new dependency.
- `just check-isolation` knows a rule about Go packages: no package and no main of the repository imports a test support package, one whose directory name ends in `test` (`usbccidtest`, `pivtest`) or that sits below such a directory; only `_test.go` files may. Every `.go` file is read for its imports, whatever its build tag, in every directory the rule reads, except a `_test.go` file and a file whose name starts with `.` or `_`. The rule does not read a directory whose name starts with `.` or `_`, `testdata`, `node_modules`, `tools` at the root and `target` at the root, and a file that imports a package below one of them is a problem. A program built from such a directory is outside the rule: nothing imports a program, so the rule has nothing to report. A link is refused, not followed: a link where the rule would have read a Go file or a directory is a problem. The few directories whose name ends in `test` and that are not test support are listed in `tools/isolation/not-test-support.txt` (`key/pivattest`, the check of an attestation); a line there holds for that directory and not for what is below it, and a line that names no directory, or a name that does not end in `test`, is a problem. The rule goes by name: a package whose directory name ends in `test` is taken for test support, so a program must not be named that way, because the rule cannot see one that is, and a helper whose name does not end in `test` (a port's conformance kit) is outside the rule. Rust has no such rule.

### Changed

- **`key/yubikeypiv`**: the driver checks attestations with `key/pivattest` and no longer holds its own copy of the vendor's certificates (`internal/card/certs`) or its own verifier on piv-go; piv-go stays for the transport, key generation and reading certificates. What the driver accepts, refuses and returns is the same as before, apart from the differences below: a small adapter (`fromEvidence`, in a file with no build tag and a test on every platform) keeps the quirks of the old reading (the form factor is dropped; only the PIN policies "never" and "once" are reported, so "always", the biometric ones and an absent policy read as none; an absent extension is its zero value with no error). The strict rules the driver holds above this reading are the next entry. The differences: the texts of the errors for a malformed firmware, serial, policy or form factor extension are the library's wording (the chain error keeps its prefix "error verifying attestation certificate: " and its text); the caller's certificate is no longer changed (piv-go set the Basic Constraints on the card's attestation certificate), and a nil certificate is an error where piv-go panicked; both certificates are read again from their raw bytes; a verifier that failed to build (an embedded file that is not the pinned one, or a clock outside the validity of the pinned certificates) is built again on the next call, where the old one kept the failure until the program ended; a certificate longer than 16 KiB is refused; and the verifier is built only when all three pinned PIV attestation intermediates are valid at the machine's clock, where the old check was built when at least one was, so a machine whose clock stands before 2025-08-01, the start of the newest, now refuses every card, where the old check still trusted the other two. The tests that run the driver over the fake card with the real reading of an attestation no longer need the build tag.
- **`key/yubikeypiv` believes an attestation only when it is one.** This is a change of behaviour on purpose. Until now the driver accepted whatever chained to a trust anchor and was saved only by its other comparisons. It now also requires, on both paths (the adoption of a key at start and when it makes one, and `VerifyAttestation` for a peer's slot), that the library's answer is `Generated`: the chain is exactly the slot certificate, the card's attestation certificate that was given and one of the three vendor PIV attestation intermediates, and the slot is named. It requires that the certificate states the firmware, the serial, the slot and the PIN and touch policy before it compares them, and takes the key from the signed bytes of the certificate (`Evidence.PublicKey`), not from the field of the parsed value the card handed over; a key the card has just made must be the key the attestation certifies (`Evidence.AttestsKey`). What is newly refused: (1) a slot certificate that is not signed by the card's own attestation certificate under one of the three vendor PIV attestation intermediates but still verifies as a chain, for example one signed directly by an intermediate or by the root (on adoption: `origin: the attestation does not show a key generated by a card`; on the peer path: the refusal `attestation`, with the reason in the journal); (2) on the peer path, an attestation that states no serial or no policy (read as serial 0 and the policy "always" before) and one whose certificate names no slot of the card (a name outside 9a, 9c, 9d, 9e and 82 to 95, reported as slot 00 before); on adoption a slot that the name does not give is now refused as `origin` and was refused as `slot` before. A vendor trust anchor (a PIV intermediate or the root) given as the slot certificate was refused before too: the vendor's own roots and intermediates carry none of the vendor's extensions, so the firmware floor refused them on both paths, and on adoption the slot comparison did; the new rule is what refuses it now, whatever it states. An attestation without the firmware was refused on the peer path already, by the floor, and an attestation without a fact is refused on adoption as before, with other words (`firmware`, `serial` or `policy`: `the attestation does not state it`). The journal line of the refusal for an attestation that is not `Generated` gains two fields, `slot_named` and `anchor` (a common name only). The key the driver serves now comes from the signed bytes, so a parsed certificate whose key field differs from its bytes no longer changes the key. A certificate of a peer's request longer than 16 KiB is refused before it is parsed, with the code `invalid argument`, as for bytes that are no certificate (the library refused it after the parse, with `failed precondition`, before). On adoption, a failed attestation check is worded by its cause (before, always as `chain`): `clock: the clock of this machine is outside the validity of the pinned certificates`, `pins: the pinned Yubico certificates of this program are not as its table says`, `certificate: the attestation certificate is missing, too large, does not parse or has a malformed vendor extension`, and `chain: the attestation does not chain to the Yubico root`. The reported values (the version, serial, slot, and the PIN and touch policy names) are unchanged, and the driver accepts nothing that it refused before.
- **`key/pivattest`**: `Default` tells the two causes of a failed build apart. The embedded files are checked against the pin table first. A pinned PIV attestation intermediate that is not valid at the machine's clock (a board that starts with a stale clock), with every embedded certificate the pinned one, is the new error `ErrClock`, with the clock's time and the certificate's validity in its text; it is not kept, and the next call builds again. Anything else, including a changed file that holds an expired PIV-named certificate, stays `ErrPinTable` or `ErrAdmission`. Before, both read like a changed pin table.
- **`key/usbccid/ccid`**: the drain before the first exchange of a session ends only after two reads in a row that time out (a transfer that timed out part-way loses its bytes, so one quiet read window proved too little). A quiet device costs 40 ms, the first exchange needs a budget of two read windows, and no drain read waits longer than what is left of `MaxDrainTime`. Every read asks for a whole number of packets, so two messages queued back to back no longer end in an overflow error.
- **`key/usbccid`**: `Claim` of an interface that the same `Device` holds already returns the new `ErrAlreadyClaimed` without asking the kernel, and the claim stays. A second `ccid.Open` on a Port that a Reader holds is refused with it and leaves the Port alone.
## 0.11.0 - 2026-11-26

One version for the whole repository: every library is tagged 0.11.0, changed or not.

Libraries that changed since v0.10.0:
- `key`
- `key/usbccid`

### Added

- **`key/usbccid`**, a Go module of its own: the USB layer of a card that speaks CCID over direct USB ([record 0026](docs/decisions/0026-one-yubikey-driver-over-direct-usb.md)), the first half of the card driver's transport. `Discover` reads a sysfs USB tree (the directory is a parameter; `DiscoverHost` takes the real one) and lists the devices with a CCID interface, with their ids, bus and device number, usbfs node path, physical port path, and the interface number and endpoints of the CCID interface, filtered by vendor id and port path; it opens nothing. `Open` opens one usbfs node and returns a `Device`, a `Port`: a plain exclusive claim of one interface (`ErrBusy` when another process holds it, no retry), bulk transfers each with a timeout (none can be cancelled once started), release on `Close` (safe twice), and a latched `ErrGone` when the device is unplugged or re-enumerated (the handle never reconnects). It detaches no kernel driver and resets no device. `Open` opens only a character device of the USB major number; `Claim` takes only a CCID interface that the device's descriptors hold and a bulk call goes only to a bulk endpoint of a claimed interface, so the card's other interfaces are never claimed; `Candidate.Open` checks that the device is the one found. Linux (amd64, arm64); on any other system it builds and every entry point returns `ErrNotSupported`. It requires `golang.org/x/sys` and no atoom module, and is listed in `tools/isolation/shared.txt`. The CCID reader on top of it is the package `key/usbccid/ccid`, the next entry.

- **`key/usbccid/ccid`**, a package of the module `key/usbccid` (no new module and no new dependency): the CCID reader of the card transport ([record 0026](docs/decisions/0026-one-yubikey-driver-over-direct-usb.md)), the second half. `ccid.Open` takes a `usbccid.Port`, reads its descriptors, claims the one CCID interface and sends nothing; `SlotStatus`, `PowerOn` (returns the answer to reset), `PowerOff` and `Transmit` then move one command APDU to the card and its response APDU back, each call with the total budget of the exchange (at most `MaxBudget`, 90 s; time-extension messages of a card that waits for a person count against it; no context is taken because a blocking transfer cannot be cancelled). It accepts only the simple case and refuses the rest by name: exactly one slot, short APDU or extended APDU exchange level (character and TPDU level are refused), automatic parameter configuration, a declared voltage, bulk packet sizes of 8, 16, 32, 64, 512 or 1024, a class descriptor of the 54-byte form that agrees with the interface. A timeout, a failed or short transfer, a protocol error, a budget that runs out after the call's first Port call and a stall, a gone device or a closed port of the `Port` mark the session lost (`ErrSessionLost` wraps the cause, so `errors.Is` still finds `usbccid.ErrTimeout`, `ErrStalled`, `ErrGone` or `ErrClosed`); every later call returns that error without touching the port, and the caller closes and opens again; a budget spent before the call's first Port call only refuses the call (`ErrBudgetExhausted`) and keeps the session. It never sends an abort, never resynchronises, never retries and uses no control transfer. A long command is sent in blocks and a chained response is collected, in order (extended APDU level; at short APDU level no chain is taken, and the answer to reset is one whole block); an empty packet after a message of whole packets is consumed; at most `MaxStaleAnswers` (3) answers of another sequence number are skipped. Limits, each a named constant that its refusal names: `MaxShortCommandAPDU`, `MaxCommandAPDU`, `MaxResponseAPDU`, `MaxStaleAnswers`, `MaxATR`, `MaxBudget`, `MinMessageLength`, `MaxMessageLength`. A card-level failure that the reader reports (a mute card, a parity or protocol error, no card, an unsupported command) is a `*CommandError` with the status bytes, matching a named error with `errors.Is`, and no error text holds a byte of an APDU. The buffers that held a command or a response are cleared before each call returns. It has no build constraint, builds on every system and is tested against a fake `Port` only. The sequence numbers come from one counter of the process, seeded at random, and the first exchange of a session drains the IN pipe (it only reads; at most `MaxDrainReads` reads and `MaxDrainTime`) so that a late answer of an earlier session is not taken for an answer of the new one. A response shorter than two bytes, a successful answer whose card status says the card is not active, and a panic of the port are handled as protocol errors or lost sessions. Whether a power cycle ends a verified PIN state on a given card is not known from this layer and is to be measured on a real card.

## 0.10.0 - 2026-11-26

One version for the whole repository: every library is tagged 0.10.0, changed or not.

Libraries that changed since v0.9.0:
- `blob/s3`
- `key`
- `key/awskms`
- `key/software`
- `key/yubikeypiv`
- `socket`
- `source/appconfig`
- `source/file`
- `store/dynamodb`
- `transport/nats`
- `transport/sqs`

### Added

- **`key/signer`**, in the module `key`: a `crypto.Signer` over a client of the key port, for code that takes a `crypto.Signer` and a key that stays in the store. It signs a digest for `ES256`, `ES384` and `RS256` and checks each answer against the key it read at the start ([the key port](key/docs/key-port.md#a-cryptosigner)).
- **`Options.Logger` on the Go driver libraries `blob/s3`, `key/awskms`, `key/software`, `key/yubikeypiv`, `source/appconfig`, `source/file`, `store/dynamodb`, `transport/nats` and `transport/sqs`.** Every line a driver writes goes to the `*slog.Logger` of the host that links it in its own process, so the host decides where the lines go. `nil` is `slog.Default()`, read at each line: nothing changes for a host that sets none. The messages, levels and attributes are the same, and the thin mains are unchanged (no flag, the same output). The guard of the module `socket` still writes its "call refused" line to the default logger when a host serves a real socket with `socket.Serve` (`socket/guard.go`); a logger for the socket may follow.

## 0.9.0 - 2026-11-26

One version for the whole repository: every library is tagged 0.9.0, changed or not.

Libraries that changed since v0.8.0:
- `blob`
- `blob/conformance`
- `blob/fs`
- `blob/fsdir`
- `blob/fsreadonly`
- `blob/s3`
- `index`
- `index/conformance`
- `index/sqlite`
- `transport`
- `transport/conformance`
- `transport/nats`
- `transport/spool`
- `transport/sqs`

**Breaking** in the contracts of the blob, transport and index ports (step B12, [record 0025](docs/decisions/0025-generic-blob-transport-and-index.md)): the three ports lose audit's vocabulary, and the host declares what was fixed.

- **`transport`, `transport/spool`, `transport/nats`, `transport/sqs`, `transport/conformance`: a message is an id and an opaque payload.** `AuditMessage{uid, record, usage}` is `Message{id, payload}`. The field numbers 1 and 2 are kept and 3 (`usage`) is reserved, so the bytes a spool's segments, a JetStream stream or an SQS queue hold read the same: no drain at the upgrade. The refusals of an empty id or payload name `message.id` and `message.payload`. The deduplication of `nats` (`Nats-Msg-Id`) and of `sqs` (SHA-256) is of the id. `Delivery.emitter` keeps its name. The kit's case is `a_redelivered_or_repeated_message_is_one_message`. A consumer that carried a usage part packs it into its payload (truvity/audit decides the form). In Go: `transportv1alpha1.Message`, `GetId`, `GetPayload`; in Rust: `Message { id, payload }`.
- **`blob/fsdir`, `blob/fs`, `blob/fsreadonly`, `blob/conformance`: the host declares its pointers.** `POINTERS` (the fixed `checkpoint` and `writer-state`) is gone. `Fs::with_pointers(names)` declares the last segments that `put` may overwrite (at most `MAX_POINTERS`, each one path segment); with none declared every object is written once and every `put` is `permission_denied` / `rule`. `blob-fs serve` and `check` take `--pointer NAME` (repeatable). The wire does not change. The kit declares its own pointer names, `kit-head` and `kit-state` (`POINTERS` in `atoom-blob-conformance`, `blob-conformance --print-pointers`), and the driver under its write suite is started with them. **A host passes the names it used** (sluis and audit: `--pointer checkpoint --pointer writer-state`).
- **`index`, `index/sqlite`, `index/conformance`: the index is generic, in a new package `atoom.index.v1alpha2`; `v1alpha1` is removed**, so an old indexer or reader fails at the route rather than being misread. A log is a scope, a declared kind and an id (`LogRef.scope` was `project`). A row has the fixed columns any log has (`tenant`, `hash`, `seq`, `time_ms`, `entry_id`, `entry`) and `columns`, a map of declared columns to a text or int `Value`; `recorded_ms`, the boundary, the action, the class, the status, the actor, the trace and the product are no longer fields. A search keeps its grant (partitions and tenants), `entry_id`, the time range and `q`, and its exact filters are `matches` over declared filter columns. **The host declares** the kinds that have an index and each column (name, `COLUMN_TYPE_TEXT` or `COLUMN_TYPE_INT`, `words`, `filter`, `required`) when it starts the driver: `atoom.index.v1alpha2.Declaration`, as JSON to `index-sqlite serve --declaration FILE` (and `check`), checked by `atoom_index::declaration::Schema` in Rust and `index.ParseDeclaration` / `CheckDeclaration` in Go over the same vectors. New refusals: `rows.columns`, `rows.entry`, `matches.column`, `matches.value`. **The sqlite file is rebuilt**: one of 0.8.0 (schema version 1) or of another declaration is refused at the start. The kit declares its own kinds and columns (`DECLARATION`, `index-conformance --print-declaration`) and has a twelfth case, `the_declared_columns_are_held`. `buf.yaml` lists the removed `v1alpha1` file under `breaking.ignore` until 0.9.0 is released.
- **`just check-vocabulary`** (in `just check` and CI): the proto files of the blob, transport and index ports name no product, so that the principle of record 0021 stays tested; no source names `AuditMessage`.

### Added

- **`blob/s3`, the Amazon S3 driver of the blob port** (step B12, the owner's decision, [record 0025](docs/decisions/0025-generic-blob-transport-and-index.md)). A Go module that a host links in process (audit's writer on Lambda or Kubernetes, with no sidecar), and a thin main `cmd/s3` released as `atoom-blob-s3` in every form. The bucket, a key prefix and the pointer names are the host's (`--bucket`, `--prefix`, `--pointer`, `--path-style` for an S3-compatible server). `Create` is a `PutObject` with `If-None-Match: *`; a `Put` of a declared pointer is a compare-and-swap, a `GetObject` and a `PutObject` with `If-Match` on the ETag it read; the port's tag is the SHA-384 of the bytes, computed by the driver. It passes the blob kit through its socket over an in-process fake of S3 run as a process (`just conformance`, on every platform), and its tests run through the real AWS SDK client against the same fake; `ATOOM_S3_ENDPOINT` runs both against an S3-compatible server. MinIO's images, which implement both conditional writes, are no longer served from Docker Hub, so CI uses the fake.

## 0.8.0 - 2026-11-25

One version for the whole repository: every library is tagged 0.8.0, changed or not.

Libraries that changed since v0.7.0:
- `blocks/token`
- `source`
- `source/appconfig`
- `source/conformance`
- `transport`
- `transport/conformance`
- `transport/nats`
- `transport/sqs`

### Added

- **`source/appconfig`, the AWS AppConfig driver of the source port** (step B9, session's first part, [record 0023](docs/decisions/0023-session-to-done-first.md)). A Go module that a Lambda function or a Go service links in process, and a thin main `cmd/appconfig` (`serve`, `check`, `version`) released as `atoom-source-appconfig` in every form (tarballs for Linux and macOS, `.deb`, `.rpm`, image). A document is a configuration profile of one application and environment that the host names; `Capabilities` is `POLL`, every read says in `poll_after` when the driver will next ask AppConfig, and no read between two polls calls AppConfig; the label is the SHA-384 of the bytes, as for the file driver. It passes the source kit through its socket over a fake of the AppConfig data plane (`just conformance`), and its tests run through the real AWS SDK client against the same fake. Chosen before `source/ssm` for the size of a signed document (an SSM parameter holds 8 KB at most) and AppConfig's refresh ([its page](source/appconfig/docs/appconfig.md#why-appconfig-first-and-ssm-after)).

- **`transport/nats`, the NATS JetStream driver of the transport port** (step B9, moved from B15 by the owner's decision for session's first site, [record 0023](docs/decisions/0023-session-to-done-first.md)). A Go module that a host links in process, and a thin main `cmd/nats` released as `atoom-transport-nats` in every form. Emit publishes with `Nats-Msg-Id` set to the uid (JetStream drops a retry), the delivery id is the stream sequence, the driver holds what it delivered until it is acknowledged, an ack waits for JetStream. The connection and its credentials are the host's (`--creds`, `--token-file`, `--tls-ca` in the thin main). Its tests and the transport kit run against a real NATS server with JetStream, embedded.
- **`transport/sqs`, the Amazon SQS driver of the transport port** (step B9: audit on Lambda, session's step 5). A Go module that a Lambda function links in process (no spool sidecar, no extension), and a thin main `cmd/sqs` released as `atoom-transport-sqs`. One FIFO queue and one message group keep the order; the deduplication id is the SHA-256 of the uid, so a retry within five minutes is one message; the driver holds what it delivered until it is acknowledged and deletes by the latest receipt handle; a FIFO group gives it a window of one receive. It passes the transport kit against ElasticMQ (in a container, `just conformance`, required on Linux in CI); its other tests run over an in-process fake of a FIFO queue.
- **The transport kit: `a_redelivered_or_repeated_message_is_one_record`**. A message with usage records emitted twice under one uid and taken again after its consumer went away comes at least twice, always with the bytes emitted, and is one record for a writer that keeps one record for each uid. The kit's own test has three drivers that fail it. `emit_then_receive_in_order` now acknowledges each batch as it comes and `unacknowledged_messages_come_again` emits before it opens the stream, so that a driver with a window (SQS FIFO) passes; the spool passes as before. The transport port says both rules.
- **`blocks/token`: the rotation ring (step B8b, [record 0024](docs/decisions/0024-the-rotation-ring-of-the-token-block.md)).** A purpose may have a ring (`Purpose.Ring`): its keys live in one item of the store port (`Options.Items`, `Options.RingPrefix`, `token-ring/` by default), written with the version guard and read linearizable at every call that needs it. A ring holds its keys in slots (`Ring.Slots`, seal signing purposes; `Ring.Current` signs), each key moving through `pre_published`, `active`, `retiring` and `dropped` (a tombstone), or `revoked` at any time; a node moves only its own keys (`Options.Node`). The host gives `Lead`, `Retain` and the figures they are held to (`CacheMaxAge`, `TokenLifetime`; no defaults), and the switches `Bootstrap`, `Overlap`, `AtOnce` (a restart rotation that keeps the previous key published) and `Confirm` (activation after `ConfirmPublished`). New calls `Ring`, `Reconcile`, `Revoke` and `ConfirmPublished`; `KeySetRequest.key_chains`; `PublishedKey.state` and `node`; `PurposeInfo.ring`; the refusals `unavailable/not_active`, `unavailable/ring` and `invalid_argument/time`; the fact `token.ring`. A purpose without a ring and a host that gives no store work as before. The Rust crate `atoom-blocks-token` carries the new messages and calls. The thin main takes `"ring"` in its declaration file, `--store-socket` also with `--seal-socket`, `--node` and `--ring-prefix`. The kit declares the ring purpose `kit-token-ring` with three new cases, and needs a fresh ring (the hosted command keeps its rings under a prefix of its run).

### Changed

- **The plan's order: session to done first** ([record 0023](docs/decisions/0023-session-to-done-first.md), owner direction, superseding the order of record 0022): B9 with session's parts first (`source/appconfig`, the owner's decision; then `transport/nats`, moved from B15 by the owner's decision for session's first site; then `transport/sqs`; both transports with the kit's redelivery case), then B8b, B6, B12, B7, B10, B11 and B15. An in-process Go driver needs no Lambda zip, so session's step 5 needs no packaging from atoom.

### Fixed

- **`transport/conformance`: a driver that lets go of a dropped consumer a moment late no longer fails the kit.** The kit opened the next `Receive` right after dropping a stream and tried again on `already_exists` only when the call itself was refused; a Connect server stream is answered before its handler runs, so the driver's refusal (the spool's `taken`, while it had not yet seen the dropped stream end) came as the first message of the stream and failed `unacknowledged_messages_come_again` and `acknowledged_messages_do_not_come_again` (seen on macOS CI). A refusal with `already_exists` before any delivery now opens the stream again for the same ten seconds, and the silent window of `acknowledged_messages_do_not_come_again` counts from the stream that was served. `a_second_consumer_is_refused` now takes a message on the first stream before it asks for the second, so that the refusal it sees is for that stream. The kit's own test has a driver that lets go late. The transport port says that the release is asynchronous and where the refusal comes; the contract does not change.

## 0.7.0 - 2026-11-25

One version for the whole repository: every library is tagged 0.7.0, changed or not.

Libraries that changed since v0.6.0:
- `blocks/seal`
- `common`
- `key`
- `key/conformance`
- `key/pinrelease`
- `key/slotplan`
- `key/software`
- `key/yubikeypiv`
- `socket`
- `store/rqlite`
- `transport`

**Breaking** in the Go API of `key/software` and `key/yubikeypiv` and in the command lines of their thin mains ([record 0021](docs/decisions/0021-drivers-know-no-deployment-shapes.md), proposed): drivers know nothing of the installation they run in, and hosts decide. The wire and the contracts do not change.

- **`key/software`**: the environments are gone. Removed: `Development`, `Staging`, `Production`, `Floor`, `RefusedInProduction`, `ErrProduction`, `ErrEnvironment`, `Options.Environment`, `Options.RefuseProduction` and the warning at the start in staging; the driver opens its key files and nothing more. `software serve` no longer takes `--environment` or `--refuse-production` (passing them is a usage error). A host that must not use file keys in some installation does not mount the driver there.
- **`key/yubikeypiv`**: `Options.Environment`, `Development`, `Staging`, `Production`, `Floor` and `ErrEnvironment` are gone. The new `Options.AllowFactoryDefaults` (default false) is the old `development` behaviour behind a neutral name: with it, `Ensure` makes an absent key with the management key (the factory default when `ManagementKey` is nil) and a serial of 0 takes the only card; without it, an absent key is refused as absent and the serial is required (`ErrSerial`). `yubikeypiv serve` and `check` take `--allow-factory-defaults` in place of `--environment` (which is now a usage error); a missing serial without it is refused before a socket or a card is opened.
- **`store/rqlite`**: the refusal of another schema version no longer names the first host's recipes; it says the driver migrates no data and the host recreates the store's data.
- **`common/call` and `socket`: the correlation header is `Atoom-Correlation-Id`** (step B14, folded into this release). A client sends the new name only; for the 0.7.x releases a server reads it first and the old `Sluis-Correlation-Id` after it (`call.HeaderCorrelationLegacy`, `call::HEADER_CORRELATION_LEGACY`, deprecated). The old name is removed in the release after. A host that reads the header itself reads the new name.
- **`key/pinrelease` and `key/yubikeypiv`: the PIN release domains are the host's.** `pinrelease.RequestDomain` and `AnswerDomain` (the fixed `sluis-pin-release-v1` and `sluis-pin-release-answer-v1`) are gone; `pinrelease.Domains{Request, Answer}` carries them, and `RequestText`, `ParseRequest`, `AnswerText`, `ParseAnswer`, `Seal` and `Open` are its methods. The zero value is the neutral pair `atoom-pin-release-v1` / `atoom-pin-release-answer-v1` (`DefaultRequestDomain`, `DefaultAnswerDomain`); two equal strings are refused (`ErrDomains`). The card driver takes `Options.PinReleaseDomains`. **A host with cards in the field passes the pair they were made with** (sluis: its two strings above), so its texts are the same bytes as before.
- **`key/slotplan`, `key/purpose`, `key/yubikeypiv`: no slot is taken from a reference map.** `slotplan.Default` is renamed `slotplan.Reference`, and `Resolve` and `Check` no longer fall back to it: a card-key purpose that names no slot is refused. `slotplan.WithReference(list)` fills the slots of the reference names in, for a host whose plans let a purpose take its reference slot. `purpose.Reference()` now carries the slot of each purpose. The card driver requires a slot on every declaration but `pin-release` (its own `87`). A host that passed declarations without slots names them, or takes `purpose.Reference()`; one that gives the seal block's `KeyPurposes` to a card driver sets the wrapping purpose's slot.
- **`key/yubikeypiv` examples:** the example units are a neutral, hardened set for atoom's own thin main (`atoom-key-yubikeypiv.service`, `.sysusers`, the `pcscd.socket` drop-in, the polkit rule), in place of a copy of the first host's units.
- `just card-bench`, the conformance scripts and the documentation follow.

## 0.6.0 - 2026-11-25

One version for the whole repository: every library is tagged 0.6.0, changed or not.

Libraries that changed since v0.5.0:
- `blocks/seal`
- `blocks/token`
- `key`

New library, and an addition to `key`, with no change to a contract ([record 0020](docs/decisions/0020-the-token-block-is-stateless.md)):

- **The `token` block** (B8a), the Go module `github.com/truvity/atoom/blocks/token` and its contract `atoom.token.v1alpha1.TokenService`:
  - `Sign` makes a compact JWS of a host's claims by a purpose's key, through the `seal` block's `Sign`. The header is exactly `alg`, `kid` and `typ`; the payload is the claims' own bytes, after a check that they are one strict JSON object. The block verifies the signature before it answers.
  - `KeySet` answers the JWK Set of the purposes' current keys and of the public keys the host hands in, with their `x5c`.
  - `Verify` checks a token against the same keys.
  - A purpose declares its types and its kid rule: the key port's `key_id` (the default) or the RFC 7638 thumbprint.
  - The block is stateless: the rotation ring is step B8b.
- **Rust stubs** in the crate `atoom-blocks-token`, beside the Go module.
- **The thin main `cmd/token`** serves the block on a UNIX socket, over a seal block on another socket or one it hosts over a key driver and a store driver. It is released as a block, a second kind of release row beside the drivers: row `block-token`, executable, package, tarball and image all `atoom-block-token` (`ghcr.io/truvity/atoom-block-token`).
- **The release tooling knows blocks** (`atoom-block-<name>`): the release table, `release-check-table` (a block's id is `block-<name>`), the packages, the smoke, the evidence of the candidate (its `blocks` beside its `drivers`) and its mutants, with tests in `release-candidate-test`.
- **The kit** (package `conformance`, command `token-conformance`, `just conformance-token`) runs over `key/software` and `store/memory`, in the kit's process and behind the thin main.
- **`key/route`**, in the module `key`: a client of the key port that sends each call to the driver of its purpose, so that a host with a driver per purpose (a file and AWS KMS) gives the seal block one client.

## 0.5.0 - 2026-11-24

One version for the whole repository: every library is tagged 0.5.0, changed or not.

Libraries that changed since v0.4.0:
- `policy`
- `socket`

New library, no change to a contract ([record 0019](docs/decisions/0019-the-policy-bundle-and-its-loader.md)):

- **The Cedar loader `policy`** (B5), a Go module (`github.com/truvity/atoom/policy`, over `cedar-go` v1.9.3) and a Rust crate (`atoom-policy`, over `cedar-policy` 4.14.1) with one behaviour: a signed policy bundle read through the source port, verified before it is parsed, validated against its schema in strict mode, swapped in atomically, the last good set kept on a failed reload, a cold start refused without a valid set, refreshed by watch or poll with a minimum interval, and decisions with no I/O that carry the SHA-384 digest of their set.
- **The signed bundle** is sluis's signed-config document (JWS in the general JSON serialisation, ES384, protected header `alg`, `kid`, `seq`, `kind`, pinned keys and co-signers, a growing `seq`) with the kind `PolicyBundle` and a JSON payload of the schema, the policies and templates by id, and the links.
- **The decision test set** in `policy/testdata/`: sluis's signed-document vectors, about fifty bundle cases and thirty-five decision cases, run by both libraries in CI. The known gaps of `cedar-go` are listed in it: no templates, and a policy that no request can satisfy fails validation where `cedar-policy` warns.
- `just check-isolation` knows a fifth kind of library, a library around an engine (`policy`): it may require `common`, the ports and the shared libraries, and nothing in the repository requires it.
- `.cargo/audit.toml` lets through RUSTSEC-2026-0543 (`chrono` unmaintained, through `cedar-policy-core`), as sluis does, until 2026-12-18.

**Breaking in the Rust API of `socket`**: `atoom_socket::ResponseBody` is now an opaque struct (its two public variants are gone; nothing in the repository matched on them), and it is `Send + Sync + 'static` through a socket and in process. A response stream can now be held in a struct that a spawned task borrows across an await; before, `connectrpc`'s in-process body made every `ServerStream<ResponseBody, _>` `Send` only. The in-process body is wrapped in `sync_wrapper::SyncWrapper` (no lock, no `unsafe`; the crate was already in the tree through `connectrpc` and `tower`). Go and the wire do not change.

## 0.4.0 - 2026-11-22

One version for the whole repository: every library is tagged 0.4.0, changed or not.

Libraries that changed since v0.3.0:
- `blocks/seal`
- `common`
- `socket`
- `store`
- `store/conformance`
- `store/dynamodb`
- `store/memory`
- `store/rqlite`

**Breaking in the Rust API of `socket`** (a new `Allow` variant; new `ServerConfig` fields, one of them private, so build it with `ServerConfig::new` and its `with_*` methods); the Go API only grows; the wire does not change ([record 0018](docs/decisions/0018-a-hosts-rule-on-the-socket-guard.md)).

Blocks and store:
- **The seal block** (`blocks/seal`, Go), moved from sluis key@ (B4): Seal, Open, Mac, Sign, PublicKey, Rotate, Erase, Rewrap. A generation counts its seals in reservations and stops at its limit; a generation can be marked compromised (B-2 A). This instance opens its own wrap when the listing finds it.
- **Capabilities declares the durability of a store driver** (B3): `STRICT` or `LOSSY`; the memory store declares `LOSSY` ([record 0017](docs/decisions/0017-the-memory-store-is-lossy.md)).

Socket:
- **The socket guard runs a host's own rule**: Rust `Allow::check(|peer, procedure| ...)`, Go `socket.AllowFunc(...)`. It is asked for every call with the whole peer and the procedure before the message is decoded, and a refusal carries the reason the rule names.
- **A host's interceptors on a Rust server**: `ServerConfig::with_interceptor`, run after the guard for the admitted calls only, before the message is decoded (for example to put the caller's name in the extensions), as `InProcessConfig::with_interceptor` in process.
- **The guard tells the host of every refusal**: Rust `ServerConfig::on_refused` (`with_on_refused`), Go `Config.OnRefused`, with the reason, the peer and the procedure.
- **Go default deadline**: `socket.Config.DefaultDeadline` for a call that carries none (0, no default, unless set), and the interceptor `call.DefaultDeadline(d)` in `common/call` for clients and handlers.
- **The restart back-off**: `atoom_socket::restart` and `github.com/truvity/atoom/socket/restart`, the sleep of a program under systemd before an exit with a failure, by the count of failures in a row in a file the unit names.

## 0.3.0 - 2026-11-22

One version for the whole repository: every library is tagged 0.3.0, changed or not.

**Breaking in the Go API and the command lines; compatible on the wire** (`buf breaking` against v0.2.0 passes). A consumer of the key drivers declares its purposes when it moves to 0.3.0; sluis passes `purpose.Reference()`, which keeps its eleven purposes unchanged.

- **The key port takes any purpose its host declares** (B13, [record 0016](docs/decisions/0016-the-key-port-signs-digests.md)). A declaration is a name, an algorithm (ES256, ES384, RS256 or ECDH-P384) and the operations it allows. A driver serves the declared purposes and refuses any other; the closed purpose lists are gone from the contract, the three drivers and the kit. `CapabilitiesResponse` lists the declared purposes. All three drivers support all four algorithms; the card maps a purpose to a free slot and refuses an impossible declaration before it touches the card.
- **`key_id` in `SignResponse` and `PublicKeyResponse`**: the same id for the same key, ending with the SHA-256 of the key's SPKI (`<slot>:` in front on the card, `<key ARN>#` on AWS KMS). Use it as the JWS `kid`.
- **Signatures stay in DER** for ECDSA and the PKCS#1 v1.5 octet string for RS256; the port signs digests only and refuses a digest of the wrong length. Envelope formats belong to the blocks that build them; `key/signature` converts DER to and from the raw `r||s` of JWS.
- **The software driver signs ECDSA with RFC 6979 nonces.** KMS and the card do not, so tests verify signatures and never compare their bytes.
- **In-process ConnectRPC in Rust** (B1): `atoom_socket::in_process(router)` and `in_process_with`, a client over the server's router with no socket.
- **The Go `source/file` library** (B2), for Go hosts that read a file source in-process.
- Documentation: the clean rewrite of the records and pages, and records 0008 to 0016 (the blocks layer, Cedar as a library, store durability, what moves from sluis, versioning and consumption, the key port).
- Fix: the candidate scope check read the changelog through a pipe that could exit 141.

Libraries that changed since v0.2.0:
- `blob`
- `blob/conformance`
- `blob/fs`
- `blob/fsdir`
- `blob/fsreadonly`
- `common`
- `destination`
- `destination/conformance`
- `destination/dir`
- `index`
- `index/conformance`
- `index/sqlite`
- `key`
- `key/awskms`
- `key/conformance`
- `key/pinrelease`
- `key/slotplan`
- `key/software`
- `key/yubikeypiv`
- `socket`
- `source`
- `source/conformance`
- `source/credential`
- `source/file`
- `store`
- `store/conformance`
- `store/dynamodb`
- `store/memory`
- `store/rqlite`
- `transport`
- `transport/conformance`
- `transport/spool`

## 0.2.0 - 2026-11-20 (second candidate, after #27)

One version for the whole repository: every library is tagged 0.2.0, changed or not. This release adds the packages and the container images that 0.1.0 left for it, the call context of every port client, the destination client in its port crate, the card bench, and a dependency security fix.

G2: every driver is released as a tarball, a `.deb` and an `.rpm` package and an OCI image (owner decisions; no Helm charts). This is the first release with them (0.1.0 has libraries and programs only); G2 changes no library or contract. The reference is [packages, images and tarballs](docs/packages.md), the flow is [releasing](docs/release.md).

- Thirteen drivers, from the table `tools/release/drivers.tsv`: `key/software`, `key/yubikeypiv`, `key/awskms`, `store/dynamodb`, `store/rqlite`, `store/memory`, `source/file`, `source/credential`, `blob/fs`, `blob/fsreadonly`, `transport/spool`, `index/sqlite`, `destination/dir`. One name for each, `<port>-<driver>`: the executable `/usr/bin/atoom-<id>`, the package `atoom-driver-<id>`, the image `ghcr.io/truvity/atoom-<id>:<version>`, the tarball `atoom-<id>_<version>_<os>_<arch>.tar.gz`.
- Packages for linux/amd64 and linux/arm64, made with nfpm: the executable, the README, the socket guard page and the licence, and no unit, user, state or script (how a driver runs is the consumer's). Only the card driver has dependencies (`pcscd`, `libpcsclite1`, `libc6 >= 2.34`; the CCID driver recommended); it is built natively on a runner of each architecture in an Ubuntu 22.04 userland and checked for no `GLIBC` symbol newer than 2.34. The others are static (Go with CGO off, Rust through cargo-zigbuild to musl, `cargo auditable`).
- Images: multi-architecture manifests on distroless bases pinned by digest, non-root (65532), the socket path and every setting a flag, OCI labels, a BuildKit provenance attestation. Tarballs for darwin for the pure-Go drivers.
- `SHA256SUMS` and a `.sha256` beside every tarball and package, an SPDX SBOM for every tarball and every image, a GitHub provenance attestation of `SHA256SUMS`, and `release-images.txt` with the digest of every image.
- The release machinery as in sluis: `candidate.yaml` builds everything once with no write permission, installs every package on Ubuntu 24.04, Rocky Linux 10 and Amazon Linux 2023 and runs every executable and image on both architectures, writes the evidence by digest and shows that its gate bites; the tag run (`release.yaml`) holds every file to the evidence and to the table, pushes the images, checks them pullable with no credential, creates the GitHub release as a draft, makes it public and checks that it is immutable. The candidate is rehearsed on every pull request that can affect it.
- `just release-packages`, `release-smoke`, `release-images-rehearsal` (on one machine, with docker), `release-check-table` and `release-candidate-test`; the pinned tools `zig`, `cargo-zigbuild`, `cargo-auditable`, `syft` and `nfpm` join the devbox.
- Every Go thin main answers `--version` as well as `version` (`key/software`, `key/yubikeypiv`, `key/awskms`, `store/dynamodb`), as the Rust mains and the socket guard page already said.

The call context: every client of a port sends the deadline and the correlation id of the call it is part of, and every thin main reads both and hands them down (owner decision of 2026-11-19, so that a consumer need not keep a client of its own). Changed libraries: `socket`, `common`, `key/conformance`, and a test per port (`blob`, `destination`, `index`, `source`, `store`, `transport`); the contracts do not change.

- `socket` (Rust, `atoom_socket::call`): `Call` (a correlation id and a deadline), `call::scope` to state them for code that is not a handler, `call::current`, `call::correlation`, `call::correlation_of(ctx.extensions())` and the header `HEADER_CORRELATION`. `serve` reads the deadline and the id of every call and keeps them around the handler, also with `Allow::Any`, and a client of `dial` sends them on every call made there: the id as `Sluis-Correlation-Id` (1 to 64 characters of `A-Za-z0-9_-`, anything else dropped) and what is left of the deadline as `Connect-Timeout-Ms`, never later than a timeout the call names itself. The feature `testing` adds `testing::Recorder`, a server that records what each call carried. Before this the transport sent neither, so a consumer that wanted them wrote its own client.
- `common/call` (Go): `WithCorrelationID`, `CorrelationID`, `ValidCorrelationID`, `ClientOptions` (the options of a generated client that put the id of the context on every call, unary and streaming), `Inherit` (the handler wrapper that reads the id) and `call/calltest` (a recording server). `socket.Serve` wraps every handler with `Inherit`. The deadline needs nothing: Connect sends the deadline of a context as `Connect-Timeout-Ms` and a handler holds it as its own.
- `key/conformance`: the client of `Dial` and `DialHTTP1` carries the id and the deadline of the context of a call.
- Every port: a test that calls every method of the port's client, unary and streaming, and checks that the id and the timeout arrive, and that a call outside any scope carries neither (Rust `<port>/conformance/tests/call.rs`, Go `<port>/call_test.go`); the Go modules `blob`, `destination`, `index`, `source` and `transport` now require `common` for it.
- Documentation: [the call context](docs/call-context.md), and a section in each port's page.
- `destination`: the client moved out of the conformance kit into the port crate (owner decision C2 A): `atoom_destination::client::Client` (the `Destination` over the generated client) and `client::error_of`, so that a consumer such as exporter@ takes the client without the kit's `clap`, `aws-lc-rs` and `atoom-socket[cli]`. It is generic over the transport: `Client::new(dial.transport(), dial.config())` over `atoom_socket::dial` where the kit's `rpc::Client::new(&dial)` took the dial. The kit re-exports it as `rpc::Client`. The port crate now requires `atoom-common`. No other port has a hand-written client: the others are the generated ones, which already live in their port crates.
- `key/yubikeypiv`: the card bench. `just card-bench READER="<reader>" SERIAL=<serial>` runs the driver against a real YubiKey in factory state (by hand; it
  refuses without both arguments and in CI): `check`, the negative checks, `serve` with an unlock by the factory PIN and the key conformance kit, the
  cases of the reader choice (several readers, a serial alone, a busy reader) and a final `check --environment staging`. The helper `internal/bench` (unlock and status over
  the admin socket, hold a reader) is built with `atoom_card`; `docs/bench.md` has the safety rules and what the run writes to the card.

### Security

- `key/yubikeypiv`: `golang.org/x/crypto` v0.50.0 to v0.59.0 (and `golang.org/x/sys` v0.43.0 to v0.50.0, which it needs). It is an indirect requirement, reached only through `github.com/go-piv/piv-go/v2` (package `cryptobyte`); the advisories fixed in v0.52.0 (13 Dependabot alerts, among them GHSA-5cgq-3rg8-m6cv, GHSA-89gr-r52h-f8rx, GHSA-f5wc-c3c7-36mc, GHSA-jppx-rxg9-jmrx, GHSA-rm3j-f69w-wqmq, GHSA-vgwf-h737-ff37 and GHSA-x527-x647-q7gg) are in `ssh`, `ssh/agent` and related packages that no atoom module imports, so `govulncheck` reported nothing before and reports nothing now. No other Go module requires `golang.org/x/crypto`.

Libraries that changed since v0.1.0: `blob`, `blob/conformance`, `common`, `destination`, `destination/conformance`, `destination/dir`, `index`, `index/conformance`, `key`, `key/awskms`, `key/conformance`, `key/software`, `key/yubikeypiv`, `socket`, `source`, `source/conformance`, `store`, `store/conformance`, `store/dynamodb`, `transport`, `transport/conformance`.

## 0.1.0 - 2026-11-19

The first release. One version for the whole repository: every library is tagged 0.1.0. This release carries the libraries and the programs
(the thin mains, each serving one driver on a UNIX socket); the packages and the container images follow in 0.2.0.

Ports, each a Protobuf contract with ConnectRPC stubs in Go and Rust, its documentation and a conformance kit:

- `key`: sign, public key, ECDH and attestation, with the PIN release flow and the slot plan (`key/slotplan`, `key/pinrelease`).
- `store`: the item port (get, query by key prefix or index entry, transactions with conditions, expiry, a change log). It answers
  `Capabilities`, so a caller learns whether a driver offers the change log (`store`, `tail_log`); the kit skips the change-log cases for a
  driver that declares none and checks that it refuses them.
- `source`: config and secret sources.
- `blob`: named objects with a write-once create.
- `transport`: a durable queue of audit messages.
- `index`: a search index of audit records.
- `destination`: where a published document goes. The Rust crate now holds the `Destination` trait and its address and document checks.
- `common`: the types every port speaks (`Refusal`, `IndexEntry`).

Drivers, each a library plus a thin main:

- Keys: `key/software`, `key/yubikeypiv` (a YubiKey over PC/SC) and the new `key/awskms` (AWS KMS, in Go; a library to mount in-process on a Lambda function, and a thin main; it does not attest).
- Items: `store/rqlite`, `store/memory` and the new `store/dynamodb` (DynamoDB, in Go; a library to mount in-process on a Lambda function,
  and a thin main; it declares no change log).
- Sources: `source/file` and `source/credential` (systemd credentials).
- Blobs: `blob/fs` and `blob/fsreadonly`, over the shared directory library `blob/fsdir`.
- Transport: `transport/spool`.
- Index: `index/sqlite`.
- Destination: `destination/dir`, and an in-memory reference driver.

Conformance kits: one for each port, run against any driver through its socket, in any language (`key/conformance`, `store/conformance`,
`source/conformance`, `blob/conformance`, `transport/conformance`, `index/conformance`, `destination/conformance`).

Changes worth knowing:

- Socket guard (`socket`, new in Go and Rust): every thin main admits only the allowed uids, refusing any other caller with the reason
  `caller` before the request is decoded. The default is the uid of the process; `--allow-uid`, `--allow-any-uid`, `--socket-gid` and
  `--socket-mode` change it. See docs/socket-guard.md. A caller that relied on a wider socket mode, or on root, now names its uid or passes
  `--allow-any-uid`.
- Reserved address segment: the destination port reserves the segment `.atoom` (not `.sluis`). There is no compatibility shim.
- YubiKey (`key/yubikeypiv`): the driver connects to the one PC/SC reader it is told to use (`--reader`) and to no other card. With several
  readers and no `--reader` it refuses and lists them; a serial number alone is refused; a reader that another process holds is an error
  that names it, never silently skipped.
- DynamoDB Local (conformance only): the item kit retries the cases `version_never_decreases` and `expiry` once, only against DynamoDB
  Local, and prints `RETRIED <case>: <first failure>` when it does. Every other case and driver runs once.

Libraries in this release (Go modules and Rust crates): `blob`, `blob/conformance`, `blob/fs`, `blob/fsdir`, `blob/fsreadonly`, `common`,
`destination`, `destination/conformance`, `destination/dir`, `index`, `index/conformance`, `index/sqlite`, `key`, `key/awskms`,
`key/conformance`, `key/pinrelease`, `key/slotplan`, `key/software`, `key/yubikeypiv`, `socket`, `source`, `source/conformance`,
`source/credential`, `source/file`, `store`, `store/conformance`, `store/dynamodb`, `store/memory`, `store/rqlite`, `transport`,
`transport/conformance`, `transport/spool`.
