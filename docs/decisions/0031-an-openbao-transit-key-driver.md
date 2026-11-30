# 0031. An OpenBao Transit key driver

Status: proposed, 2026-11-30 (open design; the owner answers Q1 to Q6, and the driver is built on the answers in its own pull request)

## Context

A host that keeps its intermediate keys in OpenBao needs the key port served by OpenBao's Transit engine. The first such host is sluis v2: its intermediate CAs sign certificates and tokens all the time, so their keys must be online, and an installation that already runs OpenBao keeps them there. Transit makes a key inside OpenBao, signs with it, and returns its public key. With `exportable` off, the key never leaves.

The contract fixes what the driver must do:

- the [key port](../../key/docs/key-port.md) and its kit: a purpose the host declares, `Ensure`, `Sign`, `PublicKey`, `Capabilities`, the refusals;
- the port signs digests and returns the plain signature, ECDSA as DER, with a `key_id` that ends with the SHA-256 of the public key ([0016](0016-the-key-port-signs-digests.md));
- the driver knows no deployment shape: no mount, namespace, role or host name is built in, and every switch names what the driver does ([0021](0021-drivers-know-no-deployment-shapes.md));
- one driver per kind of store, with the policy declared by the host ([0026](0026-one-yubikey-driver-over-direct-usb.md)).

[key/awskms](../../key/awskms/README.md) is the model: a Go module of its own, a library and a thin main, a key found by name or made under it, no attestation, the kit run against the driver in its own tests.

The contract does not fix how the driver reaches OpenBao, how Transit's calls and key versions map to the port, what it does about key agreement, or how it is tested. Six choices are open.

## Options and recommendations

### Q1. How the driver authenticates to OpenBao

| Option | How | For | Against |
| --- | --- | --- | --- |
| **A (recommended)** | **Kubernetes auth, plus a token file.** The driver logs in at `auth/<mount>/login` with a role and the projected ServiceAccount token it reads from a file, and logs in again before the token's lease ends. A token file is the second source: read again at each call, for a host that runs an agent that writes it, and for tests | No secret to hand out on Kubernetes; the token is short-lived and bound to the pod. The token file covers every other host without code for each | Two sources to test. The role, the mount and the audience are the host's switches (`--auth-mount`, `--role`, `--token-file`) |
| B | AppRole. A role id and a secret id from files | Works off Kubernetes | The secret id is a secret that someone must deliver and rotate: the problem moves, it is not solved |
| C | A token file only | The smallest driver; an agent does the login | Every host needs an agent beside the driver, also where Kubernetes auth would do |

The driver takes a token source as an interface (`Options.Token`), so a host may bring its own. AppRole can be added as one later, when a host needs it.

### Q2. Which Transit calls serve the port

| Port call | Transit call | Notes |
| --- | --- | --- |
| `Sign` | `transit/sign/<key>/<hash>` with `prehashed=true`, `marshaling_algorithm=asn1`, and `key_version` set to the version the driver read | `<hash>` is `sha2-384` for `ES384`, `sha2-256` for `ES256` and `RS256`; `RS256` adds `signature_algorithm=pkcs1v15`. The answer `vault:v<n>:<base64>` is checked for the version and decoded to DER, the same bytes as the other drivers. The digest length is checked before the call (reason `digest`) |
| `PublicKey` | `transit/keys/<key>`, the entry of the version in `keys` | The PEM is read once per version and kept, as SubjectPublicKeyInfo in DER |
| `Ensure` | read `transit/keys/<key>`; with `Options.CreateKeys`, `transit/keys/<key>` with `type` (`ecdsa-p384`, `ecdsa-p256` or `rsa-2048`), `exportable=false` and `allow_plaintext_backup=false` | A key of another type is refused (`failed_precondition`, reason `algorithm`). A key that is `exportable` or allows a plaintext backup is refused (`failed_precondition`, reason `store`): a key that can leave is not a key of this port |
| `Ecdh` | none | Q4 |
| `Attest`, `VerifyAttestation`, the PIN release | none | `unimplemented`; `Capabilities` says `attests: false` |

The key of a purpose is `<prefix>-<purpose>` (the prefix is the host's switch, `atoom` by default), or the name `Options.KeyNames` gives for the purpose. The mount is the host's switch (`--mount`, default `transit`), and so is the namespace (`--namespace`, none by default).

For `Ensure`:

| Option | What | For | Against |
| --- | --- | --- | --- |
| **A (recommended)** | **Refuse an absent key unless the host sets `CreateKeys`** (off by default), as `key/awskms` does | A deployment that makes its keys itself gives the driver a policy with `sign` and `read` only. One rule across the cloud drivers | Two policies to document |
| B | Always create | No step before the first start | Every driver needs the right to create keys, which a signer should not have |
| C | Never create | The smallest policy | Development and tests need a second tool to make keys |

### Q3. Key versions and the `key_id`

Transit keeps versions of a key: `rotate` adds one, and signing uses the latest unless a version is named. A KMS key has no versions; a Transit key does.

| Option | `key_id` | For | Against |
| --- | --- | --- | --- |
| **A (recommended)** | **`<key>:v<n>:` and the lower-case hex SHA-256 of the version's public key** | Says where the key is and which version signed, in the form of the card's slot prefix. A caller still compares ids for equality | A longer id |
| B | The SHA-256 alone | The shortest id | An operator reading a log cannot tell which version signed |
| C | `<key>:v<n>` without the hash | Short | Breaks the rule of [0016](0016-the-key-port-signs-digests.md) that every id ends with the hash |

With A, the driver reads `latest_version` when it reads the key and signs with `key_version` set to it, so that `Sign` and `PublicKey` name the same version even while someone rotates. A new version is seen when the driver reads the key again: at a start, and after a refresh interval (the host's switch, five minutes by default). A `crypto.Signer` made before a rotation answers `ErrKeyChanged`, as the port says. Who rotates is the host's or an operator's; the driver never calls `rotate`. The rotation ring of the token block ([0024](0024-the-rotation-ring-of-the-token-block.md)) works on purposes and does not need Transit's versions.

### Q4. Key agreement for seal's recipients

The `seal` block opens a wrap through the port's `Ecdh` with the recipient's key. Transit has no call that agrees a secret with a peer's public key, and exporting the key to agree locally would break "keys stay inside".

| Option | What | For | Against |
| --- | --- | --- | --- |
| **A (recommended)** | **Signing only.** The driver lists `ES256`, `ES384` and `RS256` in `Capabilities` and refuses a declaration with `ECDH-P384` or the operation `agree` before it opens anything. A host that seals routes its agreement purpose to another driver (the card, KMS, or software) with `key/route` | The port stays honest: a driver lists only what it serves, and the kit skips the agreement cases. Intermediates only sign | A host with sealed data needs a second driver |
| B | Transit `encrypt`/`decrypt` with a symmetric key as a wrapping key | One store for both | Not the port's `Ecdh`: seal would need a second wrap format, and a symmetric wrapping key is what the host's asymmetric recipients avoid |
| C | An exported key, agreed in the driver | One driver | A key that leaves the store; not a driver of this port |

### Q5. The module and its build

| Option | What | For | Against |
| --- | --- | --- | --- |
| **A (recommended)** | **`key/openbao`, its own Go module** (`github.com/truvity/atoom/key/openbao`), a library and a thin main `cmd/openbao` with the guard flags of the other thin mains, released as the other drivers are ([0010](0010-distribution-per-driver-and-lambda.md)). No build tag: the driver is pure Go and needs no cgo. It speaks Transit's HTTP API with `net/http` and its own few types | Thin dependencies ([0003](0003-libraries-with-thin-dependencies.md)): about six calls of JSON over HTTPS. Static and cross-compiled for every architecture ([0004](0004-multi-architecture.md)) | atoom keeps the request and answer types of those calls |
| B | The same module, on OpenBao's Go API client | Less code of ours | A large dependency tree for six calls |
| C | A package inside the `key` module, behind a build tag | No new module | Every consumer of `key` sees the driver's dependencies in its module graph; build tags are for cgo ([0026](0026-one-yubikey-driver-over-direct-usb.md)), which this driver does not need |

The store's name in `Capabilities` is `openbao-transit`. TLS to OpenBao uses a CA file (`--ca-file`), read again at each new connection.

### Q6. How it is tested

| Option | What | For | Against |
| --- | --- | --- | --- |
| **A (recommended)** | **The key kit against a real OpenBao in dev mode in a container,** in the driver's tests and in CI, through the Connect handler and through the thin main's socket: the Transit engine mounted, keys made by `Ensure` with `CreateKeys`, a rotation between two signatures, and a token that expires. Plus small unit tests on an `httptest` server for the answers a dev server will not give: a sealed server, a permission denied, a refused version, an answer without the `vault:v<n>:` prefix | The kit proves the contract against the real engine, as the PostgreSQL driver's tests do; the fake covers only failure paths | Docker in CI, as the store kit already needs it |
| B | A fake only, as `key/awskms` has for KMS | No container | The fake would be ours to keep right; Transit, unlike KMS, runs locally for free |
| C | The container only | One kind of test | The failure paths of a real server are hard to provoke |

Kubernetes auth is tested against a dev-mode server whose auth method points at a fake token reviewer, or is left to the host's end-to-end test; the token-file source is tested in the kit run.

## Consequences

- A host that keeps intermediates in OpenBao runs the driver beside it, or links the library, and declares its signing purposes. A host that also seals routes its agreement purpose elsewhere (Q4).
- The driver passes the key kit for `ES256`, `ES384` and `RS256`. The kit skips agreement and attestation, which the driver does not declare.
- The policy a deployment gives the driver is `update` on `transit/sign/<key>/*` and `read` on `transit/keys/<key>`, plus `create` on `transit/keys/<key>` with `CreateKeys`. The driver's page says so; the deployment writes it.
- A rotation in OpenBao reaches callers within the refresh interval, under a new `key_id`.

## Roads not taken

The options above that are not recommended, with their reasons. And:

- **OpenBao's PKI engine in place of a key driver.** It would make OpenBao the certificate authority. The intermediate's certificates are the host's (sluis's `ca`); the key is all it needs from OpenBao.
