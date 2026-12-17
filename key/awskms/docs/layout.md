# How the key port maps to AWS KMS

The driver ([README](../README.md)) is a thin mapping of the [key contract](../../docs/key-port.md) onto the KMS API. This page says the mapping, the layout of keys in an AWS account that a host such as sluis asks of it, and what the driver does not do. The research behind the choices is in [research/aws-kms-as-a-key-store-2026-11-19.md](research/aws-kms-as-a-key-store-2026-11-19.md).

## The mapping

| Contract | KMS | Notes |
| --- | --- | --- |
| a purpose | one KMS key, found by `alias/<prefix>/<purpose>` or by the identifier in `Options.KeyIDs` | the purposes are the host's: `Options.Purposes` (or `--purposes FILE`) declares each name with its algorithm and operations, and no other name is served. A KMS key has no PIN, so a purpose named `pin-release` is only a name here and the PIN release calls answer `unimplemented` |
| `Ensure` | `DescribeKey` on the alias; when absent and `Options.CreateKeys` is on: `CreateKey` (with tags), `CreateAlias`; then `GetPublicKey` | `created` is true only for the call that made the key; `created_at` is the key's `CreationDate` |
| `Sign` | `Sign` with `MessageType: DIGEST` | the digest length is checked first (48 octets for `ES384`, 32 for `ES256` and `RS256`) |
| `PublicKey` | `GetPublicKey` | SubjectPublicKeyInfo in DER, as the contract says; kept after the first read |
| `Ecdh` | `DeriveSharedSecret` with `ECDH` on a `KEY_AGREEMENT` key | the raw secret; the peer's SEC1 point is checked here and sent as SubjectPublicKeyInfo |
| `Encrypt` | `Encrypt` on a root with the request's context as the `EncryptionContext` | 1 to 4096 octets; the blob is KMS's `CiphertextBlob`; `key_id` is the key's ARN |
| `Decrypt` | `Decrypt` with `KeyId` set to the root's ARN and the same context | a blob that KMS cannot open (another context, another key, a changed blob) is `invalid_argument`, reason `blob` |
| `GenerateDataKey` | `GenerateDataKey` with `AES_256` and the context | plaintext and blob |
| `GenerateDataKeyPairWithoutPlaintext` | `GenerateDataKeyPairWithoutPlaintext` with `ECC_NIST_P256` or `ECC_NIST_P384` and the context | the public key (SubjectPublicKeyInfo) and the private key as a blob that `Decrypt` opens to PKCS#8 DER |
| `Capabilities` | none | `store: aws-kms`, the four algorithms and `ROOT`, the declared purposes, `attests: false` |
| `Attest`, `VerifyAttestation`, `BeginPinRelease`, `SealPin`, `FinishPinRelease` | none | `unimplemented`; not declared in `Capabilities` |

| Algorithm | KMS key spec | Key usage | Signing algorithm | Purposes |
| --- | --- | --- | --- | --- |
| `ES384` | `ECC_NIST_P384` | `SIGN_VERIFY` | `ECDSA_SHA_384` | any purpose declared `ES384` |
| `ES256` | `ECC_NIST_P256` | `SIGN_VERIFY` | `ECDSA_SHA_256` | any purpose declared `ES256` |
| `RS256` | `RSA_2048` | `SIGN_VERIFY` | `RSASSA_PKCS1_V1_5_SHA_256` | any purpose declared `RS256` |
| `ECDH-P384` | `ECC_NIST_P384` | `KEY_AGREEMENT` | (none) | any purpose declared `ECDH-P384` |
| `ROOT` | `SYMMETRIC_DEFAULT` | `ENCRYPT_DECRYPT` | (none; the cipher is KMS's) | any purpose declared `ROOT`; the key is the deployment's and is never made by the driver |

### The root and its context

- **The encryption context** of a request is passed to KMS as the `EncryptionContext` map with exactly the keys `domain`, `installation`, `scope`, `purpose` and `generation` (the generation in decimal). KMS shows it in clear in its log and a key policy can name each of the five keys in a condition, so a value carries no personal data and a host passes an opaque scope. The driver refuses an empty domain, installation, scope or purpose, and a value of more than 1024 octets, before it calls KMS (`context`). The 1024 is the driver's own limit, so that a bad request is a refusal and not an error of KMS.
- **The key of a root is found, never made.** `Options.CreateKeys` is for asymmetric keys. A root is a custody key (its policy, rotation and deletion are the deployment's), so a root that is absent is `not_found` (`absent`) even with `CreateKeys` on, and `CreateKey` is never called for it. A key of another spec or usage is refused (`algorithm`).
- **A symmetric key has no public key.** The driver does not call `GetPublicKey` for a root; its `key_id` is its ARN and `Ensure` answers no public key.
- **Automatic rotation** is KMS's: a blob made under an earlier version of the key still opens, and the driver sees no version.
- **The lock.** The driver's lock guards its table of read keys only. It is never held across a call to KMS, so a slow `DescribeKey`, `GetPublicKey` or `Decrypt` of one purpose does not stop a call of another whose key is read. Two calls that read one purpose at once both ask KMS; the one that stores first wins and both return its key.

An ECDSA signature from KMS is ASN.1 DER and an RSA signature is the octet string of RFC 8017, which is what the contract says; the driver passes them through (a JWS wants the raw `r||s` of an ECDSA signature: [DER and raw](../../docs/algorithms.md#der-and-raw-signatures)).

## Finding and making a key

- **The alias is the name, the tags are the label.** A key that the driver makes carries `atoom:purpose`, `atoom:algorithm` and `atoom:managed-by`. The alias finds it; a person reading the console, or a policy that conditions on a tag, can tell what it is for.
- **The key is read once and then named by its ARN.** An alias can be moved to another key by anyone who may call `UpdateAlias`, and a policy that names an alias matches only a request that names it too. The driver therefore resolves the alias when it first needs the key and signs by ARN afterwards. A rotation under an alias takes a restart (a new KMS key under the same alias is a new public key, and the caller must learn it; a host such as sluis does it through a new signed key plan).
- **Making a key is off by default.** `Options.CreateKeys` lets `Ensure` call `CreateKey`. Where the deployment makes the keys (Terraform, CloudFormation) and holds the key policy, leave it off: `Ensure` then finds the key, returns its public key, and answers `not_found` (`absent`) for a key that is not there. A key that `Options.KeyIDs` names is always the deployment's: the driver never makes one for it.
- **The alias is the lock.** `CreateAlias` refuses a name that is taken (`AlreadyExistsException`). Two drivers that make the key of a purpose at once each make a KMS key; one names it, the other finds that its alias is taken, schedules its own key for deletion (7 days, the shortest KMS allows) and answers the winner's key. An error from `CreateAlias` does not prove the alias was not made (KMS may make it and the answer be lost, and the SDK's retry is then answered `AlreadyExistsException`; or the caller's context ends first), so after any error the driver reads the alias back with a context of its own: a key that the alias names is the driver's and is kept, a new key is scheduled for deletion only when the alias names another key or is not there, and when the alias cannot be read the new key is kept and a warning is logged. A process that dies between `CreateKey` and `CreateAlias` leaves a key with no alias; nothing reaches it, and it costs its monthly price until someone deletes it. The driver makes no sweep for these.
- **KMS is eventually consistent.** The calls that follow `CreateKey` (`CreateAlias`, `GetPublicKey`) answer `NotFoundException` for a moment on a key that exists; the driver waits and asks again, up to five times in under a second.

## Refusals

| Reason | Code | When |
| --- | --- | --- |
| `purpose`, `algorithm`, `digest`, `peer_public` | as the contract | checked before KMS is called, so a bad request costs no KMS request |
| `absent` | `not_found` | the key of the purpose is not there, and the driver may not make it |
| `algorithm` | `failed_precondition` | a key under the alias has another spec or usage, or was not born in KMS (`Origin` is external): never replaced |
| `store` | `failed_precondition` | the key is disabled or pending deletion, or KMS says `DisabledException`, `KMSInvalidStateException`, `KeyUnavailableException`, `InvalidKeyUsageException` |
| `store` | `unavailable` | KMS throttles or times out (`ThrottlingException`, `LimitExceededException`, `DependencyTimeoutException`, `KMSInternalException`), or the network fails |
| `denied` | `permission_denied` | KMS refused the driver's role: `AccessDeniedException` (and `AccessDenied`, `NotAuthorized`), on any call, the lookup of a key included. The key policy or IAM did not give the call; the journal line `KMS denied the call` has KMS's code, the request id and the caller |
| `store` | `internal` | anything else; the journal has KMS's code and text, the caller has the word |
| `context`, `plaintext`, `spec` | `invalid_argument` | the root layer's requests that the driver can refuse itself: an empty field of the encryption context, a plaintext of none or of more than 4096 octets, a spec that is not `AES-256` (data key) or `P-256` and `P-384` (key pair) |
| `blob` | `invalid_argument` | `Decrypt`: KMS answered `InvalidCiphertextException` (another context, a changed blob) or `IncorrectKeyException` (a blob of another key). The closest code of the existing vocabulary: the caller's own request is at fault and a retry will not cure it. Not `permission_denied`: that is a refusal of an identity (`caller` by the socket guard, `denied` by KMS), not of a blob |

Every refusal that followed an answer of KMS carries the request id of that answer as the detail `atoom.key.v1alpha1.StoreRequestInfo` (`key/requestid`), and the answers of the root layer carry it as `store_request_id` ([the store request id](../../docs/key-port.md#the-store-request-id)).

## The layout a host such as sluis uses

The driver does not fix how many keys an account holds. A host decides that. The driver holds one key for each purpose that its host declares. sluis (an identity product, the first consumer; [its decision on keys](https://github.com/truvity/sluis/blob/main/docs/decisions/0006-keys-and-sealing.md)) asks for **one symmetric key and five asymmetric keys** in a boundary: four P-384 keys (token signing, the X.509 intermediate, the SSH user CA, the SSH host CA) and the audit log's P-256 key. Each further trust domain adds a P-384 key and each further audit writer a P-256 key. This driver serves the **five asymmetric keys** as the purposes `token-signing`, `x509-intermediate`, `ssh-user`, `ssh-host` and `audit-log`. The backup recovery key (a P-384 key-agreement key in an anchor account) is the purpose `wrapping`.

A host that holds keys this way wants these properties of them. The driver leaves each to the deployment, because they are policy and not mapping:

- **The key policy names the role of the process that runs the driver alone** (on Lambda, the role of the one function that may reach KMS). `kms:Sign` takes no encryption context, so an asymmetric key is protected by its policy, and every other part of the host reaches a key through the driver.
- **The control-plane actions on the alias** (`kms:CreateAlias`, `kms:UpdateAlias`, `kms:DeleteAlias`) are held to named key administrators, with no delegation to IAM through the account root, because whoever can retarget an alias sends new writes to a key of their choice. A host can name the ARN of each key (`Options.KeyIDs`) and refuse to start on another, which has the same effect.
- **A tenant's keys in a customer account** are used cross-account through the key policy or a grant that covers exactly `Sign` and `GetPublicKey` (and `DeriveSharedSecret`), by key ARN: name each such key in `Options.KeyIDs`. Revocation by the customer makes the calls answer `unavailable` or `failed_precondition` for that key and no other.
- **KMS automatic rotation** applies to a root (a symmetric key), which the deployment turns on in its own key (the driver never makes or changes a root). An asymmetric key rotates by a new key.

## What is not here

- **A root made by the driver.** The driver finds a root and never makes it (above). The keys that a host makes for itself are its working keys (data keys, key pairs), made by `GenerateDataKey` and `GenerateDataKeyPairWithoutPlaintext` under a root and kept as blobs. [Record 0048](../../../docs/decisions/0048-a-root-layer-encrypt-and-decrypt-with-an-encryption-context.md) adds the root layer and partly supersedes [record 0040](../../../docs/decisions/0040-one-wrap-method-for-the-seal-block.md), which had decided against a symmetric mode: the seal block's ECDH wrap through the key port remains for the hosts that bind a card or an asymmetric KMS key.
- **Attestation.** KMS gives no statement of where a key was born. What a reader can check instead is the key's description, its policy and the record of its creation ([what a store can prove](../../docs/what-a-store-can-prove.md)).
- **Import, export, multi-Region keys, custom key stores.** A key is born in KMS and stays there; a key whose origin is not KMS is refused.
