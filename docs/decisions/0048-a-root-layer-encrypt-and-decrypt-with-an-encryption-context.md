# 0048. A root layer: Encrypt and Decrypt with an encryption context, one root key per installation

Status: accepted, 2026-12-16 (owner decision). Partly supersedes [0040](0040-one-wrap-method-for-the-seal-block.md): its lines "no symmetric mode" (no KMS `GenerateDataKey` with an encryption context, and no encryption context per tenant) and "no key-port call that makes a data key". It amends one rule of the key port: "a key never leaves a store" becomes "a root never leaves its store". The rest of 0040 stands. Partly superseded by [0059](0059-a-data-key-under-a-root-may-also-be-wrapped-for-a-recovery-recipient.md): a data key may also carry wraps for recovery recipients.

## Context

[Record 0040](0040-one-wrap-method-for-the-seal-block.md) gave the `seal` block one wrap method on every installation shape: a data key made in software, wrapped for each recipient by ECDH P-384 through the key port ([the seal block](../../blocks/seal/docs/seal-block.md#data-keys-and-wraps)). On AWS the recipient is a KMS key-agreement key. The owner accepted three costs in that record. They are the costs that this record removes:

- **No per-tenant entry in the key service's audit log.** `DeriveSharedSecret` carries no encryption context, so the log shows that a key was used and not for which tenant.
- **No IAM condition per tenant.** A role that may call `DeriveSharedSecret` on a wrapping key reaches every scope wrapped for it.
- **No automatic rotation.** KMS rotates a symmetric key by itself. A key-agreement key has no automatic rotation.

Two more costs came with the asymmetric layout. A host that signs tokens has one asymmetric KMS key per site and purpose, so the number of keys grows with the sites, and every signature is a KMS call with a rate ceiling and a price. A host with a card on each node (a board) has no key service at all.

The owner decided on 2026-12-16, with the conditions of a security review, to add a layer below the blocks and to keep the blocks' contracts. The conditions are in [record 0049](0049-keys-that-never-leave-a-store-and-the-rules-for-processes-that-hold-opened-keys.md) (the keys that stay non-extractable, and the rules for a process that holds opened keys). How working keys use the layer is in [record 0050](0050-working-keys-are-wrapped-and-the-token-blocks-ring-mints-its-own-generations.md). The owner accepted the trade of the two layers, which 0050 states.

## Decision

### Two layers

- **A root layer of the key port** with calls shaped like a key service's:
  - `Encrypt(context, key material)` returns a blob. The key material is at most 4 KiB.
  - `Decrypt(context, blob)` returns the key material.
  - `GenerateDataKey(context, spec)` and `GenerateDataKeyPairWithoutPlaintext(context, spec)` are optional. A driver that has no native call of its own answers with the default: generate in the host process, then `Encrypt`.
- **The consumer blocks keep their contracts.**
  - `seal`: `Seal`, `Open`, `Mac`, `Rotate`, `Erase`, `Rewrap` and `MarkCompromised`.
  - `token`: the rings and the key set.
  - The key port's `Sign` stays for keys that are not extractable ([record 0049](0049-keys-that-never-leave-a-store-and-the-rules-for-processes-that-hold-opened-keys.md)). [Record 0016](0016-the-key-port-signs-digests.md) is not changed.
- **A root key never leaves its store.** The key port page says "a key is made inside the store and never leaves it". From this record the rule reads: a root never leaves its store. A working key (a data key, an HMAC key, a signing pair) is made in the host's process, is stored only as a blob under the root, and is opened into the host's memory. The rules for such a process are in record 0049.

### The encryption context

- **The context is a canonical map with exactly these five keys:** `domain`, `installation`, `scope`, `purpose` and `generation`. The seal block's HKDF input already carries the same five fields ([the seal block](../../blocks/seal/docs/seal-block.md#data-keys-and-wraps)), so the context is not a new idea in the block.
- **Canonical** means one byte string for one map: the keys in a fixed order, no key missing and no key added. A driver refuses a context with another key set.
- **No personal data in it.** A cloud key service writes the context in clear in its audit log. A scope name that identifies a person must not reach it. A host that has such scopes gives the block an opaque scope name and keeps the table of names itself.

### Root drivers

| Driver | The root | Where it fits |
| --- | --- | --- |
| (a) `key/awskms` | One symmetric KMS key per installation. The driver passes the context as the KMS `EncryptionContext`. The key service's automatic rotation is on | AWS: Lambda, Kubernetes, EC2 |
| (b) `key/software` | A versioned AES-256 root key set held by a socket daemon. Each wrap derives a subkey: HKDF-SHA384 over the root version, a random 32-byte salt and the canonical context. The cipher is AES-256-GCM with the canonical context as associated data. The blob is `version`, `salt`, `nonce`, `ciphertext`. A new wrap uses the newest version, and old versions stay for `Decrypt` | Development and lab hosts ([record 0049](0049-keys-that-never-leave-a-store-and-the-rules-for-processes-that-hold-opened-keys.md) says where else) |
| (c) the soft root with a card ("soft+card") | The same root key set as (b), wrapped to each node's card key-agreement slot with the seal block's existing ECDH-ES wrap format, and opened once at the start of the daemon | A board that has a card on each node, where tier-0 does not apply |
| (d) card-direct | Record 0040's method: ECDH per data key, through the card's key-agreement slot | Tier-0 hosts |

### Data keys under each driver

- **Under (a), (b) and (c) a data key is one blob under the root**, for each scope, purpose and generation. The recipients list moves to the root layer. A recipient is a holder of the root, not of each data key.
  - For (c), `Rewrap` re-wraps the root key set for a recipient that lacks it.
  - For (a), the key service rotates the root by itself. There is nothing to re-wrap.
- **(d) keeps one wrap per recipient**, as record 0040 says.
- **So the seal block carries two item formats**, marked by a version in the item: the per-recipient wrap of record 0040 and the blob under a root. A host picks the format by the driver it binds. An item of the old format keeps opening. A host that moves from (d) to a root driver makes new generations in the new format (`Rotate`), and the old generations keep opening in theirs. A pass that opens an old key and writes it again under the root is open (below).
- **Never `Encrypt` per stored value.** `Encrypt` takes at most 4 KiB and costs a call. A value is sealed by a data key that the block caches, as today ([the cache](../../blocks/seal/docs/seal-block.md#the-cache)). The key service sees one `Decrypt` for each data key and time to live, never one for each value.

### Guidance for the key policy of a deployment

This is guidance for the people who write a deployment's key policy. It is not a driver rule ([record 0021](0021-drivers-know-no-deployment-shapes.md): drivers know no deployment shapes).

- **Condition `Decrypt` on the installation** in the context.
- **Require exactly the five context keys.** A request with a key missing or a key added is denied.
- **The blast radius is one installation.** An installation is one operator, one customer and one environment. Two operators never share one, and neither do two environments.
- **The root key policy names the roles by function.** Which roles may `Encrypt` and which may `Decrypt` is in [record 0049](0049-keys-that-never-leave-a-store-and-the-rules-for-processes-that-hold-opened-keys.md).

### Tenants

Record 0040 stands on this point: a tenant is a seal scope, bound into each data key's context and each wrap's derivation, and `Erase` deletes one scope's keys. Scopes now also appear in the encryption context, so the key service can tell them apart in its log and in its policy conditions.

## Consequences

- **Per-tenant entries in the key service's audit log.** The scope is in the context, and the log shows it.
- **IAM conditions per tenant become possible**, on the scope key of the context, and per installation on the installation key.
- **Automatic rotation of the root on AWS.** The blobs written under an earlier version of the root keep opening.
- **One KMS key per installation for working keys,** in place of one per site and purpose. The keys of record 0049's list stay separate and non-extractable.
- **No KMS call per request.** The block's cache makes one `Decrypt` for each data key and time to live.
- **The `key/awskms` driver gains symmetric calls, and its exported fake gains context checks** (a wrong or incomplete context is refused as KMS refuses it). The driver's lock must not be held across a network call: a slow `Decrypt` must not stop a `Sign` that waits on the same lock.
- **A change of the contract and of the pages.** The key port gains the root calls, the seal block gains the second item format, and the pages of the key port, the seal block, `key/awskms` and `key/software` are written with the code. This record names the change and does not make it.
- **The conformance kit gains cases** for a driver that declares the root layer:
  - a round trip with the context;
  - a wrong context refused;
  - exactly the five keys accepted, any other key set refused;
  - a key material over 4 KiB refused;
  - `Decrypt` after a change of the root's version;
  - a wrapped key pair that matches its public key.
- **What is given up, honestly.** A host that holds the right to `Decrypt` the root can open every data key of its installation. Under (a) the key service's policy and the role split of record 0049 limit that. Under (b) and (c) the root key set is in a daemon's memory. Record 0049 states the rules for those, and record 0050 states what the owner accepted.

## Roads not taken

| Road | Why not |
| --- | --- |
| Keep 0040 unchanged: one asymmetric KMS key per site and purpose | Many keys, a KMS call for each signature, and no per-tenant attribution in the key service's log |
| One KMS key per tenant | The number of keys and policies grows with the tenants, and a tenant added means a key made. The context gives the same attribution and the same conditions on one key |
| KMS `Encrypt` per stored value | The 4 KiB limit and one call for each request. Values are sealed by cached data keys |
| ECDH "typed recipients" on KMS | A key-agreement call carries no encryption context, so the log still shows no tenant |
| An in-process software root for anything but development | A process that holds the root key set in memory is the weakest place for it. Record 0049 says where driver (b) may run |

## Open

What the code owner decides when building:

- The shape of the root calls on the wire: the messages, the names, and how `Capabilities` declares the layer.
- The canonical encoding of the context, and the length limits of its values.
- The format of the blob under (b) and (c), and the version byte of the seal block's second item format.
- Where the key set of (b) and (c) is stored, and how a new version of it is made and handed to a running daemon.
- Whether a pass converts the generations of record 0040's format to the root format, or `Rotate` alone does it.
- What the seal block does with the recipients list when the driver is a root driver: one list for the root key set under (c), none under (a).
- How a scope's first key is made when the process that serves has no right to `Encrypt` (record 0049).
