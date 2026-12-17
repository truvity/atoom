# 0049. Keys that never leave a store, and the rules for processes that hold opened keys

Status: accepted, 2026-12-16 (owner decision). Adds to [0048](0048-a-root-layer-encrypt-and-decrypt-with-an-encryption-context.md), which lets a process hold working keys in memory. This record says which keys may never be held that way, and what a process that holds any key must do.

## Context

[Record 0048](0048-a-root-layer-encrypt-and-decrypt-with-an-encryption-context.md) adds a root layer. A data key, an HMAC key or a signing pair is stored as a blob under the root, and a process opens it into its memory. That is cheap and flexible. It also means that a process dump, or a leaked permission to `Decrypt` the root, gives an attacker the opened keys.

The owner accepted that trade for working keys ([record 0050](0050-working-keys-are-wrapped-and-the-token-blocks-ring-mints-its-own-generations.md)). The owner did not accept it for a short list of keys on which other parties rely as trust anchors, and a security review set conditions for the rest. This record states both.

Today only the card driver hardens its process. [`pinmem_linux.go`](../../key/yubikeypiv/pinmem_linux.go) holds the PIN in one page of locked memory that is kept out of core dumps (`mlock`, `MADV_DONTDUMP`), and makes the process non-dumpable (`prctl` `PR_SET_DUMPABLE` 0). Nothing sets `RLIMIT_CORE`, and the seal block's cache holds opened data keys with no such protection ([the cache](../../blocks/seal/docs/seal-block.md#the-cache)).

## Decision

### A hard rule for anchor purposes

These purposes sign only through the key port's `Sign`, with a key that is not extractable (a KMS asymmetric key, or a card). On a development or test host, a key that the software driver made and keeps behind its own `Sign` also qualifies: it is a key of the store, not a wrapped-key source. A production host binds a KMS key or a card for every anchor purpose. They are the **anchor purposes**:

- the publisher keys of signed documents, and release-signing keys (an OpenPGP release key, for example);
- the signers of an audit catalogue and of a log checkpoint;
- certificate authorities;
- custody keys (break-glass, unseal);
- token issuer signing keys.

The rule is not a default.

- **A host declares a purpose as an anchor purpose.** A purpose declared so refuses a wrapped-key source at the moment it is declared: the declaration check fails, and the host does not start.
- **A host cannot opt out.** There is no switch that allows a wrapped-key source for an anchor purpose.
- **Every signing purpose declares its class, `anchor` or `working`, and there is no default.** A declaration without a class is refused. A host classes its purposes against this list. A token purpose whose keys are the installation's own issuer keys is `anchor`. A token purpose of per-scope working signing pairs ([record 0050](0050-working-keys-are-wrapped-and-the-token-blocks-ring-mints-its-own-generations.md)), such as a web-session service's client assertion or its identity header, is `working`.

### Where each root runs

These are deployment rules. Drivers know no deployment shapes ([record 0021](0021-drivers-know-no-deployment-shapes.md)), so no driver refuses them by name.

- **The software root (driver (b) of record 0048)** runs only on development and lab hosts, unless its key set is sealed to hardware (a TPM or a card). It never runs on a host that issues production tokens with an unsealed key set.
- **Soft+card (driver (c)) is not used on tier-0 hosts.** Tier-0 uses card-direct (driver (d)).

**Who enforces them:**

| Who | How |
| --- | --- |
| The host's configuration | It binds the driver. A host that must not use the software root does not mount it, as record 0021 says for file keys |
| The documentation | The pages of the drivers state the rule beside the driver |
| A check, where a driver can see the fact | A driver that can see that its key set is sealed to hardware says so in `Capabilities`, and a host or a deployment check can require it |

**The core-node test shape.** The plan's [core-node shape](../plan.md) runs session on the tier-0 nodes with software keys, and one card slot is shared by two products. It is a test shape. It must be revisited against this record before it leaves "test".

### Processes that hold opened keys or a software root

A process that holds opened working keys, or a software root key set, does this at its start:

- **`prctl` `PR_SET_DUMPABLE` 0 and `RLIMIT_CORE` 0.** No core file, and no read of its memory by another process of the same user.
- Key pages are locked (mlockall), or the process runs only on a host with no swap, checked at start and re-checked while running; page-sized secrets are always mlocked and excluded from dumps.
- **No heap-profiling and no debug endpoint on any listener.**

One shared package does this for all thin mains and hosts. It is moved out of the card driver's PIN memory code (`pinmem_linux.go`), which then uses it. A process that cannot do one of these steps does not start.

### The role split on the root

- **A minter** may `Encrypt` and call `GenerateDataKey` and `GenerateDataKeyPairWithoutPlaintext`, and has no `Decrypt`.
- **A server** may `Decrypt` and never `Encrypt`.
- **The minter makes the next generation of data keys and signing pairs ahead**, at a fixed and published time.
- **On the software daemon, the split is the socket guard's per-procedure rule** ([record 0018](0018-a-hosts-rule-on-the-socket-guard.md)): the minter's identity may call the encrypting procedures, and the server's identity may call `Decrypt` only.
- **On the KMS root, the split is the key policy:** two roles, one with `Encrypt` and the generate calls, one with `Decrypt`.

### Monitoring of a deployment of the KMS root

The deployment has these alerts live before its first production installation:

- the rate of `Decrypt` above a baseline;
- any `Encrypt` or `GenerateDataKey` call outside the published minting time or a planned site addition;
- any caller other than the named minter and server roles;
- `AccessDenied` on the root;
- any `Sign` on it.

### Changing and retiring keys of a deployment

- **The root is a custody key.** Creating it, changing its key policy or rotation settings, disabling it and scheduling its deletion each need the owner's explicit approval and a security review. The root lives in a deployment unit of its own, so that routine deployments of the hosts never read it. Automatic rotation is on, with a deletion window of 30 days.
- **The first review of a root's deployment shows the full key-policy text:** the principals, the context conditions, and the statements that require the exact context keys. The review checks them against this record before the root is created.
- **Keys retired by this change** (a host's former per-purpose asymmetric keys) are first disabled, then scheduled for deletion. Each step needs the owner's explicit approval, and neither starts until the wrapped keys serve every scope of the host.

## Consequences

- **A leaked `Decrypt` permission opens working keys and never an anchor key.** The anchor keys stay in a KMS or a card, and a leaked permission gives only signatures while it lasts.
- **The server cannot make a key.** It has no `Encrypt`. A scope's first key, and each next generation, is made ahead by the minter. The seal block's "makes a missing key on first need" and its own rotation at the seal limit change for the root drivers. This is in the open list below.
- **The pages change with the code.** The key port page, the pages of the drivers and the plan are written when the code is built. This record names the rules.
- **The hardening package is new shared code.** Every thin main and every host that holds opened keys calls it. It is a call that the host makes, never a step inside a driver's constructor, so a driver that a host links in process still builds on a platform that lacks a step. The card driver's PIN memory moves onto it.
- **What stays with the deployment:** the key policy, the alerts, the published minting time and the hosts that run each driver. atoom documents them and checks what a driver can see.

## Roads not taken

| Road | Why not |
| --- | --- |
| A default instead of a rule | A host could weaken an anchor. A trust anchor that a host can turn into a wrapped key is not an anchor |
| Hardening left to each host | Each thin main and each host would decide for itself, and a step that matters (today, `RLIMIT_CORE`) would be missed in some of them. One package gives one answer |
| One role with both `Encrypt` and `Decrypt` | A process that serves requests would then be able to make keys and to open every key. The split limits a leak of either permission, and the alerts can tell the two apart |

## Open

What the code owner decides when building:

- The name and place of the shared hardening package, and the order of its steps. Answered: [`common/harden`](../../common/harden/doc.go) in the `common` module; the steps are non-dumpable, no core file, no heap profile and no debug endpoint, then the memory out of swap (`mlockall`, or a host with no swap that is re-checked while the process runs), in that order, with no opt-out.
- How a host declares an anchor purpose: the field, its values, and where the declaration check runs.
- Whether the closed list above is a list in code or only in the host's declaration, and how a new kind of anchor purpose is added.
- How a driver reports that its key set is sealed to hardware.
- How the seal block behaves when the server cannot `Encrypt`: a scope's first key made by the minter, and the move to a next generation that already exists when the seal limit is near (and the refusal when none exists).
- The minting time and its publication, and the minter's schedule for a planned site addition.
- What a process does on a platform where a hardening step does not exist. Answered: [`harden.Process`](../../common/harden/doc.go) returns an error that wraps `ErrUnsupported` there; a production host (Linux) treats any error as fatal, and a development host on another platform decides for itself whether to run unhardened.
