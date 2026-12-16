# 0050. Working keys are wrapped, and the token block's ring mints its own generations

Status: accepted, 2026-12-16 (owner decision). Amends [0020](0020-the-token-block-is-stateless.md) (the token block signs through the seal block; under a wrapped source the private key is opened in memory) and [0024](0024-the-rotation-ring-of-the-token-block.md) ("a rotation is a new KMS key and a restart" no longer holds for a wrapped source: the ring mints). [Record 0016](0016-the-key-port-signs-digests.md) is unaffected for keys that are not extractable.

## Context

[Record 0048](0048-a-root-layer-encrypt-and-decrypt-with-an-encryption-context.md) adds a root layer: a blob under a root key, opened into a process's memory. [Record 0049](0049-keys-that-never-leave-a-store-and-the-rules-for-processes-that-hold-opened-keys.md) lists the anchor purposes, which sign only with keys that are not extractable, and the rules for a process that holds opened keys.

What remains are the **working keys**: data keys, HMAC keys and signing pairs of a scope. The token block's ring ([record 0024](0024-the-rotation-ring-of-the-token-block.md)) holds one signing key per slot, and a slot is a key in a KMS or on a card. A rotation is a new key in a spare slot and a restart. That costs one KMS key for each purpose, one KMS call for each signature, a rate ceiling, and a manual step for each rotation.

The owner decided on 2026-12-16 that working keys are wrapped under the root, and that the ring makes its own generations.

## Decision

### Working keys are wrapped

- **A data key, an HMAC key or a signing pair is made in the host process,** or by `GenerateDataKeyPairWithoutPlaintext` of the root layer for a pair. It is stored wrapped under the root ([record 0048](0048-a-root-layer-encrypt-and-decrypt-with-an-encryption-context.md)), with the encryption context of its scope, purpose and generation.
- **It is opened into memory on a cache miss,** as a data key is today ([the cache](../../blocks/seal/docs/seal-block.md#the-cache)).
- **A process that holds opened working keys follows the rules of record 0049.**

### A new source kind in the ring: the wrapped pair

- **A ring slot gets a source kind, "wrapped pair".** Its key is a signing pair stored as a blob under the root, and not a key in the key store.
- **A new generation is minted daily** by the minter ([record 0049](0049-keys-that-never-leave-a-store-and-the-rules-for-processes-that-hold-opened-keys.md)), ahead, at its fixed and published time. The servers only `Decrypt`.
- **The ring states stay as record 0024 has them:** `pre_published`, `active`, `retiring` and `dropped`, with `revoked` reachable from any state. The figures stay the host's: the lead, the overlap and the retain time. A minted pair joins as `pre_published` and becomes `active` after its lead.
- **The seal block opens the pair in its process and signs there.** The token block still signs through the seal block, as record 0020 says. Under a wrapped source the private key is opened in the seal host's memory, and the key port's `Sign` is not called.
- **A purpose declared as an anchor purpose refuses this source** ([record 0049](0049-keys-that-never-leave-a-store-and-the-rules-for-processes-that-hold-opened-keys.md)).

### The kid of a wrapped pair

The kid is the RFC 7638 thumbprint of the public key. A wrapped pair has no key service ARN and no `key_id` of a driver, so a purpose with a wrapped source uses the `thumbprint` kid rule of [record 0020](0020-the-token-block-is-stateless.md).

### Rules

- **A token signed in memory lives shorter than one rotation.** The longest token, with the clock skew, is shorter than the interval between two generations.
- **Ring revocation is tested before a host's first production installation.** `Revoke` stops every instance's next signature, and the test shows that an opened pair that is revoked signs nothing after it.
- **`Erase` of a scope deletes that scope's wrapped pairs too,** with its data keys.

### A host that moves from per-purpose KMS signing keys

The host keeps the old public keys in its key set (as host keys, [the key set](../../blocks/token/docs/token-block.md#the-key-set)) for the retain period. Tokens that the old keys signed verify until they expire, and the ring publishes the new keys beside them.

## Consequences

- **No key service call for each signature.** A signature is made in memory.
- **Rotation without a restart.** A new generation is a new item of the ring.
- **Daily generations.** A pair that is copied signs for one generation at most, and a revocation shortens that.
- **A wrapped pair is one blob under the root,** and not one KMS key for each purpose. The number of KMS keys does not grow with the sites.
- **What is given up, honestly.** A process dump or a leaked `Decrypt` permission can forge one scope's tokens until the next generation or a revocation. A KMS signing key could not be copied out. The owner accepted that trade for working keys only. The owner did not accept it for the anchor purposes of record 0049.
- **Amended pages.** The pages of the token block and the seal block, and the proto of the ring's slot, change with the code. This record names the change.

## Roads not taken

| Road | Why not |
| --- | --- |
| Non-extractable working keys | The key service's rate ceiling and the cost of each signature |
| Two fixed slots, a and b, with a restart | A rotation stays a manual step with a restart, and a missed rotation is not noticed until a key is old |
| A kid from a key service ARN | A wrapped pair has none. The thumbprint is the same for the same key on every driver |

## Open

What the code owner decides when building:

- The wire form of the source kind in the declaration of a ring slot, and in `RingState`.
- How a ring is kept for each scope: the item per purpose and scope, and what a key set publishes for a scope.
- The interval of a generation (daily is the owner's decision), the lead, and how a minted pair reaches the store before its lead starts.
- The rule that ties the longest token to the interval, and where `token.New` checks it.
- Which token purposes of each host are anchor purposes (record 0049) and which are working purposes. The host declares them, and a security review settles the line before the host's first production installation.
- The test of ring revocation under a wrapped source, and where it lives: the kit or the block's own tests.
- How `Erase` finds a scope's wrapped pairs, and whether it also removes a ring's entries for the scope.
