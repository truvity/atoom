# 0059. A data key under a root may also be wrapped for a recovery recipient

Status: accepted, 2026-12-19 (owner decision). Partly supersedes [0048](0048-a-root-layer-encrypt-and-decrypt-with-an-encryption-context.md): its line "A recipient is a holder of the root, not of each data key" under drivers (a), (b) and (c), and, for driver (a), that there is no recipients list. The rest of 0048 stands.

## Context

[Record 0048](0048-a-root-layer-encrypt-and-decrypt-with-an-encryption-context.md) makes a data key one blob under the root for every driver but card-direct. The blob has one way in: `Decrypt` of that root. Under [record 0040](0040-one-wrap-method-for-the-seal-block.md), which the `seal` block follows today, a host can list further recipients, and each data key carries a wrap for each of them.

A host uses that list for recovery. It names a key that is held apart from the running installation, and a restore opens the data keys with it when the key that serves is gone. With the blob alone there is no such route. If the root key and its replica are lost, or the account that holds them, then every value sealed under those data keys is lost, backups of the store included.

The `seal` block does not make data keys under a root yet. This record says what that work must keep.

## Decision

- **A host may declare recovery recipients with any root driver.** A recovery recipient is a P-384 public key, named as a recipient is today: by the thumbprint label of [the seal block](../../blocks/seal/docs/seal-block.md#data-keys-and-wraps).
- **A data key then carries the blob under the root and one wrap per recovery recipient.** The wrap has the format of record 0040, with the same derivation over `domain`, `installation`, `scope`, `purpose`, `generation` and `recipient`. Making it needs the public key alone, so it costs no call to a key service.
- **All of them are written, or none.** The block writes the blob and every declared recovery wrap in one step. If a wrap cannot be made, the key is not stored and the call fails.
- **The block never opens a recovery wrap.** A recovery recipient is not an instance of the host. Its holder opens the wrap outside the serving process, with the private key and the published wrap format.
- **`Rewrap` adds and removes recovery wraps.** For a data key that lacks a wrap for a declared recipient, the pass opens the blob through the root and writes the wrap. With `remove_unlisted` it removes the wraps of recipients that are no longer declared, and it never removes the blob.
- **`Erase` deletes the blob and the recovery wraps** of a scope together, so an erased scope stays unreadable to the recovery recipient too.
- **A recovery private key is a custody key** of [record 0049](0049-keys-that-never-leave-a-store-and-the-rules-for-processes-that-hold-opened-keys.md): it never leaves its store, and the serving host has no right to use it.
- **Signing pairs made under a root get no recovery wrap.** The key service returns no plaintext for them ([record 0050](0050-working-keys-are-wrapped-and-the-token-blocks-ring-mints-its-own-generations.md)), and a lost working pair is replaced by a new one.

## Consequences

- A host can lose its root and still open a backup, under every driver.
- The recovery key is a second way to every data key it is listed for. Its use does not appear in the log of the root's key service, and the root's policy conditions do not bind it. A host that declares one protects it at least as strictly as the root.
- The list of recovery recipients decides who can read. It is part of the host's configuration, and a wrap written for a recipient is a fact the block reports, as today.
- A host that declares no recovery recipient has the behaviour of record 0048.
- The work joins the second item format that record 0048 names. The page of the `seal` block and its conformance cases change with the code: a key with its recovery wraps, a failed wrap that stores nothing, `Rewrap` in both directions, and `Erase`.

## Roads not taken

| Road | Why not |
| --- | --- |
| Rely on a replica of the root in a second region | It covers the loss of one region. It does not cover a deleted key, a lost account or a policy that locks everyone out |
| Keep record 0040 for the hosts that need recovery | Those hosts would give up the context in the key service's log, the policy conditions and the rotation of the root, only to keep one more recipient |
| A second blob under a second root | The second root is a key of the same key service, usually of the same account, so it shares most of the risks it should cover |
| Export the data keys to a recovery store from time to time | Keys made after the last export are lost, and the job needs the right to read every key in clear |

## Open

- The item that holds the blob, and how the one-step write is made over the store port.
- Whether a host that must have recovery can have the block refuse to start without a recovery recipient.
