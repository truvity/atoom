# The seal block

`atoom.seal.v1alpha1.SealService`: data keys per purpose and scope, values sealed and opened under them, keyed hashes, and signing by purpose. The contract is [seal.proto](../proto/atoom/seal/v1alpha1/seal.proto); this page is its rules in prose, and the kit holds every implementation to them.

It is the first block ([record 0008](../../../docs/decisions/0008-blocks.md)). It moved from sluis key@ ([record 0013](../../../docs/decisions/0013-what-moves-from-sluis.md)): the mechanics of sluis record 0006 (the purposes the host declares, data keys, wraps, the envelope, the cache, generations) and the storage part of sluis record 0047 (a data key per KV store, the erasure of a store, the rotation that a re-seal job follows). What stayed in sluis is its policy on top: which keys a boundary and a tenant get, the grants, the `KeyPlan` and its signed list of recipients, the content checks before a signature, the audit facts. session is the first consumer: it seals its session records with the block ([session record 0006](https://github.com/truvity/session/blob/master/docs/decisions/0006-built-on-atoom.md)). sluis key@ becomes its host in a change of its own.

## What it is built from

| Dependency | What the block asks of it |
| --- | --- |
| the [key port](../../../key/docs/key-port.md) | `Capabilities` and `Ensure` at the start; `Ecdh` with the wrapping key to open a wrap; `Sign` and `PublicKey` for the signing purposes; `Decrypt` of the root layer, only for a host that declares a wrapped signing purpose ([Signing with a wrapped pair](#signing-with-a-wrapped-pair)) |
| the [store port](../../../store/docs/store-port.md) | `Get`, `Query` and `Transact` of the wrap items, at linearizable reads; no expiry and no change log |
| the host | the purposes, the rules, the installation's name, the list of recipients, and where the facts go |

The host passes the two clients in (`Options.Keys`, `Options.Items`); the block looks nothing up. Both are ConnectRPC clients, so a driver can be in the process (`socket.InProcess` around its handler) or behind a socket (`socket.Client`), and the block itself is reached the same way ([record 0009](../../../docs/decisions/0009-connectrpc-in-process.md), [in process](../../../socket/docs/in-process.md)).

## The calls

| Call | What it does |
| --- | --- |
| `Capabilities` | the purposes the host declared, and this instance's recipient label |
| `Seal` | seals a value (at most 1 MiB) under the current data key of a purpose and scope, bound to an address |
| `Open` | opens 1 to 64 envelopes, all or none; the generation comes from each envelope |
| `Mac` | HMAC-SHA384 under the data key of a purpose and scope, over a label and an input |
| `Sign` | signs content (at most 1 MiB) by the key of a signing purpose: the block hashes it for the algorithm and the key port signs the digest |
| `SignWrapped` | signs content (at most 1 MiB) with a signing pair that the caller keeps as a blob under the root: the block asks the rules, opens the blob through the root, checks the key against the kid, signs and verifies its own signature ([Signing with a wrapped pair](#signing-with-a-wrapped-pair)) |
| `RevokeWrapped` | refuses a wrapped signing pair from now on, by its purpose, scope, generation and kid: drops it from this instance's memory and keeps it in a set of refused pairs until its generation's window ends ([Revoking a wrapped pair](#revoking-a-wrapped-pair)) |
| `PublicKey` | the public key of a signing purpose and its `key_id` |
| `Rotate` | makes the next generation of a data key; seals move to it and the older generations keep opening |
| `Erase` | deletes every wrap of a scope, for the purposes named or every data-key purpose |
| `Rewrap` | wraps every data key this instance opens for each recipient that lacks a wrap, and drops from the cache the keys whose wrap is gone or whose generation was marked; with `remove_unlisted` it also removes the wraps of the recipients that are no longer in the list ([Removing a recipient](#removing-a-recipient)) |
| `MarkCompromised` | marks a generation of a seal key compromised: it seals no more, and a new generation is made when it was the current one |

## Purposes

**A block's purposes are the block's** (record 0008): the host declares them to the block, and the block declares to its key driver the ones the key store holds.

- **A purpose** is a name of the key port's form (1 to 64 of `a-z`, `0-9` and `-`) with a use:
  - `UseSeal`: `Seal` and `Open` under its data keys. It has a **code**, 1 to 255, the byte that names it in its envelopes. A code is part of the authenticated data, so it must not be given to another purpose while an envelope under it lives. sluis's codes are `data` 1, `evidence` 2, `cookie` 3, `grant` 4, `chain` 5, `credential` 6.
  - `UseMac`: `Mac` under its data keys. With `CallerGeneration`, the caller names the generation (sluis's `pseudonym` key, whose generation is an epoch, `YYYYMM`); without it, `Mac` uses the current one.
  - `UseSign`: `Sign` and `PublicKey` by its key in the key store, with its algorithm (`ES384`, `ES256` or `RS256`) and, on a card, its slot. It may declare its `Class` (below); this is the purpose of an anchor key, which is never extractable.
  - `UseSignWrapped`: `SignWrapped` with a signing pair that the caller keeps as a blob under the root, with its algorithm (`ES384` or `ES256`; no `RS256`) and the class `working`, which it must declare. The key store holds no key of it. It has no `PublicKey`: the pair's public key is the minter's, who made the pair.
- **The class of a signing purpose** is `anchor` or `working` ([record 0049](../../../docs/decisions/0049-keys-that-never-leave-a-store-and-the-rules-for-processes-that-hold-opened-keys.md)): `Purpose.Class`, `seal.ClassAnchor` and `seal.ClassWorking`, answered by `Capabilities`. A wrapped purpose has no default class, and an anchor purpose refuses a wrapped-key source: **`seal.New` fails** for a `UseSignWrapped` purpose declared with no class or as `anchor`, so a host that tried to turn an anchor into a wrapped key does not start, and no switch allows it. A `UseSign` purpose keeps working with no class, so a host that declared none before is not broken; it may declare `anchor` (which says what it is) or `working`. A purpose of the other uses declares none. What is an anchor purpose is the host's classing against the list of record 0049, which a security review settles before the host's first production installation.
- **The block's declaration to the key driver** is `seal.KeyPurposes(wrapping, purposes)`: the wrapping purpose (`ECDH-P384`, `agree`; `wrapping` by default, sluis's name), each signing purpose, and, when a purpose is `UseSignWrapped`, the root: `root` by default (`Options.RootPurpose`, `seal.KeyPurposesRoot` to name it), algorithm `ROOT`, with the operation `decrypt` only, because the block is the server of record 0049 and never encrypts. The data-key purposes and the wrapped purposes are not the key store's: a data key is made by the block and kept only wrapped, and a wrapped pair is made by its minter and kept only as a blob. The host starts its driver with this declaration (the B13 API, [the key port](../../../key/docs/key-port.md#the-declaration-of-purposes)); `seal.New` reads the driver's `Capabilities` and refuses one that does not serve it.
- A call names a purpose of the declaration, of the use the call is for; any other is `invalid_argument`, reason `purpose`.

## Scopes and addresses

- **A scope** says which data key of a purpose a call uses: empty for the installation's own, or a name the host chooses, 1 to 128 of `A-Z`, `a-z`, `0-9`, `.`, `_` and `-`, never `-`. sluis's scopes are its tenants (empty for the boundary's own keys) and its KV stores (sluis 0047: one data key per store); session uses the installation's own. The block never knows what a scope means: a scope is the unit that `Erase` deletes and that a host's rules decide on.
- **An address** is what an envelope is bound to: 1 to 16 parts, each at most 1024 octets, as the host lays them out (sluis: boundary, tenant or `-`, kind, id; session: the session id and the purpose). A value copied to another address, scope or purpose does not open; a value that must move is opened and sealed again.
- **The authorization** of a call is opaque bytes that the block hands to the rules and never reads (sluis's sealed grant).

## The rules

The host supplies the rules ([record 0008](../../../docs/decisions/0008-blocks.md)): `Options.Rules`, asked before every call and for every item of an `Open`, with the operation (`seal`, `open`, `mac`, `sign`, `public_key`, `sign_wrapped`, `revoke_wrapped`, `rotate`, `erase`, `rewrap`, `rewrap_remove`, `mark_compromised`), the purpose, the scope, the address, the label, the generation, the domain and the kid of a wrapped pair, the content of a signature and the authorization, and the caller in the context, which the host's interceptor or socket put there.

- An error refuses the call. A Connect error goes to the caller as it is (sluis answers its own grant refusals); any other is `permission_denied`, reason `rule`.
- The decision says whether the call may **make a missing key** (`MayCreate`). `Seal` and `Mac` of a key that does not exist make it only then; otherwise they are `permission_denied`, reason `create`, so that a caller cannot plant a key for a scope the host never made (sluis's first key of a tenant needs a grant that names the tenant). `Open` never makes a key.
- `seal.AllowAll()` allows everything and makes keys on first need: for tests, and for a host whose one in-process consumer is the only caller.

## The envelope

```text
envelope = version (0x01) | code (1 byte) | generation (4 bytes, big-endian) | nonce (12 bytes) | ciphertext | tag (16 bytes)
aad      = domain | version | code | generation | (u16 length | part) for each part of the address
```

AES-256-GCM under the data key; the nonce is drawn by the library (`cipher.NewGCMWithRandomNonce`), never given by a caller. The domain is the host's (`Options.SealDomain`, `atoom-seal-v1` by default). With sluis's domain, `sluis-seal-v1`, and sluis's address, the bytes are those of sluis key@: the block opens what sluis sealed, and the test vector of sluis is a test of the block (`internal/envelope`). Every failure to open is the one refusal `permission_denied`, reason `open`, whatever the cause.

## Data keys and wraps

- **A data key** is 32 random bytes from the operating system. The block makes it on first need (when the rules allow), keeps it only wrapped, and opens it only in its own memory.
- **A wrap** is the data key wrapped for one recipient: ECDH-ES on P-384 with an ephemeral key, HKDF-SHA384 with an empty salt over `domain | u16 installation | u16 scope ("-" for none) | u16 purpose | u32 generation | u16 recipient`, and AES key wrap (RFC 3394). Making a wrap needs only the recipient's public key; opening one needs its private key, which stays in the key store: the block asks the key port for the ECDH and unwraps. With the domain `sluis-wrap-v1` and sluis's boundary as the installation, the bytes are sluis key@'s (the vector of `internal/wrap`). This is the one wrap method on every installation shape, a card's key-agreement slot, a KMS P-384 key-agreement key or `key/software`, with no symmetric mode ([record 0040](../../../docs/decisions/0040-one-wrap-method-for-the-seal-block.md)).
- **The recipients** are `Options.Recipients`, the host's list of wrapping public keys (sluis: the signed list of its `KeyPlan`), or this instance alone. A recipient's label is the lower-case base32 of the RFC 7638 thumbprint of its key, sluis's label. A key is made only when this instance is among the recipients, because a key it could not open again would be lost with its cache entry (`unavailable`, reason `wrap`).
- **A new key is written with conditional creates**, all its wraps in one transaction. When two instances make the same key at once, one wins and the other discards its key and opens the winner's.
- **A key that exists and is not wrapped for this instance** is `unavailable`, reason `wrap`, until a `Rewrap` of an instance that opens it writes the wrap. The block never makes a second key in its place.

### Wraps in the store

Each wrap is one item of the store port, under the host's prefix (`Options.KeyPrefix`, `seal/` by default):

```text
<prefix>wrap/<scope or ->/<purpose>/<generation>/<recipient>  ->  DataKeyWrap (proto, the fields of sluis's kind)
<prefix>count/<scope or ->/<purpose>/<generation>              ->  SealCounter (the seals reserved from the generation)
<prefix>mark/<scope or ->/<purpose>/<generation>               ->  GenerationMark (the generation is compromised)
```

The value is already ciphertext. A host gives the block a namespace of its own or a prefix that nothing else writes under. The block reads at `linearizable: true`, so a wrap that another instance has just written is seen, and deletes in transactions of at most 100 writes, which every store driver takes.

## Generations, rotation and erasure

- **The current generation** of a purpose and scope is the highest that has a wrap. `Seal` and `Mac` use it (or 1 for a new key); `Open` takes the generation from the envelope, so every older generation keeps opening while its wraps exist.
- **`Rotate`** makes the next generation, with its wraps, and makes it current here. Another instance moves to it when its cached generation ends (the cache's time to live), and both open either. A re-seal of what an older generation sealed is the host's job (the rewrap job of a KV store in sluis 0047 opens and seals again). The block keeps the wraps of the older generations: it erases by scope, not by generation.
- **`Erase`** deletes every wrap of a scope, every generation and every recipient, with the counters and marks of its generations, for the purposes named or every data-key purpose of the declaration. What was sealed under them stops opening, because the wraps were the only route to the keys. A later call that may make a key makes a new one, which opens nothing of the old. A store holds ciphertext only, so an archive of it is unreadable once its wraps age out.
- **Erasure reaches another instance within the cache's time to live**, as built (owner decision B-4 A, 2026-11-22): an instance that did not run the `Erase` stops opening at its next `Rewrap`, at `Forget`, or when its entry ends. A watch of the store's change log would make it immediate; it is not built, because not every store driver keeps a change log (DynamoDB does not).

### Removing a recipient

A host with one recipient per node must be able to drop one: a node taken out, or a card lost. The block does it by the call that adds wraps, so that **one call makes the wraps match the list**: `Rewrap` with `remove_unlisted` set. A host that runs it when its recipients change, and on its timer, needs no other step, and a second run with the same list does nothing.

- **What a pass does.** For each data key this instance opens (every scope, purpose and generation under the prefix that has a wrap for this instance), it writes the wraps that the list's recipients lack, as `Rewrap` always did, and then removes the wraps of every recipient that the list does not hold. Wraps are written before any is removed, so a recipient that stays never goes without. The answer says how many were written (`written`) and removed (`removed`); the fact `wrap.remove` is reported for each.
- **The list is the host's** (`Options.Recipients`), and it is the whole truth: a recipient that is not in it loses its wraps. A host that runs the pass on several nodes gives them the same list; a node whose list still holds a recipient that another node removed writes the wrap again at its next pass, so a removal holds once every node has the new list.
- **Never this instance's own wrap.** The list must hold this instance's key, as for every pass that wraps; a list without it, an empty list or a list of nil keys is refused (`unavailable`, reason `wrap`) and nothing is removed. The own wrap is never among the ones removed.
- **Never a key with no wrap.** A key is only touched when this instance has a wrap of it, and the removals of a key are in one transaction with a condition that this instance's own wrap is still there at the version that was read. If the key was erased, or made again, since the pass read it, the condition fails, nothing of that key is removed, and the next pass looks at it again. A key that this instance has no wrap of is left alone, as is a key whose wrapping for the listed recipients failed in this pass.
- **Not without a list.** A block started with no `Options.Recipients` has itself as the only recipient; removing "every other wrap" would then be a mistake, so the call is refused (`failed_precondition`, reason `recipients`).
- **The host's rules** are asked for `rewrap` first and, when `remove_unlisted` is set, for `rewrap_remove` as well, so a host can let a node write wraps and keep the removal for itself.
- **Store calls.** The removals are `Transact` calls of conditional deletes (a condition on a version and the deletes of that key's other wraps), batched at most 100 operations to a call, conditions included. The block adds nothing to the store port.
- **Not a revocation of what was read.** Removing a wrap stops the recipient from opening a key that it has not yet opened and from opening any generation that is made later (a new generation is wrapped for the list only). It does not take back a data key that the recipient already holds in memory, or a wrap that was copied (a backup of the store). A card that is lost, rather than a node that is retired, is handled by the host as a compromise: remove it from the list, `Rotate` the keys so that new seals go under a generation it never had a wrap of, and re-seal what must be out of its reach before the older generations' wraps age out of every copy.

### The seal limit

AES-GCM with random 96-bit nonces may run at most 2^32 times under one key (NIST SP 800-38D, section 8.3). The block counts the seals of each generation of a seal key in a durable counter and rotates before the limit (owner decision B-2 A, 2026-11-22).

- **The counter is an item of the store** (`<prefix>count/...`), one per generation. An instance reserves **N** seals at a time (`Options.SealReservation`) by a conditional update of the counter, and seals from its reservation until it is used up. So there is one store write per N seals, and the counter is an upper bound of the seals of the generation, counted over every instance.
- **N is 1024 by default.** A seal costs a store write only once in 1024, which is noise beside the store write of the sealed value itself. An instance that stops with a reservation unused loses at most 1024 seals of the generation's budget, a part in two million of the default limit. A smaller N wastes less and writes more; a host with a high seal rate may raise it.
- **The limit is 2^31 seals per generation by default** (`Options.SealsPerGeneration`, at most 2^32): half of the AES-GCM limit, so the chance of a repeated nonce under one key stays below 2^-34.
- **When the counter reaches the limit, the next seal rotates:** it makes the next generation (or finds that another instance made it) and seals there. The rotation is the block's own safety and does not wait for the rules' `MayCreate`. Envelopes of older generations keep opening. The fact is a rotation with the reason `limit`.
- A `Mac` purpose has no nonce and no limit; its `Rotate` is the host's.

### Compromised generations

A generation of a seal key that is declared compromised seals no more (sluis record 0041; owner decision B-2 A).

- **`MarkCompromised(purpose, scope, generation)`** writes a durable mark (`<prefix>mark/...`) after the rules allow it. When the generation was the current one it makes the next, so seals go on under that. A generation that was never made is `invalid_argument`, reason `generation`. A mark is never taken back.
- **The mark is read when the cache refills:** each time an instance opens a key from its wrap, it reads the mark of the key's generation with it, one store read per cache refill. A seal under a marked generation moves to a newer one if one exists, and is refused otherwise (`failed_precondition`, reason `compromised`).
- **How late a mark takes effect.** The instance that marks sees it at once. Another instance that holds the key in its cache seals under the marked generation until its entry ends, its next `Rewrap` (which drops every cached key whose generation is marked), or `Forget`: within `CacheTTL` at the latest, 15 minutes by default and an hour at most. A host that needs it sooner runs `Rewrap` on every instance after a mark, or shortens `CacheTTL`.
- **What the generation sealed still opens.** sluis's rule that its integrity keys (`grant`, `cookie`, `chain`) stop opening at once is the host's: its rules refuse the opens of a marked generation. Re-sealing is the host's job, after which it may erase the scope.

### Moving sluis's wraps

When sluis key@ becomes the host of the block, its existing `DataKeyWrap` items of store@ are **moved once** into the block's layout (owner decision B-3 B, 2026-11-22): each wrap `<purpose>/<generation>/<recipient>` of a tenant becomes the item `<prefix>wrap/<tenant or ->/<purpose>/<generation>/<recipient>` with the same value, and each wrap `secret/<store>/<generation>/<recipient>` of a KV store becomes the item of the scope `<store>`. The bytes of the wraps do not change (the domain `sluis-wrap-v1`, the boundary as the installation), so every value sealed before the move opens after it. The move is sluis's, in the change that makes key@ the host; the block reads only its own layout.

## The cache

- **Opened data keys stay in memory** for `Options.CacheTTL` (15 minutes by default, at most an hour), and so does the current generation of each key. A cached key seals, opens and hashes with no call to the key port, so the key port sees one ECDH per key and time to live, not per value.
- **Opens are shared:** callers that need the same key at once wait for one open, which runs on the first caller's context without its cancellation and under a bound of 20 seconds, so a caller that goes away does not fail the others.
- **The time to live is also the delay of an erasure elsewhere.** An instance that did not run the `Erase` stops opening at its next `Rewrap` (which drops every key whose wrap for it is gone), at `Forget`, or when its entry ends.
- **A recipient that was removed behaves the same way.** The instance that removes the wraps of another keeps its own cache as it was; the removed instance holds the keys it had opened until its next `Rewrap`, `Forget` or the end of its entries (`CacheTTL`, 15 minutes by default, an hour at most), and opens none that it had not opened. Its `Rewrap` drops every cached key whose wrap for it is gone before it looks at the list, so an instance whose own list no longer holds it forgets its keys even though that pass is then refused (`unavailable`, reason `wrap`). A host that retires a node stops it, or calls `Forget` on it.
- The cache holds data keys only, never a wrapping key or an authority key. Go gives no guarantee that a wiped key leaves no copy in the heap, so the wipe is best effort. `Close` wipes the cache and keeps nothing after it.

## Signing

`Sign` asks the rules first (sluis checks what it signs: a TBSCertificate, an SSH certificate body, a JWS signing input), hashes the content for the algorithm (SHA-384 for `ES384`, SHA-256 for `ES256` and `RS256`) and has the key port sign the digest ([record 0016](../../../docs/decisions/0016-the-key-port-signs-digests.md)). The answer carries the DER signature, the raw `r||s` of a JWS for ECDSA (the same octets as the DER field for RS256), the `key_id` of the key port and the algorithm. Envelopes of a signature (a JWS, a certificate) are the host's, or the [`token` block's](../../token/docs/token-block.md), which signs its JWS through this call. A host whose signing purposes sit on different key drivers gives the block one client of them all, [`key/route`](../../../key/route/route.go).

## Signing with a wrapped pair

`SignWrapped` is the block's side of record 0050 ([working keys are wrapped](../../../docs/decisions/0050-working-keys-are-wrapped-and-the-token-blocks-ring-mints-its-own-generations.md)): a signing pair of a scope, made by its minter with `GenerateDataKeyPairWithoutPlaintext` of the key port's root layer and kept by the caller as a blob, is opened in the block's memory and signs there. The key port's `Sign` is not called, and a signature costs no key-service call once the pair is open. The [token block](../../token/docs/token-block.md) signs through the seal block, as record 0020 says, and is the caller that this is for: its server sends the blob, the context (domain `token`, the installation, the scope, the purpose and the generation as a `uint64`), the kid, the algorithm and the content, and holds no root of its own. At its start it reads `Capabilities` and refuses a seal block whose declaration of the purpose is not `sign_wrapped`, class `working`, with the ring's `interval_seconds` and an `overlap_seconds` of no more than a few seconds (`token.SealOverlap`, a clock-skew allowance: the ring signs only inside the generation, so a longer overlap would only lengthen the time that a copied or revoked blob can sign here) (failed_precondition, reason `seal_purpose`); the installation is not in `Capabilities`, so one that is not the block's shows at the first call as `invalid_argument`, reason `blob`.

**The request** names the purpose, the five fields of the context the blob was made with (`scope`, `domain`, `installation`, `generation`, and the `purpose`, which is the request's), the blob, the **kid** the caller expects, the algorithm and the content. The block holds no record of pairs: the caller keeps the blobs, the public keys and the ring.

- **The context is the key port's, one type for every caller.** `scope`, `domain`, `installation` and `purpose` are each 1 to 1024 octets of anything, and the `generation` is a `uint64`: the rule of `EncryptionContext` in the key port, kept in one function, `purpose.ValidateContext` of `key/purpose`, which the block and the AWS KMS driver use and which the token block's ring takes up next, so that a scope that one of them takes is a scope of the others. (The scope of `Seal`, `Mac` and `Erase`, a data-key scope, is a narrower thing: `[A-Za-z0-9._-]` of 1 to 128; a wrapped pair's scope is not that.)
- **The window.** A pair signs only inside the window of its generation, which the block works out from the generation and the purpose and from nothing the caller says, as the token block's ring does: the generation is `unix_ms / interval_ms`, it starts at `generation * interval_ms`, and it signs until `Overlap` after its end. The purpose declares both: `Purpose.Interval` (a day when 0, whole seconds, one second to 366 days; record 0050's daily generation) and `Purpose.Overlap` (0 when 0, whole seconds, at most the interval): how long after its generation ends a pair may still sign, so that a token minted just before the turn of the ring can be signed for a little longer. They are for `UseSignWrapped` only, and `Capabilities` says them (`interval_seconds`, `overlap_seconds`). A generation that has not started, or ended more than `Overlap` ago, is `failed_precondition`, reason `generation`, field `generation`, **before the rules and the root are asked**, on every call and on every retry, whatever the cache holds: an open pair stops signing at the end of its window, and its entry ends there too.

- **The kid** is the RFC 7638 thumbprint of the pair's public key, the base64url of its SHA-256 (43 octets), the `thumbprint` rule of record 0020. The block computes it from the key it opened and refuses a pair that is not the one named: the caller learns which key it is signing with, and a blob swapped for another pair's does not sign.
- **The algorithm** is `ES256` or `ES384`, the algorithm the host declared for the purpose, and the curve of the opened key must be its curve (P-256 and P-384). The block hashes the content (SHA-256 or SHA-384), signs the digest, **verifies its own signature under the opened key** and only then answers, with the DER and the raw `r||s` of a JWS, the kid and the algorithm. A signature that does not verify is `internal`, reason `key`, and none leaves.
- **The installation** of the context is the block's own (`Options.Installation`); a request that names another is refused before the root is asked. The block asks the root for `Decrypt` only, under the purpose `Options.RootPurpose` and the context `domain`, `installation`, `scope`, `purpose` and `generation` exactly as the request gave them. No field of the context may be empty. The root's answer carries the id of its key (`key_id`); the block holds it to `Options.RootKeyID` when the host gave it (the key's ARN for AWS KMS) and otherwise to the first id it saw, and an answer from another key is refused (`failed_precondition`, reason `root`) and its plaintext cleared, so a block pointed at another root does not sign with that root's pairs. And `seal.New` refuses a key store that lets the block `encrypt` under the root: the root is declared for `decrypt` only, so a leaked block cannot make a pair.

### Who decides, and in what order

1. **The form of the call**, with no key and no root: the purpose must be a `UseSignWrapped` purpose of the declaration, so a purpose that signs through the key store (an anchor purpose) and every other purpose is `invalid_argument`, reason `purpose`; then the context (`purpose.ValidateContext`), the installation, the blob, the kid, the algorithm and the size.
2. **The window**: the generation against the block's clock, as above. A refusal asks neither the rules nor the root.
3. **The set of refused pairs**: a pair that `RevokeWrapped` named, whose generation's window has not ended, is `failed_precondition`, reason `revoked`, field `kid`. A refusal asks neither the rules nor the root: nothing is opened, so a blob that was copied is not opened again.
4. **The host's rules**, on **every call**, with `Op` `sign_wrapped`, the purpose, the scope, the generation, the domain, the kid, the content, the authorization and, in the context, the caller. This is the same hook as `Sign` and `Erase`, and it is asked whether or not the pair is cached, so a rule that refuses a scope, a caller or a revoked kid stops the call at once, whatever the cache holds. A refusal is the end: **the root is never asked, and nothing is opened or signed.**
5. **The pair**, from the cache or opened through the root (`Decrypt`). A pair that the call finds wiped between the lookup and the use (a `Forget`, an `Erase`, a `RevokeWrapped` or its time to live landed there) sends the call round again from the window: **the retry asks the window, the set and the rules again**, up to three attempts.
6. **The kid and the curve**, against the opened key, on a cache hit as on a miss. A pair that fails either check is wiped and **never put in the cache**.
7. **The signature**, and its check.

The rules are where a host says who may sign for a scope. The root's key policy is the second line (record 0049: the block's role may `Decrypt` and never `Encrypt`, so it cannot make a key), and the context's conditions in that policy limit which installation a role opens.

### The opened pair in memory

- **The cache** keeps an opened pair for `Options.WrappedKeyTTL`: 15 minutes by default, at most an hour, **and not past the end of its window** (the generation's end and the purpose's `Overlap`), whichever comes first. A cached pair signs with no call to the root, so the root sees one `Decrypt` per pair and time to live, never one per signature.
- **The key of an entry is the whole context and the blob**: the domain, the installation, the scope, the purpose and the generation, and the SHA-256 of the blob. A call that differs in any of them never meets another call's pair: it goes to the root, which refuses it (`invalid_argument`, reason `blob`), and a refusal puts nothing in the cache. The kid is checked against the opened key on every call, so a cached pair does not sign for a kid that is not its own.
- **Opens are shared:** callers that need one cold pair at once wait for one `Decrypt`, which runs on the first caller's context without its cancellation and under a bound of 20 seconds.
- **An open that a wipe overtakes is not kept.** A `Forget`, a `Close` or an `Erase` of the pair's scope marks every open that is under way (for `Erase`, those of the scope and the purposes it drops) as stale before it drops the cache, and an open that finishes stale puts nothing in the cache and clears its key: the callers that waited on it are refused, `unavailable`, reason `stale`, and the next call opens the pair again, after asking the rules again. A wipe that lands **before** an open has started is caught the same way: each call reads a wipe epoch (a counter that every `Forget`, `Close`, `Erase` of a wrapped purpose and `RevokeWrapped` raises) before it asks the rules, and the open starts stale if the epoch moved since, so a wipe that fell between the cache miss and the start of the open does not leave the pair cached either. The epoch is the block's, not the scope's: a wipe of another scope that lands in that gap also makes the open refuse once with `stale`, which the caller retries. So a wipe never leaves a pair behind it, and no cold open of up to 20 seconds can put one back.
- **The DER is zeroed after it is parsed.** The PKCS#8 DER that `Decrypt` answers is cleared as soon as the key is parsed. What stays is the parsed key, whose private scalar the block zeroes when the entry ends: at its time to live, at `Forget`, at `Close`, when `Erase` of its scope runs on this instance, and when the cache is full (the entry that expires first goes). Go gives no guarantee that no copy of the bytes lives elsewhere, so the wipe is best effort, as for the data keys. After `Close` a pair is not kept: each call opens it. **The wipe is asynchronous**: it runs in a goroutine of its own, so a pair that was dropped is out of the cache at once, and its scalar is zeroed a moment later, which may be after `Forget`, `Erase` or `Close` has returned, and a call that already holds the entry may still sign with it until then. And **where the block runs behind a socket** (a connect server), the content to sign and the signature pass through the connect buffers of the transport, which hold the plaintext of the request until the garbage collector reuses them; the wipe reaches the pair's key and no buffer. Both are the limit of the best effort of this section, and a host that cannot accept them serves the block in its own process.
- **`Erase`** names each purpose that it drops to the rules: with no purposes it names every data-key purpose and every wrapped purpose of the declaration, and the rules decide on each one, wrapped ones too, so a host whose purposes are all wrapped is still asked. **One refusal refuses the whole call**: nothing is erased, and no opened pair is dropped. It then drops the opened pairs of the scope and the wrapped purposes named from this instance. The blobs are the caller's, so the caller deletes them (record 0050); another instance drops its entries at its time to live or at `Forget`. **The scope is checked by the rule of each purpose the call names**: for a data-key purpose, the data-key pattern (empty, or `[A-Za-z0-9._-]`, 1 to 128, never `-`); for a wrapped purpose, the key port's context rule (`purpose.ValidateContext`, 1 to 1024 octets of anything), so a pair whose scope is `a:b` is erased. One purpose that cannot take the scope refuses the whole call (`invalid_argument`, reason `scope`, before the rules, with nothing erased or dropped). **With no purposes named the call names every data-key and wrapped purpose of the declaration, so the scope must suit every kind the declaration has**: a host that declares both kinds cannot erase a scope like `a:b` without naming the wrapped purposes, which is the reading that fails closed (a scope is never erased for some purposes and left for others).
- **Revocation** is `RevokeWrapped` ([below](#revoking-a-wrapped-pair)), called on each instance. A host's rules may also refuse a kid (the rules see it on every call). `Forget` wipes every opened pair at once but is not a revocation: a call that holds the blob opens the pair again. The window of the generation is the longest an instance that was not told signs with a revoked pair, and the time to live is the longest it keeps one open.
- **A process that holds opened keys follows record 0049's rules** (no core file, locked key pages, no debug endpoint). That is the host's main, and it is not done by this block.

### Revoking a wrapped pair

A pair that its owner has revoked or retired must not sign here, and dropping the opened pair is not enough: a caller that still holds the blob would make the block open it again. `RevokeWrapped` names the pair without its blob, by the `purpose`, the `scope`, the `generation` and the `kid`, with the `authorization` that the other calls carry, and answers an empty response. The [token block](../../token/docs/token-block.md#the-wrapped-pair-ring)'s server calls it when a wrapped pair is revoked or retired. The order is fixed:

1. **The form**, by the rules of `SignWrapped`: a `UseSignWrapped` purpose (`invalid_argument`, reason `purpose`), a scope by the key port's context rule (`invalid_argument`, reason `context`), a kid of the form of a thumbprint (`failed_precondition`, reason `key`) and a generation whose window the block can work out (`failed_precondition`, reason `generation`). A generation that has not started is taken, so that a pair made ahead can be revoked.
2. **The host's rules**, with `Op` `revoke_wrapped`, the purpose, the scope, the generation (`PairGeneration`), the kid (`KeyID`) and the authorization, gated like `Erase`. A refusal is the end: nothing is dropped and nothing is stored.
3. **The set of refused pairs.** The block keeps a set, in memory, keyed by the purpose, the scope, the generation and the kid. Each entry ends where the generation's window ends: the start of the generation, the interval and the overlap, the end that `SignWrapped` holds the generation to. So the set holds only pairs of the windows that are open, and nothing cleans it but the calls themselves: an entry that has ended is removed when a later revocation is stored. A revocation of a generation whose window has already ended is accepted and stores nothing, because `SignWrapped` refuses that generation already. `SignWrapped` looks the pair up right after the window check, before the rules and the root: a refused pair is `failed_precondition`, reason `revoked`, and **the root is not asked**.
4. **The opened pairs.** Every opened pair of the cache that holds the kid under that purpose, scope and generation is dropped and its scalar wiped, and every open of it that is under way is marked stale (and the wipe epoch moves on, as for a `Forget`), so a `RevokeWrapped` that lands while the pair is being opened leaves nothing cached: the call that was opening it is refused, `unavailable`, reason `stale`, and the next is `revoked`. The set is stored before the opens are marked, and a call reads the epoch before it looks in the set, so a call cannot get past both.

Another kid of the same purpose, scope and generation is not touched, and neither is the same kid under another scope (a blob opens only under its own context).

Two limits, which a host must hold to:

- **The set lives in memory.** A restart of the block forgets it. A blob that was copied can then sign again until its generation's window ends, which bounds the exposure (the generation and the overlap, a few seconds for the token block's purposes). Because a copied blob signs here whenever its holder may call `SignWrapped`, **the host's rules must admit `sign_wrapped` only for the identity of the token server**: a holder of a blob that can call the block itself signs around the token block, its ring and its revocation. The rules should admit `revoke_wrapped` for the same identity.
- **A list of revoked kids held in the host's rules was considered and rejected.** It would put state in the rules, which are a decision on the request and nothing else, state that must survive a restart and be the same on every instance, which is the ring's job. The block's set is small, bounded by the windows and, for a pair that must stay refused past a restart, backed by the ring that the token block's server reads before every signature.

## Refusals

Every refusal is a Connect error with the `Refusal` detail of [common](../../../common/docs/refusal.md): a reason from this closed list and the path of the field at fault, never a value.

| Code | Reason | When |
| --- | --- | --- |
| `invalid_argument` | `purpose` | a purpose the host did not declare, or one of another use (`Rotate` of a purpose whose caller names the generation included) |
| `invalid_argument` | `scope` | not a scope of a data key (`[A-Za-z0-9._-]`, 1 to 128), or, for an `Erase` that names a wrapped purpose, not 1 to 1024 octets; `SignWrapped` has none of this refusal, its scope is a context field |
| `invalid_argument` | `address` | no part, more than 16, or a part longer than 1024 octets |
| `invalid_argument` | `items` | an `Open` of no item or of more than 64 |
| `invalid_argument` | `label` | a `Mac` label that is empty or longer than 1024 octets |
| `invalid_argument` | `generation` | a generation for a purpose that takes none, or none for one that needs it, or a mark of a generation never made |
| `invalid_argument` | `size` | a plaintext, an input or a content above 1 MiB |
| `invalid_argument` | `context` | `SignWrapped`: a scope, a domain or an installation that is empty (the context has no empty field), or one over 1024 octets (the rule of the key port, `purpose.ValidateContext`); the field is the one at fault |
| `failed_precondition` | `generation` | `SignWrapped`: the generation's window has not started, or ended more than the purpose's `Overlap` ago (checked before the rules and the root; the window is the purpose's `Interval` and `Overlap`) |
| `invalid_argument` | `blob` | `SignWrapped`: no blob or one over 8192 octets, an installation that is not the block's, a blob that does not open under the root and the context (another context, another root or a changed blob: the root cannot tell them apart), or one that opens to something that is not a P-256 or P-384 private key |
| `invalid_argument` | `algorithm` | `SignWrapped`: not `ES256` or `ES384`, or not the algorithm the host declared for the purpose |
| `failed_precondition` | `key` | `SignWrapped`: the kid is not a thumbprint, or the opened key is not the key of the kid |
| `failed_precondition` | `algorithm` | `SignWrapped`: the opened key's curve is not the algorithm's |
| `internal` | `key` | `SignWrapped`: the signature the block made does not verify under the opened key, or it does not convert; nothing is answered |
| `permission_denied` | `open` | an envelope that does not open, for any reason |
| `permission_denied` | `rule` | the host's rules refused (or the rules' own refusal, as they gave it) |
| `permission_denied` | `create` | the key does not exist and the rules did not allow the call to make it |
| `failed_precondition` | `compromised` | the current generation is marked compromised and no newer one exists |
| `failed_precondition` | `recipients` | a `Rewrap` that removes wraps, and the host gave the block no list of recipients |
| `unavailable` | `wrap` | the key is not wrapped for this instance yet, or this instance is not among the recipients |
| `unavailable` | `store`, `key` | the store port or the key port did not answer |
| `unavailable` | `root` | `SignWrapped`: the root layer of the key port did not answer (down, or the key policy refused the block's role, or the host declared no root for decrypt) |
| `failed_precondition` | `root` | `SignWrapped`: the root answered with the id of another key than the block's (`Options.RootKeyID`, or the first id it saw) |
| `unavailable` | `stale` | `SignWrapped`: a `Forget`, an `Erase` of the scope, a `RevokeWrapped` of the pair or a `Close` came while the pair was being opened; nothing is kept, and the call may be made again |
| `failed_precondition` | `revoked` | `SignWrapped`: `RevokeWrapped` named the pair, and its generation's window has not ended (checked after the window and before the rules and the root) |

`RevokeWrapped` has the refusals of the form that `SignWrapped` has (`purpose`, `context` for the scope, `key` for the kid, `generation`) and `permission_denied`, reason `rule`, when the host's rules refuse it.

`SignWrapped` is also `invalid_argument`, reason `purpose` for a purpose that is not a `UseSignWrapped` purpose of the declaration, the purposes that sign through the key store (the anchor purposes) among them; `invalid_argument`, reason `size` for a content above 1 MiB; and `permission_denied`, reason `rule` when the host's rules refuse it. It has no reason `scope`: its scope is a context field, and `context` is its refusal. Every refusal that comes after the rules has asked the root at most once, and every refusal before them (the form, the window) asked it never.

## The facts

`Options.Observe` receives the block's facts, with no value and no key in them: a data key made (with the number of its wraps), a wrap written for a recipient, a wrap removed because its recipient is no longer listed, the wraps of a scope erased, a rotation (with the reason `limit` or `compromised` when the block rotated on its own), a generation marked compromised, a wrapped signing pair opened through the root (`wrapped_pair.open`, with the purpose, scope and generation (`Event.PairGeneration`, a `uint64`), never the blob or the key), a wrapped pair refused (`wrapped_pair.revoke`, with the same fields), and every refusal with its reason. A host that keeps audit facts emits them; sluis's are audit facts of key@.

## The kit

The kit (package `conformance`, command `seal-conformance`) speaks the contract only. It declares its own purposes (`conformance.Purposes()`: two seal purposes, a mac purpose of each kind, a signing purpose for each algorithm), its own seal limit (`conformance.SealsPerGeneration`, 64, with reservations of `conformance.SealReservation`, 8, so that it can seal past it) and its own rules (`conformance.Rules()`: a scope that starts with `kit-refused-` is refused, one that starts with `kit-nocreate-` may make no key), and writes under scopes of its own run, so it can run again against the same store.

| Case | What it holds the block to |
| --- | --- |
| `capabilities` | the kit's purposes are served as declared; the recipient is a label |
| `seal_open_round_trip` | every value comes back as it was, empty and 64 KiB included, in a host's scope and the installation's |
| `bound_to_its_address` | another part, a part fewer or more, parts run together, another scope or purpose: `permission_denied/open` |
| `a_changed_envelope_does_not_open` | any byte changed, or the envelope cut short: `permission_denied/open` |
| `a_fresh_nonce_each_seal` | no two seals share a nonce |
| `open_is_batched_all_or_none` | 64 items in order; one bad item refuses the batch; 0 or 65 are `invalid_argument/items` |
| `each_scope_has_its_own_key` | an envelope of one scope does not open in another; two scopes hash apart |
| `mac_is_keyed_and_bound_to_its_label` | 48 octets, the same for the same input, apart for another label, a moved label, another input or purpose; bad labels and generations refused |
| `mac_by_the_callers_generation` | one generation hashes the same, two apart, none is refused |
| `rotate_seals_under_a_new_generation_and_the_old_opens` | the next generation seals, both open, a mac purpose hashes apart after it, a caller-generation purpose has no rotation |
| `erase_makes_a_scope_unreadable` | the erased scope does not open, another does, a new key opens nothing of the old |
| `the_hosts_rules_decide` | a refused scope is `permission_denied/rule`, a scope with no right to make a key is `permission_denied/create`, an open makes no key |
| `sign_verifies_under_the_public_key` | each algorithm verifies in DER and raw form under the public key, with the same `key_id`, and not over other content |
| `what_is_not_a_call_is_refused` | the refusals of the table above, with their reasons |
| `sign_wrapped_refuses_what_is_not_a_wrapped_purpose` | `SignWrapped` is served, and a purpose that is undeclared, a seal or mac purpose or one of the kit's signing (anchor) purposes is `invalid_argument/purpose` |
| `seals_rotate_before_the_limit` | 193 seals in one scope use at least four generations, never go back a generation, never make more than the limit under one, and all open |
| `a_compromised_generation_seals_no_more` | after the mark the next generation seals and the marked one does not, and what it sealed opens; a mark of a generation never made, of a mac purpose or in a refused scope is refused |
| `rewrap` | a pass succeeds |

The kit declares no wrapped purpose: a wrapped purpose needs a root in the key driver's declaration, and the memory driver `key/software` has none. What `SignWrapped` does over a root is in the block's own tests, over a stand-in of the root (an AES-256-GCM key with the context as associated data): the signature under each algorithm and its kid, every refusal of the table above, the window of a generation (a retired and a future generation refused before the rules and the root, the overlap, the boundary to the millisecond, a generation past 2^32), the rules asked on every call and on every retry, and before the root, no root call on a refusal, the cache per context and blob, its time to live and the end of its window, `Forget`, `Erase` and `Close`, an open that a `Forget`, an `Erase` or a `Close` overtakes (a blocking stand-in of the root), the rules' refusal of an `Erase` of wrapped purposes, one open for many callers, the root's key id, a root that allows `encrypt`, a pair that failed the kid or curve check and is not kept, the declaration (class, algorithm, interval, overlap, root) checked at the start, and the zeroing of a wiped pair.

What the kit cannot test is in the block's own tests: the counter reserved N at a time, two instances sharing one limit, a mark reaching another instance at its `Rewrap`, a mark with no newer generation, the erasure of counters and marks, several instances and their recipients, a rewrap for a recipient added later, the removal of the wraps of a recipient that left the list (its idempotence, the guard of the own wrap, the refusals, the batches), an erasure seen by another instance, one ECDH per key and time to live, a port that does not answer, the facts, the rules' own refusals, the options.

`just conformance` runs the kit over the memory drivers of the two ports, `key/software` and `store/memory`, each behind the socket of its thin main, with the block hosted in the kit's process and called in-process (`tools/scripts/conformance-seal.sh`). The block's tests run it over in-memory stand-ins.

## Hosting the block

A host builds `seal.Options` (with its seal limit, or the defaults, and for a wrapped purpose its `RootPurpose`, the `RootKeyID` it knows, and the `Interval` and `Overlap` of its generations), starts its key driver with `seal.KeyPurposes` (which holds the root for `decrypt` only: the minter is another process with its own declaration), calls `seal.New` and serves `Block.Handler()`: in its process through `socket.InProcess`, or on a socket through `socket.Serve`. It runs `Rewrap` on a timer, after a change of its recipients (with `remove_unlisted` when it keeps the wraps matched to its list) and after a `MarkCompromised`, and `Close` at its end. A consumer in another language reaches the block over a socket ([record 0008](../../../docs/decisions/0008-blocks.md): one implementation, in the language of its main host). No thin main is released yet; a host serves the block itself.
