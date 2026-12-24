# The token block

`atoom.token.v1alpha1.TokenService`: compact JWS of a host's claims, signed by purpose through the seal block; the key set of the current key of each purpose and of the public keys the host hands in; the verification of a token against those keys; and, for a purpose that has one, the rotation ring of its keys. The contract is [token.proto](../proto/atoom/token/v1alpha1/token.proto). This page states its rules in prose, and the kit holds every implementation to them.

It is the second block ([record 0008](../../../docs/decisions/0008-blocks.md)), steps B8a and B8b of the [plan](../../../docs/plan.md); its shape is [record 0020](../../../docs/decisions/0020-the-token-block-is-stateless.md), and its ring [record 0024](../../../docs/decisions/0024-the-rotation-ring-of-the-token-block.md). It serves what its two first consumers have in common:

- **sluis's `signer`** issues ID tokens and access tokens: ES384, RS256 for a named audience, kid the RFC 7638 thumbprint, and an `x5c` chain when its CA certifies the key.
- **session** signs the `private_key_jwt` client assertion and the identity header: ES256, kid the key port's `key_id`, each purpose on its own key driver.

Two records add to this, and the page says where: every purpose declares its **class** ([record 0049](../../../docs/decisions/0049-keys-that-never-leave-a-store-and-the-rules-for-processes-that-hold-opened-keys.md); [Purposes](#purposes)), and a ring of a working purpose may **mint its own generations** as wrapped pairs ([record 0050](../../../docs/decisions/0050-working-keys-are-wrapped-and-the-token-blocks-ring-mints-its-own-generations.md); [the wrapped-pair ring](#the-wrapped-pair-ring)).

What each keeps:
- its claims rules;
- its HTTP endpoint for the key set and that endpoint's cache;
- session's 30-second reuse of an identity header;
- the facts its ring rests on: its cache budget, its tokens' lifetimes, who may revoke, and when a key counts as published.

## What it is built from

| Dependency | What the block asks of it |
| --- | --- |
| the [seal block](../../seal/docs/seal-block.md) | `Capabilities` at the start; `PublicKey` of each signing purpose; `Sign` of a JWS signing input, which seal hashes for the algorithm and has the key port sign ([record 0016](../../../docs/decisions/0016-the-key-port-signs-digests.md)); and, for a server of a wrapped-pair ring, `SignWrapped` of the active generation's blob, which seal opens under its own root and signs in its own memory ([record 0050](../../../docs/decisions/0050-working-keys-are-wrapped-and-the-token-blocks-ring-mints-its-own-generations.md)) |
| the store port | for a purpose with a ring: `Get` and `Transact` of one item per ring, with the version guard |
| the key port's [root layer](../../../key/docs/key-port.md#the-root-layer) | for a **minter** of a wrapped-pair ring only: `Capabilities` at the start and `GenerateDataKeyPairWithoutPlaintext` of a ROOT purpose. Never `Decrypt` and never `Sign`: the token block opens no pair. A server holds no client of the key port |
| the host | the purposes, the rules, where the facts go, and for a ring the store, its node and the clock |

The block signs through seal, not through the key port directly:
- the host of seal sees every signing input with its rules (sluis key@ checks that what it signs is a JWS of the expected shape);
- the key stays behind the one process that holds the key driver.

A host whose purposes sit on different key drivers puts [`key/route`](../../../key/route/route.go) in front of them and gives seal that one client. session does this: its client assertion key is a file and its identity key is in AWS KMS.

## The calls

| Call | What it does |
| --- | --- |
| `Capabilities` | the purposes the host declared, each with its algorithm, its types and its kid rule |
| `Sign` | a compact JWS of the claims by the key of a purpose, of one of its types |
| `KeySet` | the JWK Set of the current keys of the purposes named (every purpose when none is named), then the host's keys |
| `Verify` | checks a compact JWS against the current keys of the purposes named and the host's keys, and gives back the claims, the kid, the type and the purpose |
| `Ring` | the ring of each ring purpose named: its keys with their states and times, and the kid this instance signs with; nothing is written |
| `Reconcile` | applies the ring's rules now and answers the rings and what changed: a host's loop calls it, so an idle ring moves on time |
| `Revoke` | revokes a kid of a ring purpose, at once and for good |
| `ConfirmPublished` | the host's statement that every published copy of the key set has these kids since a time |

## Purposes

- **Its class** (`Purpose.Class`, [record 0049](../../../docs/decisions/0049-keys-that-never-leave-a-store-and-the-rules-for-processes-that-hold-opened-keys.md)) is `ClassAnchor` or `ClassWorking`, and **there is no default**: the zero value is no class, and `token.New` and `ParseDeclaration` refuse a purpose declared without one, before anything else is read.
  - **`anchor`** is a purpose whose keys other parties rely on as trust anchors, such as the installation's own issuer signing keys. It signs only with a key that never leaves its store: a key of the key port, which the seal block has the key port `Sign`. It **refuses a wrapped-pair source** when it is declared (the declaration check fails and the host does not start), and no option allows one.
  - **`working`** is a purpose of per-scope working signing pairs, such as a web-session service's client assertion or identity header. Its ring may mint wrapped pairs. A working purpose may also still sign with a key of the key port, as a host does while it moves off per-purpose KMS keys; the class refuses nothing there.
  - The host classes its purposes against the list of record 0049; the block holds it to the declaration and does not decide the line. A security review settles it before a host's first production installation.
- **A purpose** is a signing purpose (`seal.UseSign`) of the seal block that the host gives the block. `token.New` reads seal's `Capabilities` and refuses a purpose seal does not serve for signing. It takes the algorithm (`ES384`, `ES256` or `RS256`) from seal; a host that names the algorithm must name seal's. A purpose with a wrapped-pair ring is the exception: the seal block serves it as a `sign_wrapped` purpose of the same name (class `working`, with the ring's interval and an overlap of a few seconds at most, `token.SealOverlap`), not as a signing purpose of a key of the key port; it names its algorithm (`ES256` or `ES384`), and a server's `token.New` checks the seal block's declaration of it (see [the wrapped-pair ring](#the-wrapped-pair-ring)).
- **Its types** are the values of the `typ` header it signs. Each is 1 to 64 of `A-Z`, `a-z`, `0-9`, `.`, `+`, `_` and `-`, starting with a letter or a digit. Examples: sluis's `JWT` and `at+jwt`, session's `JWT` and `session-identity+jwt`. A `Sign` of another type is refused. Several types on one key are the host's choice; one key per type keeps a verifier from taking one kind of token for another.
- **Its kid rule**:
  - `KidKeyID` (the default) is the key port's `key_id` as it is. That is session's rule and the consequence of record 0016. On AWS KMS the kid carries the key ARN.
  - `KidThumbprint` is the RFC 7638 thumbprint of the key, base64url without padding. That is sluis's rule, and what its standards page claims. A purpose with a wrapped-pair ring must declare it (a wrapped pair has no `key_id` of a driver).
- **Its ring**, when it has one (`Purpose.Ring`): below.
- **`token.SealPurposes(purposes)`** is the block's declaration to a seal block that a host starts for it: a signing purpose for each purpose (for a ring, one for each of its slots), with its algorithm, and for a purpose with a wrapped-pair ring one `seal.UseSignWrapped` purpose of its own name, class `working`, with the ring's interval and its overlap (rounded up to whole seconds). The host adds its own seal purposes, and starts its key driver with `seal.KeyPurposesRoot` of the whole list and the root that **`token.SealRoot(purposes)`** names (the one `Wrapped.Root` that the purposes share, declared with `decrypt` only).

## The token

```text
token  = base64url(header) "." base64url(claims) "." base64url(signature)
header = {"alg":"<the purpose's algorithm>","kid":"<the kid>","typ":"<the type>"}
```

- **The header** is exactly `alg`, `kid` and `typ`, in that order, with no white space and no HTML escaping. It carries no `jwk`, `jku`, `x5c` or `crit`: a verifier finds the key by its kid in the key set.
- **The payload is the claims' own bytes.** The block checks that they are one strict JSON object:
  - UTF-8;
  - no escape of a lone surrogate;
  - no member name twice in any object, at any depth;
  - nothing after the object but white space;
  - at most 64 KiB.

  Then it signs exactly those bytes, so what the host checked is what is signed. The block never reads a claim: `iss`, `aud`, `exp`, `jti` and the rest are the host's.
- **The signature** is the raw `r||s` for ECDSA (RFC 7518, section 3.4), or the PKCS#1 v1.5 octets for RS256 (section 3.3). Seal makes it.
- **Before it answers, the block verifies the signature** under the purpose's public key. A signature that does not verify, or one from another algorithm, is refused (`internal`, reason `key`).
- **The public key is kept between calls.** The block reads it at the start and again for every `KeySet`. When the `key_id` of a signature is not the kept key's (the key changed behind the block), the block reads the key again and signs once more under the new kid. If the key still does not match, the call is refused with `key`. A token therefore never carries a kid that is not its key's.

## The ring

A purpose with a ring ([record 0024](../../../docs/decisions/0024-the-rotation-ring-of-the-token-block.md)) keeps its keys in one item of the store port: a key published before it signs and kept after it stops, a key per node, revocations. A purpose without one is as above: its key set is its current key.

**Slots.** A slot is a signing purpose of the seal block that holds one key of the purpose on this node (`Ring.Slots`; none is the purpose's own name). `Ring.Current` is the slot whose key is to sign (the first when empty). Only its key joins the ring; another slot's key is used only while the ring holds it as `active`. The host rotates with a key published before it signs by putting a new key in a spare slot and making it current, and keeps the old key in its slot until the new one signs. With one slot, a rotation is a restart onto a new key. **A ring of slots takes a limited number of revocations**: the revoked keys of its slots are never forgotten (a slot on another node may still hold the key), and each keeps its kid, its `key_id` when that is not the kid, and about 30 octets more, so the item (`MaxRingItem`, 256 KiB) is full after about 500 revocations when the kids are of the longest (`MaxKid`, 512 octets), about 1,000 with kids of about 230 octets and about 2,000 with kids of about 100; then a write that adds a key fails (`unavailable`, reason `ring`), and the host gives the purpose another `RingPrefix` ([record 0056](../../../docs/decisions/0056-a-process-that-hosts-a-seal-block-hardens-and-the-token-ring-keeps-its-limits.md)).

**States.** A key moves one way; `revoked` is reachable from any state and is terminal.

| State | In the key set | Signs | `Verify` accepts it |
| --- | --- | --- | --- |
| `pre_published` | yes | no | no |
| `active` | yes | yes, on its own node | yes |
| `retiring` | yes | no | yes |
| `dropped` | no: a tombstone, its kid and times | no | no |
| `revoked` | no | no | no |

**The rules**, applied at every call that reads the ring and by `Reconcile`:

1. The current slot's key joins when the ring has neither it nor a tombstone or revocation of its kid or `key_id`. It joins `active` when no key of the ring is `active` (the shortcut), when the node has no key in the ring and every key joined less than `Ring.Bootstrap` ago (a first deploy), or with `Ring.AtOnce` when this node holds no other `active` key (a restart rotation); otherwise `pre_published`. With `Ring.Confirm` a key always joins `pre_published`: the shortcut promotes it once the host confirmed it, the first-deploy window does not apply, and `AtOnce` is refused.
2. A `pre_published` key becomes `active` on its own node, as the current slot's key, after `Ring.Lead`: from when it joined, or with `Confirm` from its first confirmation. The shortcut promotes it at once.
3. Once the current key is `active`, the node's keys that joined before it became active retire: a `pre_published` one at once, an `active` one after `Ring.Overlap` (the replicas of the node not yet restarted keep signing with it meanwhile).
4. A `retiring` key is dropped after `Ring.Retain`, by any node. At most `MaxDropped` (256) tombstones are kept; the oldest drop goes first, with a fact. A write that would take the item past `MaxRingItem` (256 KiB) forgets the oldest tombstones first, one at a time, each with the fact `forgotten`, and fails (`unavailable`, reason `ring`) only when no tombstone is left ([record 0056](../../../docs/decisions/0056-a-process-that-hosts-a-seal-block-hardens-and-the-token-ring-keeps-its-limits.md)).
5. Each node moves only its own keys (`Options.Node`); drops and revocations are any node's.
6. The key that signs is the current slot's `active` key, or else another slot's. With none, `Sign` is `unavailable`, reason `not_active`.

**Timing.** The host gives `Ring.CacheMaxAge` (the longest a copy of the published key set may be cached: its `max-age`, an edge copy, a verifier's refetch, the skew) and `Ring.TokenLifetime` (the longest token, with the skew). `token.New` refuses `Lead < CacheMaxAge` and `Retain < TokenLifetime`, and either figure at 0. There are no defaults.

**The item.** `Options.Items` is the store, `Options.RingPrefix` (`token-ring/` by default) and the purpose's name its key, a protobuf `RingState` its value. It is written with the version guard (`absent`, then the version read; a lost race reads and plans again, three times), and read linearizable at every call that needs it, so a revocation stops every instance's next signature; a ring that cannot be read or written refuses the call, `unavailable`, reason `ring`. The readers of a ring call the block, not the store. The block keeps each slot's public key between calls and reads a slot again when a signature's `key_id` is not the kept one.

**Revocation and confirmation.** `Revoke(purpose, kid)` takes a key out of the key set and out of `Verify` at once, for good; a kid the ring does not hold is recorded too, so the key never joins. Revoking the key that signs leaves the node with nothing to sign until a replacement joins, which the shortcut makes `active` at once. For a wrapped pair, a server's `Revoke` also tells the seal block to refuse the pair (see "Revoking and retiring a pair" below), and fails when the seal block does not take it.

**What a revocation keeps, and its bound** ([record 0056](../../../docs/decisions/0056-a-process-that-hosts-a-seal-block-hardens-and-the-token-ring-keeps-its-limits.md)). A `Revoke` of a kid that the ring holds is always taken: it adds no entry, and the entry is made small. It keeps the kid, the `key_id` when it is not the kid (a key is found by its `key_id`, and else by its kid, so the key does not join again), the algorithm, the times and, for a wrapped pair, the generation; the public key, the blob, the node, the slot and the confirmation go. A slot key's entry is marked with the source `KEY_SOURCE_SLOT` (a slot key joins with none), so that it is told from a kid revoked ahead of time once its slot is gone; a wrapped pair keeps `KEY_SOURCE_WRAPPED_PAIR`. A `Revoke` of a kid the ring does not hold records it ahead of time, with no source and no slot. The ring keeps at most `MaxRevoked` (256) kids revoked ahead of time: past it, a `Revoke` of another kid the ring does not hold is refused, `resource_exhausted`, reason `ring`, field `kid`, and nothing is written, so revocations of unseen kids cannot fill the item and stop every later write. Revocations of keys the ring held never count toward the bound, however many there are (an entry written before the mark counts as held when it kept its slot). A revoked wrapped pair is forgotten (the fact `forgotten`) once its seal window has ended, the end of its generation and `token.SealOverlap`: it signs nowhere then, and no minter makes the same pair again. The revoked keys of a ring of slots are never forgotten, because a slot on another node may still hold the key; a ring that has revoked about 500 to 2,000 keys of its slots, by the length of their kids (see **Slots** above), fills its item, and its host gives the purpose another `RingPrefix`. `ConfirmPublished(purpose, kids, at)` records the first confirmation of each `pre_published` kid; a time after now is refused (`invalid_argument`, reason `time`). Who may do either is the host's rules (`Op` `revoke`, `confirm_published`).

**In the key set** a ring purpose publishes its `pre_published`, `active` and `retiring` keys, of every node, in the order they joined, each with its `state` and `node`. `chains` of the purpose is the chain of the key this node signs with; `key_chains` gives the chain of any ring key by kid.

| Host | Its ring |
| --- | --- |
| session, a restart rotation | one slot, `AtOnce`, `CacheMaxAge` of its `max-age` of 300 s, a lead of at least that, a retention of at least its longest token with the skew, `Overlap` for its rolling restart; a timer that calls `Reconcile` |
| session, later | two slots; the deployment binds the spare to a new key and makes it current |
| sluis's `signer` | a ring per algorithm, its board as the node, the slots of its card, 30 and 65 minutes, `Bootstrap` of 15 minutes, `Confirm` from its exporter's reports, `Revoke` from its revocation items, `key_chains` from its certificates |

## The wrapped-pair ring

A ring of a working purpose may take its keys from a **wrapped-pair source** (`Ring.Wrapped`, [record 0050](../../../docs/decisions/0050-working-keys-are-wrapped-and-the-token-blocks-ring-mints-its-own-generations.md)) in place of slots. The ring then **mints its own generations**: it makes a signing pair for each interval, keeps the private half as a blob under a root of the key port, and a server hands the blob to the seal block, which opens it into its own memory and signs there. The token block opens nothing. A rotation is a new item of the ring, with no restart, and one KMS root serves every purpose and scope of an installation.

**Where each thing is.**

| What | Where |
| --- | --- |
| The pair, made ahead | the key port's `GenerateDataKeyPairWithoutPlaintext`, with the root purpose `Wrapped.Root` and the context below. The block never sees the private key at that moment |
| The private key | a blob (`RingKey.wrapped_blob`) in the ring's own item of the store port, beside the public key, the generation and its start. The Ring call hides the blob. The blob is kept while the key is `pre_published` or `active`, and cleared when it retires, is dropped or is revoked |
| The opened key | **not in this block.** The seal block's [`SignWrapped`](../../seal/docs/seal-block.md#signing-with-a-wrapped-pair) opens the blob under its own root on a miss, keeps the pair in its own memory for no longer than the generation's window (and `Options.WrappedKeyTTL`), and wipes it at its `Forget`, `Close` and `Erase` and when the pair is revoked or retired (`RevokeWrapped`, below). The token block keeps no opened key and calls no `Decrypt` |
| The kid | the RFC 7638 thumbprint of the public key (`Kid: KidThumbprint`; a wrapped pair has no `key_id` of a driver, and `Sign` answers none) |

**What signs.** The seal block signs, in the process of its host. A server calls `SignWrapped` for each `Sign`, with the purpose's name, the five fields of the context below, the active generation's blob, the kid of the ring item's public key, the algorithm and the signing input, and forwards the request's `authorization`. The seal host's rules (`seal.Rules`) see the call with the operation `sign_wrapped`, the scope, the generation, the domain, the kid and the signing input, so a host that must check what it signs for a purpose (as sluis key@ does) checks it there; the token block's own rules (`Options.Rules`) see the `Sign` as for any purpose. The block verifies the signature under the ring's public key before it answers, and a signature, kid or algorithm of the seal block that does not hold together is `internal`, reason `key`. The seal block refuses a generation outside its window (the generation's start to its end plus the overlap of its declaration of the purpose, a few seconds), and the ring signs inside the generation on its node's own clock, or with the earlier pair inside that pair's seal window when a seal block whose clock is behind refuses the next generation (step 5 below), so the ring's window is inside the seal block's. A pair that the seal block was told to refuse (below) is `failed_precondition`, reason `revoked`, and a server never names one: the ring is read first.

**The seal block's declaration.** The seal host declares each wrapped-pair purpose of the ring, under the same name, as a `seal.UseSignWrapped` purpose of the class `working` with the ring's interval and the overlap `token.SealOverlap` (5 seconds, a clock-skew allowance), and its root (`seal.Options.RootPurpose`, declared with `decrypt` only) is the ring's `Wrapped.Root`: `token.SealPurposes` and `token.SealRoot` make both. A server's `token.New` reads the seal block's `Capabilities` and refuses, with `failed_precondition`, reason `seal_purpose` and a message that names the purpose, a seal block that does not serve the purpose, serves it for another use, declares another class or algorithm or another `interval_seconds`, or an `overlap_seconds` longer than `token.SealOverlap`: the generations would not be the same, or a copied or revoked blob could sign in the seal block for longer than the generation. The ring signs after a generation ends only within `token.SealOverlap` of the end, and only when the seal block refuses the next generation (step 5 below), so the seal block needs no overlap for the ring's `Overlap`, which only delays the retirement of the earlier generation. An overlap of none is taken, and it gives no allowance for clock skew: a server whose clock is behind the seal block's has its last signatures of each generation refused (`unavailable`, reason `seal`) until its own clock reaches the next one; and a server whose clock is ahead has a `RevokeWrapped` of the next generation refused (`failed_precondition`, reason `generation`) for as long as it is ahead, right after a generation starts. Both are transient (the skew, a few seconds at most) and fail closed: the `Sign` is made again by its caller, an explicit `Revoke` fails and is made again, a retirement is told again by the backoff below (`refuseRetired`), and while the seal block refuses that `RevokeWrapped` it refuses `SignWrapped` of the same generation too, because the generation has not started on its clock. The installation of the seal block (`seal.Options.Installation`) must be the host's `Options.Installation`; the seal block refuses another (`invalid_argument`, reason `blob`, field `installation`), which the server answers as `internal`, reason `key`, because the block cannot read it from `Capabilities`.

**The encryption context** of a pair is the five fields of [record 0048](../../../docs/decisions/0048-a-root-layer-encrypt-and-decrypt-with-an-encryption-context.md): `domain` is `token` (`token.RootDomain`), `installation` is `Options.Installation`, `scope` is `Wrapped.Scope` (opaque, no personal data: a key service writes it in clear), `purpose` is the purpose's name, and `generation` is the pair's generation, a `uint64`. The key port's one rule, `purpose.ValidateContext` (each string 1 to 1024 octets), checks the context when the options are checked, again before a pair is made, and again before each `SignWrapped` (`internal`, reason `context`, if it ever fails there). A blob opens only under that context, so a server of another installation or scope, or a blob moved to another generation, is refused.

**Generations.** A generation is the number of the interval since the epoch: `unix time / Wrapped.Interval`. The interval is a day when `Interval` is 0, and it is longer than the ring's `TokenLifetime` (the longest token with the skew), so a token lives shorter than one rotation. A generation's start, `generation * interval`, is the fixed time its pair signs from. Every minter computes the same number, so two minters that race make one pair: the loser reads the ring again and finds the generation made. Changing the interval changes the numbering, so the ring records the interval of its first pair and `token.New` refuses a declaration of another one over it (see "A ring is read as its declaration says" below); a host changes the interval with an empty ring.

**The minter and the server.** The host declares the role of each instance (`Options.Role`; there is no default) and the installation, and gives each what its role needs, and nothing else; `token.New` refuses a misfit with the field named:

| | `Options.Keys` (key port) | `Options.Seal` (seal block) |
| --- | --- | --- |
| `RoleMinter` | required: its root purpose is declared `encrypt` without `decrypt` | not needed for the wrapped purposes (a host that also has purposes of a key of the key port gives it for those) |
| `RoleServer` | **refused**: a server holds no root | required: it signs through `SignWrapped` |

- A **minter** (`RoleMinter`) makes the generation that holds now and the one that holds now plus `MintAhead` (twice the lead when 0; at least the lead, less than the interval), each when the ring has no `pre_published` or `active` key of that generation. It makes pairs only in `Reconcile` and at its start, and it never opens a pair: its `Sign` is refused (`failed_precondition`, reason `role`).
- **The host drives the minter's loop; the block runs none.** `MintAhead` is sound only if the host calls `Reconcile` on a minter at least every `MintAhead - Lead` (every `Lead` with the default of twice the lead). A slower loop can make the next generation less than `Lead` before it starts, or after it, and then the pair signs by the shortcut before every cached copy of the key set has its kid, and a verifier refuses those tokens. The block cannot enforce this at the start, because it does not know the host's period: the requirement is the host's.
- A **server** (`RoleServer`) signs through the seal block and never makes a pair, holds no root and opens nothing. A ring that no minter made yet is empty, and `Sign` is `unavailable`, reason `not_active`.
- The root's declaration must agree with the split: the minter's process declares `Wrapped.Root` with the operation `encrypt` and without `decrypt`, and `token.New` reads the declaration at the start and refuses a process that holds both, the wrong one, or a purpose that is not `ROOT`. The seal host declares the same root with `decrypt` and without `encrypt` (record 0049: on the KMS root the key policy gives the same split), and `seal.New` refuses a root that it could encrypt under.

**The states** are those of record 0024, with the generation's start and end as the clock:

1. A minted pair joins `pre_published` with its blob and public key in one write: the key is published, in the key set after the keys that sign, **before** it signs, and a public key is never published without the blob that signs for it.
2. It becomes `active` when it has been published for `Lead` **and** its generation has started. When no pair of the ring can sign and its generation is the current one, it becomes `active` at once (the shortcut: a first deploy, a minter that was late, or the replacement of a revoked pair, which the minter makes under the same generation). A pair whose generation is over without it ever signing retires.
3. Once a pair is `active`, every older generation retires: a `pre_published` one at once, an `active` one after `Ring.Overlap`, and not before its seal window (the end of its generation and `token.SealOverlap`) has ended on the clock of the node that moves it, so that a node whose clock is behind still holds it (step 5). The overlap only **delays the retirement**: the earlier generation stays `active`, in the key set and in `Verify`, for that long, but it signs nothing on a node whose clock has reached the next generation, because the active pair of the newest generation signs (step 5). The token block signs with a pair while its own generation lasts, and after it only inside its seal window, when the seal block refuses the next generation (step 5). A copy of the blob signs in the seal block for the generation plus the seal block's overlap (`token.SealOverlap`, a few seconds), unless the pair is revoked or retired first (step 4).
4. A `retiring` pair is dropped after `Ring.Retain`, with a tombstone, as in a ring of slots. A revoked pair leaves the key set and `Verify` at once, and **every instance's next signature is refused**: the ring is read at every `Sign`, so a revoked kid is never named to the seal block again. That is not enough against a copy of the blob, which the seal block would open and sign with again, so a server also tells the seal block to refuse the pair: see "Revoking and retiring a pair" below. A `Forget` of the seal block is not the remedy: it drops the opened pairs, and the next `SignWrapped` with the blob opens one again.
5. The key that signs is the active pair of the newest generation that holds on the node's own clock: started, and not ended. With none, `Sign` is `unavailable`, reason `not_active`: a minter that did not run leaves a gap at the end of the generation, and `MintAhead` is the slack against that. The node whose clock is ahead activates the next generation at its own start of it; a node whose clock is behind does not sign with that pair before the generation starts on its own clock (its seal block, on the same clock, would refuse it), and signs with the earlier one, which step 3 keeps `active` for `token.SealOverlap` after its end. A server whose seal block runs on another host (`--seal-socket`) picks the next pair at its own start of the generation, and a seal block whose clock is behind refuses that generation (`failed_precondition`, reason `generation`) until its own clock reaches the start. **Within `token.SealOverlap` of the start, a `Sign` that the seal block refuses so is made once more with the earlier pair**, when that pair is still `active` and inside its seal window (its generation's start to its end and `token.SealOverlap`): the window the seal block holds it to, so the fallback signs nothing the seal block would not. Such a signature makes the fact `token.sign` with the reason `fallback`, the generation of the earlier pair that signed (`Generation`) and the newer one that the seal block refused (`RefusedGeneration`), so that a seal host that is routinely behind is seen; a signature with no fallback has no reason. The `Ring` call and the key set name the newer pair as the one the server signs with meanwhile. **The servers of a ring keep their clocks within `token.SealOverlap` (5 seconds) of each other, and of a seal block on another host** ([record 0056](../../../docs/decisions/0056-a-process-that-hosts-a-seal-block-hardens-and-the-token-ring-keeps-its-limits.md)); a node further behind is `not_active` at the turn until its clock reaches the start, and a seal block further behind refuses the new generation past the fallback (`unavailable`, reason `seal`) until its clock reaches the start.

**Revoking and retiring a pair.** A server (not a minter, which has no seal block for the wrapped purposes) tells the seal block to refuse a pair with the seal block's [`RevokeWrapped`](../../seal/docs/seal-block.md#revoking-a-wrapped-pair), naming the purpose, the scope, the generation and the kid, in two places:

- **`Revoke`** of a kid that the ring holds as a wrapped pair. The ring takes the revocation first, then the call is made, and a `Revoke` is not a success until the seal block has taken it: a refusal or a failure of the seal block fails the `Revoke` with the seal block's own answer (the seal host's rules, `permission_denied`, reason `rule`, as it made it; an unreachable seal block, `unavailable`, reason `seal`). The ring has the revocation by then, so the same `Revoke` made again finds the kid revoked, changes nothing in the ring, and makes the call again. The call is made also when the ring was read and its write failed: the seal block refuses the pair at once, and the `Revoke` then fails with the ring's error (`unavailable`, reason `ring`), to be made again once the store writes. That includes a `Revoke` whose first read held the pair and lost the race to another writer, and whose next read failed: the pair and the generation of the last read that succeeded are used, the call is made, and the `Revoke` fails with the ring's error. Only when no read of the `Revoke` succeeded is the pair's generation not known, and then no call is made. A kid that the ring does not hold (recorded so that it never joins) has no generation and no blob, and no call is made. The call carries no `authorization`: the `Revoke` request has none, so the seal host's rules admit `revoke_wrapped` by the server's identity.
- **Retirement.** A pair that is `retiring`, `dropped` or `revoked` is told to the seal block by a server at the first call that reads the ring in this process (`Sign`, `Verify`, `KeySet`, `Reconcile`, and the start; `Ring` only reads), whichever node moved it: the call is made at most once for each pair in a process and start of the seal block (limit 3 below), and not for a pair whose window in the seal block has ended (it refuses the generation already). A failure does not fail the call that read the ring (the `Sign` goes on), and it is made again, but not at every read: for each pair the server waits, by the block's clock, a second after the first failure, then twice as long after each next one, up to a minute, and a read that comes before the wait ends makes no call. This keeps a seal host whose rules deny `revoke_wrapped` to the server from being asked, and from refusing, at every `Sign`, `Verify` and `KeySet`. The fact `token.seal_revoke` (with its reason) is made at the first failure of a pair and once more when the wait reaches the minute, not for a read that the wait skips, and once more with no reason when the call takes. An explicit `Revoke` has no wait: it fails with the seal block's answer and is made again by the caller. A pair that retires at the turn of the generation does so only once its seal window has ended (step 3 above), so no call is made for it: the seal block refuses its generation already. The call matters for a pair that leaves `active` inside its window: one whose `not_before` was changed in the item, or one that is revoked.

The seal block drops the pair from its memory and refuses it, whoever holds the blob, until the end of its generation's window (the seal block's [description](../../seal/docs/seal-block.md#revoking-a-wrapped-pair)). The limits:

1. **The set of refused pairs lives in the seal block's memory.** A restart of the seal block forgets it, and a blob that was copied can sign again until its generation's window ends (the generation plus the seal overlap, at most `Wrapped.Interval` and a few seconds). The bound is the window, which is why a short `Wrapped.Interval` is the lever, and why the seal host's rules **must admit `sign_wrapped` only for the token server's identity**: a holder of a blob who may call `SignWrapped` itself signs around the token block, past its ring, its revocation and its rules. The same rules admit `revoke_wrapped` for that identity too.
2. **A deny-list in the seal host's rules was considered and rejected.** The rules would then hold state (the revoked kids) that must survive a restart and reach every instance, which is the ring's job and not the rules': the rules stay a pure decision on the request, and the seal block keeps the one small, bounded, window-limited set.
3. **A restart of the seal block alone is noticed by its `start_id`.** A server keeps, for each pair it told the seal block to refuse, the `start_id` of the start that took it, and tells the pair again, while its window is open, to a seal block that answers another. It learns of a new start from the answer of a `SignWrapped` (at once, within that `Sign`), of a `RevokeWrapped`, or of `Capabilities`, which it asks at most once a second (`token.SealStartEvery`), waiting at most a second, at a call that reads the ring, only while it holds a told pair inside its window; a `SignWrapped` that does not reach the seal block has the next read ask without the wait. A `RevokeWrapped` made by a read of the ring takes at most a second too, whatever the caller's deadline is: a seal block that hangs on it holds the reads for that second, and then the wait of the backoff above keeps the following ones from it. The call is idempotent, so a repeated notice changes nothing, and a notice that is lost, on the way there or back, is made again by the backoff above. A seal block with no `start_id` (before this field) is told once, as before. **What remains**: from the restart until that call the new start does not refuse the pair, so a holder of a copied blob whom the seal host's rules let call `SignWrapped` can sign with it for that time, at most until the window ends; limit 1's rule is what keeps such a caller out. The server itself never names a revoked or retired kid, and a revoked kid is in no key set and no verification of the ring. **Several seal instances behind one client** are not covered: a refusal lives in the instance that took the call, and the changing `start_id` only makes the server tell whichever instance answers. Run one seal block per token server.
4. **An idle server learns of a revocation late.** A server learns of a revocation made elsewhere (by another server's `Revoke`, or by the minter's), and of a restart of its seal block, only at its next call that reads the ring (`Sign`, `Verify`, `KeySet`, `Reconcile`), and tells its own seal block then. Until then its seal block does not refuse the pair, and a server that gets no such call does not learn. The signing of this server is not affected, since a call that reads the ring never names a revoked kid. The exposure is a blob holder's, and the bound is the interval between two such calls to that server: with traffic it is the gap between two calls, and for an idle server it is the period of the host's loop of `Reconcile` (the block runs none, and the thin main's `token` has none; the host calls `Reconcile` "so an idle ring moves on time", and a minter needs it at least every `MintAhead - Lead`, [above](#the-wrapped-pair-ring)). The generation's window bounds it in every case. A host that wants an idle server to learn within a given time calls `Reconcile` on it at that period.

**The window is the generation's.** The time a pair signs from and until is computed from its generation number, which the encryption context binds (a blob opens only under it). The item's `not_before_unix_ms` is a copy for readers; the context does not bind it, so the block does not trust it: a pair whose `not_before_unix_ms` is not the start of its generation was changed in the item, never becomes `active` and never signs, and an active or pre-published one is retired at the next call (fact reason `window`). A minter then replaces it under the generation that holds now.

**A host that moves from per-purpose KMS signing keys** hands the old public keys in as host keys (`HostKey`, [the key set](#the-key-set)) for the retain period: tokens the old keys signed verify until they expire, and the ring publishes the new keys beside them.

**A ring is read as its declaration says, or not at all.** The block fails closed on a stored ring that does not match what the host declared, at `token.New` and at every later call that reads it (`internal`, reason `key`):

- **The interval.** The ring's item records the interval of its first pair (`RingState.wrapped_interval_seconds`). A declaration of another interval over that ring is refused: the interval numbers the generations, so a changed one would put the old pairs in other generations. A host changes the interval with an empty ring (another `Options.RingPrefix`).
- **The source.** A purpose declared without a wrapped-pair source (an anchor, or a ring of slots) never keeps a wrapped pair published or active. A purpose that was a working purpose and is redeployed as an anchor finds its old pairs in the ring's item, and the block refuses to start on them, with the kid in the message; it does not retire them itself, so that a wrong declaration changes nothing in the item. The host revokes the pairs (`Revoke`, by a block that still declares the purpose as working) or gives the anchor another `RingPrefix`; a pair that is `retiring` or later is no obstacle.
- **The reverse.** A wrapped-pair ring never keeps a key of a slot published or active either. A purpose that moves from slots to a wrapped-pair source finds its old slot keys in the item, and the block refuses to start on a slot key that is `pre_published` or `active` (and refuses every later read of the ring), with the purpose and the kid in the message. The host revokes the key (`Revoke`, by a block that still declares the slot ring) or gives the purpose another `RingPrefix`; a slot key that is `retiring`, dropped or revoked is no obstacle.

**Not here.** The token block holds no opened key: the pair is opened in the seal host's process, and the process hardening that record 0049 asks of a process that holds opened keys (no core file, key pages locked or no swap, no debug endpoint) is the package [`common/harden`](../../../common/harden/doc.go), which the seal host calls (`harden.Process`) at its start, before any key is opened. The thin main of this block does the same as a minter, which holds the only credential that can mint, and whenever it hosts the seal block over `--key-socket`, whatever its declaration holds (a wrapped-pair ring or none: the hosted block may open keys in the process, [record 0056](../../../docs/decisions/0056-a-process-that-hosts-a-seal-block-hardens-and-the-token-ring-keeps-its-limits.md)); a process over `--seal-socket` that mints nothing opens nothing in its process and does not. The seal block keeps the opened key in memory for no longer than the generation's window, wipes its scalar when the entry ends, and clears the DER it was parsed from. Go cannot wipe every copy of the key's big integers: the hardening keeps the heap out of swap (locked, or on a host with no swap, or in a cgroup v2 that cannot swap, either re-checked while the process runs: "locked or no swap") and keeps the process out of core files and debug endpoints, which stops a copy from reaching a swap file or a core file or being read by another process through `/proc`, and it does not make the copies go away ([signing with a wrapped pair](../../seal/docs/seal-block.md#signing-with-a-wrapped-pair)). The software root driver and its daemon are another step; this block calls the key port's root layer, as a minter, and no driver by name.

**What is not in this block: erasing a scope.** Deleting the pairs of a scope is a design of its own and is not part of this step.

## The key set

- `KeySet` reads the current key of each purpose from seal. It answers the JWK Set (RFC 7517, section 5) as JSON in `jwks_json`, and the same keys as structured `keys`.
- Each entry has `kty`, the key's members (`crv`, `x`, `y`, or `n`, `e`), `kid`, `alg`, `use` `sig`, and `x5c` when the host gives a chain. `x5c` is standard base64 of each DER certificate, leaf first.
- The order is the current keys, in the order of the purposes named (or of the declaration), then the host's keys in the order given. Two purposes with one key under one kid are one entry.
- **The host's keys** (`HostKey`) are public keys of the host's own lifecycle: the previous key of a purpose after a rotation, or a next key published before it signs. Each has a kid (1 to 512 printable ASCII), an algorithm, a SubjectPublicKeyInfo of that algorithm (P-256, P-384, or RSA of 2048 bits or more) and a chain of at most 8.
  - A kid can be used only once.
  - A host's key that is the current key of a purpose under the same kid is the same entry, and is published once.
  - The block publishes the host's keys and verifies with them; it never signs with one.
- **Chains** of the current keys are given by purpose (`chains`). A chain for a purpose that is not declared is refused.
- The block serves the document; publishing it is the host's: its HTTP path, its `Cache-Control`, an edge copy.

## Verification

`Verify` checks a compact JWS of the block's form, at most 96 KiB:

- three parts of strict base64url;
- a header of exactly `alg`, `kid` and `typ`;
- a key of the set with that kid and that algorithm;
- a type the caller accepts: `types`, or for a purpose's key the purpose's types, or any type for a host's key when `types` is empty;
- a signature that verifies over the signing input;
- a payload that is one strict JSON object.

Any failure is the one refusal `permission_denied`, reason `token`. A kid that no key has makes the block read the purposes' keys again once, so a key that changed behind it is found.

The block checks the signature and the header, never the claims. A host that verifies its own tokens checks `exp` and the rest itself.

## The rules

The host supplies the rules ([record 0008](../../../docs/decisions/0008-blocks.md)) in `Options.Rules`. They are asked before every call with:
- the operation (`sign`, `key_set`, `verify`);
- for `Sign`, the purpose, the type, the claims and the authorization;
- the caller in the context.

An error refuses the call. A Connect error goes to the caller as it is; any other error is `permission_denied`, reason `rule`. `token.AllowAll()` allows everything: for tests, and for a host whose callers are already decided by the socket guard or by the client it hands out.

Two hosts in other languages:
- **sluis** checks its claims in Rust before it calls the thin main, so its rules in the block are the socket guard's.
- **session** hosts the block in its process and checks its claims in its own code.

The authorization of a `Sign` goes on to seal's `Sign`, so a seal host's rules see it too. A `permission_denied` from seal (the seal host refused what it was asked to sign) reaches the caller as it is.

## Refusals

Every refusal is a Connect error with the `Refusal` detail of [common](../../../common/docs/refusal.md): a reason from this closed list and the path of the field at fault, never a value.

| Code | Reason | When |
| --- | --- | --- |
| `invalid_argument` | `purpose` | a purpose the host did not declare, or one named twice |
| `invalid_argument` | `typ` | a `Sign` of a type that is not the purpose's, or a `Verify` type that is not a type |
| `invalid_argument` | `claims` | claims that are not one strict JSON object, or more than 64 KiB |
| `invalid_argument` | `keys` | a host's key that is not a public key of its algorithm, has no kid, a kid in use or more than 8 certificates; more than 64 keys; a chain for a purpose not declared |
| `invalid_argument` | `size` | a token to verify of more than 96 KiB |
| `permission_denied` | `rule` | the host's rules refused (or the rules' own refusal, as they gave it) |
| `permission_denied` | `token` | a token that does not verify, for any reason |
| `permission_denied` | (seal's) | the seal block's host refused the signature, as seal answered it |
| `unavailable` | `seal` | the seal block did not answer, or failed for another reason |
| `internal` | `key` | seal answered a key or a signature that does not hold together: another algorithm, a signature that does not verify, a key that changed twice in one call |
| `invalid_argument` | `purpose` | a ring call on a purpose with no ring |
| `invalid_argument` | `keys` | a `Revoke` or `ConfirmPublished` of a kid that is not a kid; a `key_chains` kid that is not a ring key of the set |
| `invalid_argument` | `time` | a confirmation of a time after now |
| `unavailable` | `not_active` | this node holds no `active` key of the ring purpose: still published, revoked or dropped |
| `unavailable` | `ring` | the ring cannot be read or written (a write that would pass `MaxRingItem` with no tombstone left to forget included), or another instance won the race three times |
| `resource_exhausted` | `ring` | a `Revoke` of a kid the ring does not hold, when the ring holds `MaxRevoked` (256) kids revoked ahead of time already (revocations of keys the ring held do not count); field `kid` |
| `failed_precondition` | `role` | a `Sign` on an instance whose role is minter: it signs nothing |
| `unavailable` | `root` | the key port's root layer did not answer a minter's `GenerateDataKeyPairWithoutPlaintext`, or the seal block's `SignWrapped` says its root did not answer (or answered with another key than the seal host's), or refused for a reason of its own (a key policy, for one) |
| `internal` | `key` | (also) a wrapped pair that does not hold together, as the seal block's `SignWrapped` says it: its blob does not open under its context (another context, another root, another installation, or a changed blob: the root says one thing for all of them), or opens to a key that is not the kid's, or to another curve than the algorithm's; or a signature, kid or algorithm of the seal block that is not the ring's, or a kid that is not the key's thumbprint |
| `internal` | `context` | the encryption context of a pair is one that `purpose.ValidateContext` refuses, when the block is about to make a pair or to ask `SignWrapped` (the options were checked by the same rule at the start, so this is a block changed after it) |
| `failed_precondition` | `seal_purpose` | `token.New` of a server: the seal block's declaration of a wrapped-pair purpose does not fit the ring (not served, another use, another class, algorithm or interval, or an overlap longer than `token.SealOverlap`); the message names the purpose and the figure, and never a value |
| `internal` | `key` | (also) a stored ring that does not match the declaration: a ring of another interval than the declared one, or a ring of a purpose without a wrapped-pair source that still holds a wrapped pair that is `pre_published` or `active` |

A purpose declared without a class, or as an anchor with a wrapped-pair ring, a process whose role does not fit its options (a minter without a key port, a server with one or without a seal block), a minter whose root is not declared `encrypt` without `decrypt`, and a server whose seal block does not declare its wrapped purposes as the ring has them, are refused at `token.New` (and the first of them by `ParseDeclaration`), before the block serves. So is a stored ring that does not match the declaration (the last row above), with a message that names the purpose and what differs.

## The facts

`Options.Observe` receives the block's facts, with no claim and no key in them: a token signed (`token.sign`, with its purpose and kid; by a wrapped pair, with the pair's generation too, and the reason `fallback` and the newer generation that the seal block refused, `RefusedGeneration`, when the earlier pair signed at the turn: step 5 of [the wrapped-pair ring](#the-wrapped-pair-ring)), every change of a ring (`token.ring`, with the kid, what happened, `joined`, `activated`, `retired`, `dropped`, `forgotten`, `revoked` or `confirmed`, the state after it and the reason `shortcut` when a key skipped its lead, or `window` when a wrapped pair was retired because its not_before is not the start of its generation), every call of a server to the seal block's `RevokeWrapped` that a `Revoke` makes and the one that takes, and of a retirement the first failure and the failure that brings the wait to the cap (`token.seal_revoke`, with the purpose and kid, and the seal block's reason when it did not take the call), and every refusal with its reason. A host that keeps audit facts emits them.

## The kit

The kit (package `conformance`, command `token-conformance`) speaks the contract only. It declares its own purposes (`conformance.Purposes()`):

| Purpose | Algorithm | Kid rule | Types |
| --- | --- | --- | --- |
| `kit-token-es384` | ES384 | `key_id` | `JWT`, `at+jwt` |
| `kit-token-es256` | ES256 | thumbprint | `kit+jwt` |
| `kit-token-rs256` | RS256 | thumbprint | `JWT` |
| `kit-token-ring` | ES256 | `key_id` | `kit+jwt`; a ring of the slots `kit-token-ring-a` (current) and `kit-token-ring-b` |

Its rules (`conformance.Rules()`) refuse a `Sign` whose claims name the member `kit-refused`. It verifies every signature with the standard library and computes the thumbprint itself, so it trusts nothing of the code under test.

| Case | What it holds the block to |
| --- | --- |
| `capabilities` | the kit's purposes are served as declared |
| `sign_is_a_compact_jws_of_the_claims` | for every purpose and type: the header byte for byte, the payload as the claims were given (white space, an exponent and escapes included), a signature that verifies under the key set's key and not over other input, the kid and `key_id` of the key set |
| `the_kid_follows_the_purposes_rule` | `key_id`: the `key_id`, which ends with the SHA-256 of the key; thumbprint: the RFC 7638 thumbprint |
| `the_key_set_publishes_the_current_and_the_hosts_keys` | the members of each entry, the order, the chains in standard base64, the host's key as handed in, the named purposes in their order, a current key handed in again published once |
| `verify_accepts_what_sign_made` | each purpose's token verifies with its claims, kid, type and purpose; not against another purpose's key, nor of a type not accepted |
| `verify_refuses_any_change` | a changed header, claims or signature bit, a part more or less, padding, white space, a header member more, nothing |
| `verify_with_a_hosts_key` | a token the kit signed with its own key verifies with that key handed in, and not without it |
| `the_claims_are_one_strict_object` | arrays, strings, members twice at any depth, text after, lone surrogates, bad UTF-8, too long: `invalid_argument/claims`; a surrogate pair and repeated names in different objects pass |
| `the_ring_signs_with_its_current_slots_key` | the ring holds one key, the current slot's, `active`, its kid the `key_id`; it signs, is published with its state and node, and verifies |
| `a_reconcile_of_a_ring_in_line_changes_nothing` | no change, the same ring; a confirmation of an active key confirms nothing |
| `the_hosts_rules_decide` | the kit's rules refuse: `permission_denied/rule` |
| `what_is_not_a_call_is_refused` | the refusals of the table above, with their reasons |
| `a_revoked_key_leaves_the_ring` | last, as a revocation is for good: the key and an unseen kid are revoked, a second revocation changes nothing, the key set is empty, a token of the key no longer verifies, and `Sign` is `unavailable/not_active` |

The block under test needs a fresh ring: the hosted command keeps its rings under a prefix of its own run.

The kit declares its purposes `anchor`, as they sign with keys of the key port. It has no wrapped-pair purpose: that needs a driver that serves a ROOT purpose, which the kit's memory drivers (`key/software`, `store/memory`) do not, so the wrapped-pair ring is held by the block's own tests over a stand-in root (`internal/tokentest`), with a real seal block for the server's `SignWrapped`.

The block's own tests cover what the kit cannot:
- the public key read once for many signatures;
- a key that changes behind the block, at `Sign` and at `Verify`;
- a seal block that does not answer, or whose host refuses;
- a signature that does not verify;
- the rules' view of a call;
- the facts;
- the options;
- the declaration file;
- session's shape: two drivers behind `key/route`, with the `key_id` of each;
- the wrapped-pair ring over a stand-in root that binds the encryption context as a key service does, and a clock the test moves: the first generation and the pair opened once, by the seal block, for many signatures, the next generation made ahead at its published time and published before it signs, the rotation at its start with the old key's overlap, retirement and drop with the blob leaving the item, a minter that ran late, a revocation that stops every instance's next signature, the two roles and their refusals at the start, what the seal host's rules are asked and that its refusals reach the caller, a seal block whose declaration does not fit the ring (refused at the start), a blob that is changed or made under another context, scope, installation, generation or key, a root that is down, the class refusals, a purpose redeployed from working to anchor over a ring that holds a wrapped pair (refused at the start, and at every call of an anchor that is already running), a pair whose not_before was changed in the item (it signs nothing and retires), an interval that changed (refused at the start), two minters that race, two servers whose clocks differ at the turn of the generation, a seal host whose clock is behind the server's at the turn (the earlier pair signs within `token.SealOverlap`, with the fact `fallback` and both generations, and not past it), a `Revoke` whose ring write fails (the seal block still refuses the pair), the bound of revocations of unseen kids, the tombstones that make room for a write, and a revoked pair forgotten after its seal window;
- the ring over a clock the test moves: a rotation through a spare slot (an instance not yet restarted signs with the new key, a dropped key presented again does not come back), a restart rotation with `AtOnce` and the overlap, one without it that waits, the shortcut after a revocation, a kid revoked before it is seen, keys per node with the first-deploy window, `Confirm`, a store that fails, a lost race, chains by kid, the bounded tombstones, revocations of held slot keys that leave the bound of unseen kids untouched, a `Revoke` of a held kid in a nearly full item, a compacted revoked key that its slot presents again (no `joined`, still revoked), the options and the declaration.

`just conformance` runs the kit over a seal block on the memory drivers of its ports, `key/software` and `store/memory`, each behind the socket of its thin main (`tools/scripts/conformance-token.sh`). It runs twice:
- with both blocks in the kit's process;
- against the thin main of the block, over the same drivers, with `--without-rules`, because the thin main's rules are its socket guard.

## Hosting the block

- **In a Go process** (session): build a seal block with the block's `SealPurposes` among its purposes. Call `token.New` with seal's client and serve `Block.Handler()` through `socket.InProcess`.
- **Over a socket** (sluis): the thin main `cmd/token`, a released executable (`atoom-block-token`: the executable, the `.deb` and `.rpm` package, the tarball and the image `ghcr.io/truvity/atoom-block-token`, [packages](../../../docs/packages.md)):

  ```text
  token serve --socket PATH --purposes FILE --seal-socket PATH [--store-socket PATH] [--node NAME] [--ring-prefix P] [--allow-uid UID]... [--socket-gid GID]
  token serve --socket PATH --purposes FILE --key-socket PATH --store-socket PATH --installation NAME [--node NAME] [--ring-prefix P] [the guard flags]
  token key-purposes --purposes FILE      the declaration the key driver takes when the main hosts seal
  token check --purposes FILE
  token version
  ```

  - With `--seal-socket` it calls a seal block that another process serves (sluis key@).
  - With `--key-socket` and `--store-socket` it hosts a seal block of the declaration's signing purposes in its own process and is its one caller. It then hardens the process first (`harden.Process`, records 0049 and 0056), whatever the declaration holds, and exits with status 1 when a step fails; so does a minter.
  - A declaration with a ring needs `--store-socket`, also with `--seal-socket`: the rings are kept there, under `--ring-prefix`; `--node` names this instance's node.
  - With a wrapped-pair ring `--role` has no default, and a role given with no wrapped-pair ring is a usage error. A **minter** needs no seal block when every purpose has a wrapped-pair ring: `token serve --socket PATH --purposes FILE --store-socket PATH --role minter --installation NAME --root-socket PATH` (`--key-socket` serves as the root when it is the same driver), and `--root-socket` is its only. A **server** signs through a seal block, as every other purpose does: `--seal-socket PATH`, or `--key-socket`, `--store-socket` and `--installation` to host one over the key driver, whose root purpose is declared with `decrypt` only (`token key-purposes` prints the declaration, with the root that `token.SealRoot` names); it takes `--installation` in both cases and **no** `--root-socket`, as it holds no root. A seal block hosted by a minter declares the purposes of a key of the key port only.
  - The declaration file is JSON: `{"purposes": [{"name", "class": "anchor" | "working", "algorithm", "types", "kid": "key_id" | "thumbprint", "ring": {"slots", "current", "lead", "retain", "cache_max_age", "token_lifetime", "bootstrap", "overlap", "at_once", "confirm", "wrapped": {"root", "scope", "interval", "mint_ahead"}}}]}`, the durations as Go durations (`"90s"`, `"30m"`). `class` is required.
  - The socket guard is its access rule.
- **A Rust host** uses the crate `atoom-blocks-token`: the generated `TokenServiceClient` over `atoom_socket`'s client.

## Not in this block

- **What a ring rests on**: the cache budget and the lifetimes it is held to, who may revoke and on whose declaration, when a key counts as published (sluis: every public destination read back within 26 hours), a hold for a cache of the host's own, and the switch-off of a purpose a host no longer signs with. They are the host's ([record 0024](../../../docs/decisions/0024-the-rotation-ring-of-the-token-block.md)).
- **Key versions on the key port**: a ring holds its keys in slots, one key each.
- **The claims rules**: issuers, audiences, lifetimes, a closed set of claims, `jti`. They belong to each host.
- **Reuse of a signed token** (session's identity header for half its life): the host's, because its safety rests on the host's own reads.
- **Publishing over HTTP**: the host's path, `Cache-Control` and edge.
- **The JSON serialisations of JWS** (general and flattened), and unprotected headers. No configuration is signed ([record 0052](../../../docs/decisions/0052-configuration-is-never-signed-and-the-signed-mode-is-removed.md)), so no loader reads one either.
