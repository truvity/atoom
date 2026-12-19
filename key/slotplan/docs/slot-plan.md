# The reference slot map

The table of `slotplan.Reference`: the slot, the algorithm and the policy of each purpose. The purposes are sluis's, the first host of the card driver, so this is the reference map and not a list that the library or the driver prescribes: a host declares its own purposes to the driver and names the slot of each, the names of the map included (or fills those in with `WithReference`; `purpose.Reference()` carries them).

## The table

`Reference` is version 2 of the map. A purpose that a host does not enable gets no slot and no key.

| Slot | Purpose | Algorithm on the card | PIN policy | Touch policy | A card holds it |
|---|---|---|---|---|---|
| `9a` | `token-signing` | `ES384` | once | never | yes |
| `9c` | `x509-intermediate` | `ES384` | once | never | yes |
| `9d` | `wrapping` | `ECDH-P384` | once | never | yes |
| `82` | `ssh-user` | `ES384` | once | never | yes |
| `83` | `ssh-host` | `ES384` | once | never | yes |
| `84` | `audit-log` | `ES256` | once | never | yes |
| `85` | `release-signing` | `ES384` | once | never | yes |
| `86` | `workload-issuer` | `ES384` | once | never | yes |
| `87` | `pin-release` | `ES384` | never | never | yes |
| `88` | `token-signing-rs256` | `RS256` (RSA-2048) | once | never | yes, optional |
| `89` | `issuance-log` | `ES384` | once | never | yes, when a host declares it |
| `8a` | `enrolment` | `ECDH-P384` | once | never | yes, when a host declares it |
| `8b` | `token-signing-ps256` | `PS256` (RSA-2048) | once | never | no (the port has no `PS256`) |
| `8c` | `token-signing-es256` | `ES256` | once | never | yes, when a host declares it |
| `8d` | `token-signing-eddsa` | `EdDSA` (Ed25519; firmware 5.7 or newer) | once | never | no (the port has no `EdDSA`) |
| `8e` | `witness` | `EdDSA` (Ed25519) | once | never | no (the port has no `EdDSA`) |
| `8f` | `audit-log-second` | `ES256` | once | never | yes, when a host declares it |
| `90` to `95` | none | none | | | rotation spares (six) |
| `9e` | none | none | | | not used |

- **Policies.** A slot is generated with the PIN policy and touch policy above, and the attestation of the slot shows them. `87` is the one slot that signs while the card is locked, so it has PIN policy never.
- **Slot `9e`** is the card-authentication slot, which signs without a PIN by default. The map does not use it.
- **Slot `f9`** is the Yubico attestation slot. The map does not list it and the driver never touches it.
- **A slot is generated only when its purpose is enabled.** A card holds the keys of the enabled purposes and nothing in the other slots.
- **The rows a card does not hold** are the three of `PS256` and `EdDSA`. `CheckCard` refuses a plan that enables one on a card. They are not algorithms that `Resolve` counts as card keys (see [the slot plan](README.md)).

## The rotation spares

The six slots `90` to `95` hold the new key of a rotation while the old one finishes, and the older key-agreement key until every wrap is rewrapped. A purpose that the map does not hold (a further trust domain's intermediate, a third audit writer instance) is named by the host's plan with one of them, and then a rotation has one slot fewer. A purpose that has a slot above takes that slot and never a spare one. On a server card they stay spares ([the convention below](#server-cards-the-convention-sluis-follows)).

## Server cards: the convention sluis follows

Agreed by the owner on 2026-12-08. This is guidance written down for one named host, [sluis](https://github.com/truvity/sluis). It is not a rule that the driver or `slotplan` enforces, and it does not change `Reference`, the pinned map above: the host still declares its purposes and the slot of each ([record 0021](../../../docs/decisions/0021-drivers-know-no-deployment-shapes.md), [the key port](../../docs/key-port.md#the-declaration-of-purposes)), and the driver follows the declaration. A server card is one that stays plugged into a requester's server and signs for its services.

- **`9d` is the key-agreement slot.** It holds the one key-agreement key (`ECDH-P384`) of the host.
- **`9e` is never used and `f9`, the attestation slot, is never touched.**
- **`90` to `95` are rotation spares.** [The section above](#the-rotation-spares) says what they are for.
- **A slot is made only for a purpose that is enabled** ([the rules](README.md#the-rules), the row that says a purpose the plan does not list is not enabled, and the table above).
- **One card for one host.** A card is one boundary: the driver holds one card for one host ([cards.md](../../yubikeypiv/docs/cards.md)), so two products on one card would share the PIN, the management key and every slot.
- **Amended 2026-12-09: on a self-hosted machine with one YubiKey, session shares sluis's card.** The bullet above stays as written for a host with a server of its own. The shared card is an accepted risk, and the driver does no per-caller scoping ([Accepted risk](#accepted-risk), [session](#session)).
- **Root cards are not server cards.** [ritueel](https://github.com/truvity/ritueel) governs root cards by its own layout. Its [record 0003](https://github.com/truvity/ritueel/blob/1b291dca5150974bb8f5a3899460a18d77bc3d7d/docs/decisions/0003-root-cards.md#L21-L22), rules 11 and 12 (read at commit `1b291dca`), say:

  > 11. A card has one of four kinds and never changes it. Root: holds root keys by row; adopted; used on the workstation or in the offline system by the rules of the ceremony record. Day-to-day: a person's signing and authentication subkeys and passkeys; adopted. Server: stays plugged into a requester's server and signs for its services; an ordinary card, not an HSM product, named "server"; ritueel lists it and only reads it: no adoption, no secret changed or sealed, no layout check. Rehearsal: for practice and tests; never holds a real key, may be reset, serves only a test root; the M1 proofs and drills use it.
  > 12. A root card is never also a server, day-to-day or rehearsal card (a card driver and scdaemon each open a card exclusively); a day-to-day card is never also a requester card or a root card. The holder keeps at least three cards: two root cards and a day-to-day card. A ceremony that signs with a root key never changes the day-to-day card's OpenPGP applet, except the subkeys it binds there (record 0008, rule 9).

  (The link to record 0008 inside rule 12 is written as plain text here.) ritueel puts no rule on the slots of a server card: it lists the card and only reads it. So this convention needs no change in ritueel.

**Rotation of a key on a card.** Keys on a card change on events only, never on a schedule (owner decision, 2026-12-08). A key made on a card cannot be copied out of it, so a scheduled rotation protects against nothing. The events are: a lost or retired card, whose keys are made again on the replacement card; a compromise of the node, which exposes every key on that card, the `a` and `b` slots of a pair alike, so the keys are revoked and a new card takes over; and a change of algorithm. The driver therefore needs no re-key of a slot in use, and it makes none: it never overwrites, deletes or moves a key ([how a YubiKey holds keys](../../yubikeypiv/docs/how-a-yubikey-holds-keys.md), "Delete and move", line 58).

### session

[session](https://github.com/truvity/session) does not put its signing keys on a card (owner decision, 2026-12-08, after an inventory of its keys), for two reasons, read from session at commit [4f23837](https://github.com/truvity/session/tree/4f238374a7c045e3b402e0694bdcd89892faa90d):

- **The rate.** The identity-header key signs for each session and audience about every 30 seconds (`core/identity.go:21-26` and `97-111`: the signed header is kept for half its life), which is about 20 to 33 signatures a second on a busy site. A card signs about 12 `ES256` a second through the driver ([the speed research](../../yubikeypiv/docs/research/yubikey-piv-speed-and-sharing-2026-11-13.md), lines 7 and 50), and the driver serialises its calls, one conversation with the card at a time (`key/yubikeypiv/yubikeypiv.go:172`).
- **Several nodes.** Signing keys that live on one node's card cannot be the same on several nodes.

Instead, session makes its working keys in software, once for an installation, and seals them to the card of every node (more than one recipient). Each node unwraps them with its own card at start and signs in memory. So a card-backed session uses at most one `ECDH-P384` key on a card, to unwrap those keys, and its slot is named in session's own decision record, not here; it has a card of its own, never sluis's. While the self-hosted installation is only a testing area, session uses software keys there: the same set on every node, and no card.

**Amended 2026-12-09.** The words above, "it has a card of its own, never sluis's", hold for a host with a server of its own. On a self-hosted machine with one YubiKey, session shares sluis's card and its slot `9d`: one card, one atom card driver, one key socket and the same PIV slot. The `ECDH-P384` key of `9d` unwraps the working keys of both products. The driver does no per-caller scoping, by the owner's decision of 2026-12-09, and the risk is accepted ([Accepted risk](#accepted-risk)). session's decision record 0046 (signed recipients list, shared slot) holds the full decision.

## Accepted risk

The trust boundary is the machine plus the card. A compromise of either product exposes both.

- **What it means.** Anything that can reach the driver socket can unwrap both products' working keys. The driver tells the callers apart by uid at its socket and no further: it does not scope a key, a slot or a purpose to a caller ([socket guard](../../../docs/socket-guard.md)).
- **Who accepted it.** The owner, on 2026-12-09, for a self-hosted machine with one YubiKey. This page records the decision. It adds no scoping to the driver and `slotplan` enforces nothing about it.

Alternatives not taken:

- The same card with separate slots and a per-caller allow list.
- The same slot with a per-caller key derivation.
- A separate card per product.

## Timing of the RSA row

One `RS256` signature takes about 0.17 s on a YubiKey 5 with firmware 5.8 (median 173 ms of 50, against 148 ms for `ES384` on the same card, measured 2026-11-08). The card driver admits four at once and refuses the rest as `busy`. See [algorithms](../../docs/algorithms.md).
