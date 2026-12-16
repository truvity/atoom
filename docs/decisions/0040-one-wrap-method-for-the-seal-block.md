# 0040. One wrap method for the seal block on every installation shape: ECDH P-384 through the key port, no symmetric mode, tenants kept apart by seal scopes

Status: accepted, 2026-12-03 (owner decision); partly superseded by [0048](0048-a-root-layer-encrypt-and-decrypt-with-an-encryption-context.md): its "no symmetric mode" (no encryption context and no IAM per tenant at the key service) and its "no key-port call that makes a data key"; ECDH on every shape stays as the card-direct method for tier-0 hosts, and tenants stay seal scopes

## Context

The `seal` block ([record 0008](0008-blocks.md), moved from sluis key@ by [record 0013](0013-what-moves-from-sluis.md)) makes data keys in software and keeps them only wrapped. Its page says how a wrap is made ([the seal block](../../blocks/seal/docs/seal-block.md#data-keys-and-wraps)): ECDH-ES on P-384 with an ephemeral key, HKDF-SHA384 over `domain | installation | scope | purpose | generation | recipient`, and AES key wrap (RFC 3394). Making a wrap needs only the recipient's public key; opening one asks the key port for the ECDH with the recipient's private key, which stays in the key store.

The block runs on three installation shapes, and the key store differs on each:

- **a board**, whose key store is a card (the card driver, today `key/yubikeypiv`, [record 0026](0026-one-yubikey-driver-over-direct-usb.md)), one per node;
- **AWS**, whose key store is KMS (`key/awskms`);
- **development**, whose key store is files (`key/software`).

A second way to make and protect data keys was on the table for AWS: KMS's own `GenerateDataKey` under a symmetric key, with an encryption context per tenant, and IAM conditions per tenant at the key service. The `key/awskms` layout page already says the key port has no call for it ([What is not here](../../key/awskms/docs/layout.md#what-is-not-here)), and left the door open for a new call "decided with its consumer". A host that serves several sites or tenants in one installation asked how its tenants are kept apart if not that way. The owner decided on 2026-12-03.

## Decision

### One wrap method, on every installation shape

- **The seal block keeps one wrap method everywhere:** a data key made in software, wrapped for each recipient by ECDH P-384 through the key port, with the derivation and the key wrap of the block's page. Nothing in the block, its envelope or its wraps in the store changes by shape.
- **On a board** the recipient is the card's key-agreement slot: one wrap per card. Any node wraps for the others with their public keys alone, so a data key that one node makes is wrapped for every card of the recipients' list at once. A replacement card gets its wraps from its peers: a node that opens the keys runs `Rewrap` once the new card's public key is among the recipients.
- **On AWS** the recipient is a KMS P-384 key-agreement key (`ECC_NIST_P384`, `KEY_AGREEMENT`) reached through `key/awskms`: `Ecdh` is `DeriveSharedSecret`, and a wrap for it is made from its public key.
- **In development** the recipient is a key of `key/software`.

### No symmetric mode

- **No KMS `GenerateDataKey` under a symmetric key with an encryption context**, in the block or in a driver.
- **No key-port call that makes a data key.** The key port keeps its rule that a key never leaves a store, and the door that the `key/awskms` layout page left open for such a call is closed by this record. A consumer that needs one again needs a record that supersedes this one.

### Tenants of one installation are kept apart by seal scopes

- **A tenant is a seal scope.** The scope is bound into each wrap's derivation, so a wrap of one scope opens nothing of another, and each scope has its own data keys, generations and seal limit. `Erase` deletes one scope's wraps and nothing else.
- **The host's rules decide who reaches which scope** (`Options.Rules`, asked before every call, with the scope; `MayCreate` keeps a caller from planting a key for a scope the host never made).
- **What does not keep tenants apart:** a KMS encryption context per tenant and IAM per tenant. The key service sees one wrapping key per recipient and no tenant.

### A host with several sites or tenants needs no atoom change

A host that serves several sites or tenants in one installation (for example, a web-session service whose sites are its tenants) builds on what exists:

- **a seal scope per tenant**, for every purpose it seals or hashes under;
- **per-tenant signing purposes** on the token block's ring ([record 0024](0024-the-rotation-ring-of-the-token-block.md)): each purpose has its own key and its own ring, so a tenant's keys rotate, retire and are revoked alone. With `key/awskms` that is one KMS key per purpose, found by its alias (`alias/<prefix>/<purpose>`) or named in `Options.KeyIDs`. A tenant added is a purpose added to the declaration that the host passes at its start;
- **the tenant as a leading part of its own store keys**, so that a tenant's items are one prefix for a query and for a delete.

**IAM separation is between installations, not between tenants:** one store table per scope (the scope one instance serves), with each role allowed only its own table. Tenants inside one installation are kept apart by seal scopes, the host's rules and per-scope data keys. The layout of `store/dynamodb` is unchanged.

## Consequences

- No code changes. The block, the key port, `key/awskms`, `key/software` and the card driver already do what this record says; it fixes the method so that no second one is added.
- One wrap format and one kit path for every shape, and a board needs no cloud key service.
- **What is given up, honestly:**
  - **Per-tenant entries in the cloud audit log.** `DeriveSharedSecret` carries no encryption context, and the block's cache makes one ECDH per key and time to live, not per value. The record of who reached which tenant's data is the host's facts (`Options.Observe`) and its audit, not the key service's log.
  - **IAM conditions per tenant at the key service.** A role that may call `DeriveSharedSecret` on a wrapping key reaches every scope wrapped for it; the boundary between tenants is the host's rules and the per-scope data keys.
  - **Automatic rotation of a symmetric key by KMS.** Data keys rotate by a new generation (`Rotate`, and the seal limit on its own); a wrapping key rotates by a new key: the host adds its public key to the recipients, `Rewrap` writes the wraps, and the old key leaves the list.
- A host may keep a symmetric KMS key for its own reasons; the seal block does not use one, and `key/awskms` does not touch one.

## Roads not taken

| Road | Why not |
| --- | --- |
| A symmetric mode on AWS: `GenerateDataKey` under one symmetric KMS key with an encryption context per tenant | A card's PIV application cannot wrap with a KMS-style context, so a board could never use it. It would mean two wrap formats and two kit paths for good. A board that must keep working with no cloud key service reachable must not depend on one |
| A key-port call that makes a data key (the door of the `key/awskms` layout page) | The same two formats by another route, and the port's rule that a key never leaves a store would break for one driver |
| Tenancy by `dynamodb:LeadingKeys` in `store/dynamodb`, a partition and a static role per scope inside one table | Not needed: a table per scope, each role allowed only its table, gives the same separation with the layout unchanged |
| A KMS encryption context per tenant and IAM per tenant | Tenancy is kept by seal scopes bound into the wraps, the host's rules and per-scope data keys; a second boundary at the key service would exist on AWS only, and the block would have to name tenants to the driver |
