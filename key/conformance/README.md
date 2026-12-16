# key/conformance

The conformance kit of the [key port](../README.md): the cases that every key driver must pass, run through the driver's ConnectRPC endpoint. The kit speaks the contract `atoom.key.v1alpha1` and nothing else, so it tests a driver in any language.

| | |
| --- | --- |
| Go module | `github.com/truvity/atoom/key/conformance` |
| Library | `conformance.Run(ctx, client, out)`, `conformance.RunCases`, `conformance.Suite()`, `conformance.Declaration()`, `conformance.RootDeclaration()`, `conformance.Dial(socket)` |
| Command | `key-conformance --socket PATH [--http1]`; `key-conformance --print-declaration [--root]` writes the kit's declaration of purposes, with its root purposes for `--root` |
| Exit status | 0 when no case failed and at least one ran; 1 when a case failed or none ran; 2 on a usage error |

## What it checks

Twenty-two cases (fifteen of the keys, and seven of the root layer, below): the capabilities (the declared purposes included); ensure, sign and verify for `ES384`, `ES256` and `RS256`, with the refusals of the wrong digest and the wrong algorithm, and for the two ECDSA algorithms the conversion of the DER signature to the raw `r||s` of a JWS and its verification; that `PublicKey` is what `Ensure` returned; `Ecdh` against a reference computation and a point off the curve; that a purpose the host did not declare is refused by every call that names one; the refusals of an unknown algorithm and the algorithm of another purpose; for each of `ES384`, `ES256` and `RS256`, that a digest of any other length than the algorithm's (none, one octet, one short, one long, the lengths of the other algorithms, SHA-512) is refused as `digest`; that the `key_id` of a signature is the `key_id` that `PublicKey` returns for the purpose, ends with the hex SHA-256 of the public key, does not change between calls and differs for another key; that an operation the host did not allow is refused (`Sign` of a purpose declared without `sign`, `Ecdh` of a signing purpose, `Sign` of an agreement purpose); and, for a store that attests, that the PIN release key signs no digest of the caller's.

**The root layer** ([the key port](../docs/key-port.md#the-root-layer)) has seven cases that run only for a store whose `Capabilities` list a purpose of the algorithm `ROOT` (`Case.Root`), and are skipped for every other store: a round trip of `Encrypt` and `Decrypt` under a context; a blob refused (`invalid_argument`, `blob`) under another domain, installation, scope, purpose or generation, for another root and when changed or cut; key material of 1 and 4096 octets taken and of none, 4097 and 8192 refused (`plaintext`); `GenerateDataKey` giving a 32-octet key whose blob `Decrypt`s to it, and another spec refused (`spec`); `GenerateDataKeyPairWithoutPlaintext` giving a public key and a private blob that `Decrypt`s to PKCS#8 DER with that public key, for `P-256` and `P-384`; a context that is absent or has an empty domain, installation, scope or purpose refused by each of the four calls (`context`); and the operations of the host: a purpose declared with `encrypt` only cannot `Decrypt`, one with `decrypt` only cannot `Encrypt` or make a key (`purpose`), a purpose that is not a root and a root that signs or agrees are refused (`algorithm`).

**The kit declares its own purposes** and no driver ever held one of the names: `conformance-es384`, `conformance-es256`, `conformance-rs256`, `conformance-agree`, `conformance-made-only` (`ES384` with no operation) and `pin-release` (the name a card gives its PIN release key). A host starts the driver under test with that declaration, so that a pass shows that the driver serves what its host declares. `conformance.Declaration()` returns it, and `key-conformance --print-declaration` writes it as the JSON file that every thin main takes as `--purposes`. A case that needs a purpose fails, and says what to do, when the store lists the case's algorithm and does not serve the kit's purpose as declared.

**The root purposes of the kit** are in `conformance.RootDeclaration()` and not in `Declaration()`, because a card and a file refuse a `ROOT` purpose: `conformance-root` and `conformance-root-other` (`encrypt` and `decrypt`; two roots, so that a blob of another root can be refused), `conformance-root-minter` (`encrypt` only) and `conformance-root-server` (`decrypt` only). A driver that serves the root layer is started with both (`key-conformance --print-declaration --root`). A driver that never makes a root (the KMS driver) needs the keys of the four purposes made by the deployment before the run.

A case that needs an algorithm or the attestation takes it from `Capabilities`: a store that does not declare it is not tested for it, and the report says `skip` with the reason (a card whose firmware or slot plan could not hold an algorithm is skipped for it, not failed). A run in which no case ran fails.

## Running it

- **Against a socket:** start the driver with the kit's declaration (`key-conformance --print-declaration > purposes.json`, then `--purposes purposes.json`), and run `key-conformance --socket PATH` after it serves. A card driver must be unlocked first. The cases make the keys of the kit's purposes when they are absent (on a card, in the slots `90` to `94` and `87`), so run it against a state of its own, never an installation's.
- **In process:** make the driver with `conformance.Declaration()` as its purposes, and `conformance.Run(ctx, client, os.Stdout)` over a client of your handler; the drivers of this repository do that in their tests.
- **In CI:** `just conformance` builds the kit once and runs it against every driver that has a `conformance.sh` (today `key/software`, through its thin main's socket). The card driver runs the kit in its own tests, over the fake card.

The documentation of the contract is [../docs/key-port.md](../docs/key-port.md). Where the code came from is in [provenance](../../docs/provenance.md#key-conformance).
