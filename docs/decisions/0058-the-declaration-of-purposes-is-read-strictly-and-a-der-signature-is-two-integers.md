# 0058. The declaration of purposes is read under the strict profile, and a DER signature is two integers

Status: accepted, 2026-12-18 (hardening pass). It applies the strict profile of a configuration document ([record 0052](0052-configuration-is-never-signed-and-the-signed-mode-is-removed.md), after [0019](0019-the-policy-bundle-and-its-loader.md) and [0032](0032-signed-config-and-secrets-in-the-state-block.md)) to one more document, and changes no other record.

## Context

**The declaration of purposes.** A host gives a key driver the purposes it serves as a JSON file (`--purposes`, read by `purpose.Parse` in the module `key`; [the declaration](../../key/docs/key-port.md#the-declaration-of-purposes)). The file decides which operations a driver allows for each key. `Parse` read it with `encoding/json`, which has three loose rules:

- a member given twice is taken from its last copy, with no error;
- a member's name matches a field in any case, so `Operations` is `operations`;
- after the object, a `]` or a `}` was taken as the end of the input, because `Decoder.More` reports false for them.

Together, `{"name": "a", "algorithm": "ES256", "operations": [], "Operations": ["sign"]}` reads as "no operations" to a person and starts the driver with `sign` allowed. `encoding/json` also replaces bytes that are not UTF-8 and lone surrogate escapes with U+FFFD, so two readers of the same file can see different strings.

The repository already has a reader without these rules: `strictjson` reads the policy bundle and the items of a config document under one profile (one object, nothing after it, no member twice at any depth, valid UTF-8, no lone surrogate, at most 64 levels). It is a shared library (`tools/isolation/shared.txt`) with no dependency beyond the standard library, so the port `key` may require it.

**The DER form of a signature.** `signature.DERToRaw` makes the raw `r||s` of a JWS from the DER that `Sign` returns, and says it refuses what is not strict DER. It read the DER with `encoding/asn1` into a struct of two integers, and `encoding/asn1` skips any element after a struct's last field inside the `SEQUENCE` (a rule kept for the extensions of X.509). So `SEQUENCE { r, s, INTEGER 1 }` was converted, while `crypto/ecdsa.VerifyASN1` refuses it: the two readings of one signature disagreed.

## Decision

- **`purpose.Parse` reads the file under the strict profile** with `strictjson.ParseObject`, and then requires every member's name to be spelt exactly: the top object has only `purposes`, and each declaration only `name`, `algorithm`, `operations`, `slot`, `pin_policy` and `touch_policy`. Only then does `encoding/json` type the values, when there is nothing left for its case folding and its last-copy rule to choose between. A refusal is a path and a word, as before: it does not repeat a member's name or a value. `New` (the Go form) is unchanged.
- **`signature.DERToRaw` reads `SEQUENCE { r INTEGER, s INTEGER }` and nothing else.** The `SEQUENCE` is read as a raw value and its two integers one by one, and both the body of the `SEQUENCE` and the input after it must be used up. `encoding/asn1` keeps refusing a non-minimal length, a non-minimal integer and the indefinite length of BER. What `DERToRaw` accepts is now exactly the one DER encoding of its `r` and `s`: `RawToDER` gives the same bytes back, and a fuzz test holds it to that.
- Both are **breaking**: a file or a signature that was taken before may be refused. The changelog's upgrade entry names the inputs.

## Consequences

- A declaration file means one thing to every reader of the file. The purposes a host hands a driver through the registry's entry settings, and the token block's own declaration, are read by other readers that still match member names in any case; they are left for a later change. A host whose file has a member twice, a member in another case, a `]` or `}` after the object, bytes that are not UTF-8 or a lone surrogate escape gets a refusal at the start of the driver, before anything is opened, and fixes the file.
- The module `key` requires `strictjson`. The modules that require `key` and read a declaration list it as an indirect requirement. No Rust code reads a declaration or converts a signature, so no Rust twin changes, and `strictjson`'s shared vectors are unchanged.
- No driver returns a signature with an extra element: every driver signs with `crypto/ecdsa`, KMS or a card, and each returns two integers. The change refuses only a signature that `VerifyASN1` already refuses.

## Roads not taken

| Road | Why not |
| --- | --- |
| Keep `encoding/json` and only add a check for trailing bytes | It leaves the duplicate and the case-folded member, the two that make a file mean two things |
| Decode the declarations from the `strictjson` tree by hand | Two typing paths for one struct. The tree proves the shape; `encoding/json` then types it with nothing to choose between |
| Parse the DER with `golang.org/x/crypto/cryptobyte`, as `crypto/ecdsa` does | A port requires only the ConnectRPC and Protobuf runtimes (the isolation rule). The standard library reads it as strictly in a few lines |
| Compare the input with a re-encoding of `r` and `s` | It also works, but says less about what was wrong. Reading the two integers and requiring both inputs to be used up states the rule directly |
