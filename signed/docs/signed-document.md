# The signed document

The format and the five steps of reading one are those of [record 0019](../../docs/decisions/0019-the-policy-bundle-and-its-loader.md), "The signed document", unchanged. [Record 0032](../../docs/decisions/0032-signed-config-and-secrets-in-the-state-block.md) moved the code out of `policy` into this library, which links no Cedar, so that the state block (which may not require `policy`) and the policy loader verify with one implementation per language.

## What it checks

1. **Structure.** At most 3 MiB; one JSON object with exactly `payload` and `signatures` (the general serialisation; the compact and flattened ones, an unprotected `header` and any other member are refused); at least one signature, each with exactly `protected` and `signature`.
2. **Headers.** Each protected header is base64url JSON with exactly `alg` (`ES384`), `kid`, `seq` (a positive integer below 2^53, the same in every signature) and `kind` (the kind asked for, so a document of one kind cannot be served as another's).
3. **Keys.** Each `kid` names a pinned key, at most once. Nothing in a document names or carries a key.
4. **Signatures.** Each signature is 96 bytes of `r` then `s` and verifies over `protected.payload` as received; at least one key without co-signs signed; every key whose co-signs name this kind signed.
5. **Sequence.** Against the document in force: a higher `seq` replaces it, the same `seq` and payload change nothing, the same `seq` with another payload and a lower `seq` are refused.

A refusal names the step and the rule, never a value. Base64url is decoded strictly (the alphabet of RFC 7515, no padding, no white space, no stray bit), and the JSON reader refuses a duplicate member at any depth, a nesting deeper than 64, bytes that are not UTF-8 and a lone surrogate escape, in both languages.

## The vectors

[`testdata/signed-document.json`](../testdata/signed-document.json) holds the publisher sets, the cases (each read or refused at a step) and the sequence verdicts. The Go module, the Rust crate and `policy` (through its aliases) all run it.
