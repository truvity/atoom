# 0057. A number too large for a float is refused by both readers

Status: accepted, 2026-12-18 (hardening pass). Refines the strict profile of [0019](0019-the-policy-bundle-and-its-loader.md) and [0032](0032-signed-config-and-secrets-in-the-state-block.md), which [0052](0052-configuration-is-never-signed-and-the-signed-mode-is-removed.md) moved to `strictjson`.

## Context

A configuration document is read under one strict profile, in Go and in Rust, and both readers run one set of vectors. The profile said nothing about the range of a number, and the two readers disagreed about it.

- **Rust** (`atoom_strictjson::parse`) reads with `serde_json`, which has neither `arbitrary_precision` nor `float_roundtrip` in this workspace. A number that is not a 64-bit integer is parsed as an `f64`, and one whose magnitude rounds to infinity is refused (`NumberOutOfRange`): `1e400`, `-1e400`, an integer of 400 digits. A number that rounds to zero (`1e-400`) is read as 0.
- **Go** (`strictjson.ParseObject`) reads with `encoding/json` and `UseNumber`, which keeps the text of a number and parses nothing, so it read all of them.

So one document, `{"schema":"...","policies":{"p":1e400}}`, was refused by the Rust policy loader as a `payload` fault with the id `""`, and read by the Go one, which then refused it as a `payload` fault with the id `policies`. A JWS-shaped document with such a number was `ErrNotPlain` in Go and a bundle fault in Rust. Any other reader of the profile saw the same split.

## Decision

**A number whose magnitude rounds to infinity as a 64-bit float is refused, anywhere in the document, by both readers.** The Go reader parses the text of each number with `strconv.ParseFloat(_, 64)` and refuses the document when the result is infinite (`ErrRange` to infinity). Nothing changes in Rust, which already refused it.

A number that rounds to zero, and an integer wider than 64 bits that a float holds, are read by both. The text of a number is kept as written; only its range is checked.

[`strictjson/testdata/strict-json.json`](../../strictjson/testdata/strict-json.json) holds the rule: `1e400`, `-1e400`, `1E400` deep in an object and an integer of 400 digits are refused; the largest finite number, `1e-400` and an integer of 30 digits are read. [`policy/testdata/bundles.json`](../../policy/testdata/bundles.json) has the bundle case, a `payload` fault with the id `""` in both languages.

## Consequences

- The two readers agree on every number except within one unit in the last place of the largest finite float (below), and so do the policy loaders and every other reader of the profile.
- A document that Go read before and Rust refused is now refused by Go too. No such document can have worked across both languages, and no real configuration holds a number that large.
- **A known split stays in the readers of tokens**, which have their own decoders and do not use `strictjson`: the Rust reader of `socket/satoken` (`socket/src/satoken/json.rs`, over `serde_json`) refuses `1e400`, while the Go readers of `socket/satoken`, `socket/jwks` and the token block's JOSE code (`blocks/token/jose.go`) read with `UseNumber` and accept it. Bringing them to this rule is a follow-up; this record does not change them.
- Near the largest finite number, the rounding of `serde_json` without `float_roundtrip` can differ from Go's by one unit in the last place, so a text within that unit of the boundary may still be read by one reader and refused by the other. The vectors do not hold such a text. No configuration has a reason to hold one.

## Roads not taken

| Road | Why not |
| --- | --- |
| Accept in Rust (`serde_json` with `arbitrary_precision`) | The feature is unified across the workspace and changes `serde_json::Number` for every crate that uses it. It would also put a number that no reader can use into a document that was read as valid |
| Leave the split and list it as a known difference | The profile exists so that both languages agree on what a document is. A split here is a document that one loader applies and the other refuses |
| Refuse every number that a float does not hold exactly | It would refuse ordinary decimals such as `0.1`. A range check is the rule `serde_json` already applies |
