# The strict JSON reader

A configuration document of this repository, a policy bundle, the items of a config kind of the state block or the declaration of purposes of a key driver (`--purposes`, [record 0058](../../docs/decisions/0058-the-declaration-of-purposes-is-read-strictly-and-a-der-signature-is-two-integers.md)), is read under one profile ([record 0019](../../docs/decisions/0019-the-policy-bundle-and-its-loader.md), [record 0032](../../docs/decisions/0032-signed-config-and-secrets-in-the-state-block.md)). Since [record 0052](../../docs/decisions/0052-configuration-is-never-signed-and-the-signed-mode-is-removed.md) the document is the plain payload its source serves, and this library is what holds the profile, in Go and in Rust, with one set of vectors.

## What it refuses

- **Anything but one JSON object.** An array, a string, a number or `null` at the top, an empty text, and any text after the object other than white space.
- **A duplicate member,** at any depth, also when one of the two names is spelled with an escape. The same name in two different objects is not a duplicate.
- **A nesting deeper than 64.** The top object is at depth 0; a member or an element is one deeper than what holds it, a scalar included.
- **Bytes that are not UTF-8,** and a `\u` escape of a surrogate that is not half of a pair. `encoding/json` would replace both with U+FFFD, and the two languages would then disagree about a document.
- **A number too large for a 64-bit float** ([record 0057](../../docs/decisions/0057-a-number-too-large-for-a-float-is-refused-by-both-readers.md)): one whose magnitude rounds to infinity, such as `1e400`, `-1e400` or an integer of 400 digits. `serde_json` refuses it; the Go reader keeps the text of a number, so it parses each one to check its range. A number that rounds to zero (`1e-400`) and an integer wider than 64 bits that a float holds are read, in both. The text of a number is kept as written; only its range is checked.

A refusal says only that the bytes are not a document of the profile: the reader names no rule and no value. The reader of the payload (the bundle's members, an item's message) checks the rest.

## The vectors

[`testdata/strict-json.json`](../testdata/strict-json.json) holds the cases, each a text (or its bytes in base64, where they are not UTF-8) and whether it is read. The Go module and the Rust crate run it; each also builds the deep texts of the nesting bound in its own test.

## Where it came from

The reader was written for the signed document's verifier, moved to the library `signed` by record 0032, and moved here unchanged by record 0052, when `signed` was removed with the signed mode.
