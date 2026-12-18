# strictjson

The strict JSON reader of a configuration document ([record 0052](../docs/decisions/0052-configuration-is-never-signed-and-the-signed-mode-is-removed.md); the profile is that of [record 0019](../docs/decisions/0019-the-policy-bundle-and-its-loader.md) and [record 0032](../docs/decisions/0032-signed-config-and-secrets-in-the-state-block.md)): one JSON object and nothing after it, with a duplicate member refused at any depth and a nesting deeper than 64 refused, the two rules that `encoding/json` and `serde_json` lack. The [policy loader](../policy/README.md) reads a bundle with it, the [state block](../blocks/state/README.md) the items of a config document, and the key port's `purpose.Parse` the declaration of purposes ([record 0058](../docs/decisions/0058-the-declaration-of-purposes-is-read-strictly-and-a-der-signature-is-two-integers.md)). It is a shared library (`tools/isolation/shared.txt`): any library of the repository may require it. The page is [docs/strict-json.md](docs/strict-json.md).

| | Go | Rust |
| --- | --- | --- |
| Library | module `github.com/truvity/atoom/strictjson` | crate `atoom-strictjson` (`atoom_strictjson`) |
| Read one object | `ParseObject(b) (*Object, bool)` | `parse(bytes) -> Option<Json>` |
| Members | `Object.Get`, `Str`, `Arr`, `Num`, `Exactly`, `Only` | `get`, `exactly` |
| The nesting bound | `MaxDepth` (64) | `MAX_DEPTH` (64) |
| Vectors | `go test` runs [`testdata/`](testdata/) | `cargo test` runs the same file |

```go
o, ok := strictjson.ParseObject(payload)
// ok is false for anything but one JSON object under the profile; o.Keys keeps the members in order
```

It moved here from the library `signed` when the signed mode was removed (record 0052), with no change to what it reads.
