# signed

The signed document ([record 0019](../docs/decisions/0019-the-policy-bundle-and-its-loader.md), "The signed document"; moved here by [record 0032](../docs/decisions/0032-signed-config-and-secrets-in-the-state-block.md)): a JWS in the general JSON serialisation, ES384, whose protected header names `kid`, `seq` and `kind`, verified under the keys a host pins. It reads no payload and links no engine, so that a reader of signed config that has no Cedar, such as the [state block](../blocks/state/README.md), verifies exactly as the [policy loader](../policy/README.md) does. It is a shared library (`tools/isolation/shared.txt`): any library of the repository may require it. The page is [docs/signed-document.md](docs/signed-document.md).

| | Go | Rust |
| --- | --- | --- |
| Library | module `github.com/truvity/atoom/signed` | crate `atoom-signed` (`atoom_signed`) |
| Verify, steps 1 to 4 | `VerifyDocument(doc, kind, publishers)` | `verify(doc, kind, publishers)` |
| The sequence, step 5 | `Compare(inForce, seq, digest, v)` | `sequence(in_force, v)` |
| Pinned keys | `PublisherFromSPKI(kid, der, coSigns...)` | `Publisher::from_spki`, `Publisher::from_point` |
| Strict JSON | `ParseObject` (a duplicate member or a nesting deeper than 64 is refused) | `json::parse`, `json::exactly`, `json::get` |
| Vectors | `go test` runs [`testdata/`](testdata/) | `cargo test` runs the same file |

`policy` keeps every name it had (`policy.VerifyDocument`, `atoom_policy::verify` and the rest) as an alias of this library's, and runs the same vectors through them, so a caller of `policy` changes nothing.

```go
pub, _ := signed.PublisherFromSPKI("publisher-1", spkiDER)
v, err := signed.VerifyDocument(doc, "AuditLog", []signed.Publisher{pub})
// err is a *signed.Refused (step and rule) or nil; v.Seq, v.Payload, v.DigestHex()
```
