// Package policy loads a Cedar policy bundle through the source port and decides with cedar-go, by the loading rules of record 0019
// (docs/decisions/0019-the-policy-bundle-and-its-loader.md) as record 0052 left them: the document is the plain bundle its source serves,
// with no signature, no publisher and no seq. The Rust crate atoom-policy in the same directory does the same with cedar-policy, and the
// two run the one decision test set in testdata/.
//
// The layers, each usable alone:
//
//   - ParseBundle and Compile: the payload (schema, policies, templates, links), read under the strict profile and validated against the
//     schema in strict mode.
//   - Set.Decide: one decision over the entities the caller gives, with no I/O, carrying the digest of the set.
//   - New, Loader.Reload and Loader.Run: the cold start, the atomic swap, the last good set and the refresh over the source port. A
//     signed document (a JWS) is refused as not a plain document (ErrNotPlain), and there is no seq floor: a document with the digest in
//     force is the same, and any other valid one replaces the set.
//
// Trust in a document is who may write its source and which workload may read it (record 0052); the loader checks no signature.
//
// Cedar is used as a library (record 0011): the request and the entities are cedar-go's own types.
package policy
