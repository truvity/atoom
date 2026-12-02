// Package signed verifies a signed document (record 0019, "The signed document"; record 0032): a JWS in the general JSON
// serialisation, ES384, whose protected header names kid, seq and kind, under keys the host pins (Publisher). It reads no payload and
// links no engine, so that a reader of signed config that has no Cedar (the state block, audit's loader) verifies the same way the
// policy loader does. The Rust twin is the crate atoom-signed in the same directory; both run the vectors in testdata/.
//
//   - VerifyDocument: steps 1 to 4, the structure, the headers, the keys and the signatures; Compare: step 5, the sequence.
//   - ParseObject: one JSON object read with the two rules encoding/json lacks (a duplicate member and a nesting deeper than 64 are
//     refused), for a payload reader that holds the same profile.
//
// The package policy keeps every name it had (Publisher, VerifyDocument, Compare and the rest) as an alias of this package's.
package signed
