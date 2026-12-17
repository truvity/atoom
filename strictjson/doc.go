// Package strictjson reads one JSON object under the strict profile of a configuration document (records 0019, 0032 and 0052): a
// duplicate member is refused at any depth, a nesting deeper than 64 is refused, and so are bytes that are not UTF-8, a lone surrogate
// escape and anything after the object. encoding/json has none of these rules. The policy loader reads a bundle with it; the Rust twin
// is the crate atoom-strictjson in the same directory, and both run the vectors in testdata/.
//
// It moved out of the module signed when the signed mode was removed (record 0052), so that a payload reader keeps the profile without a
// library named for signatures.
package strictjson
