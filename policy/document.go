package policy

import (
	"crypto/sha512"
	"errors"

	"github.com/truvity/atoom/strictjson"
)

// The document is the plain bundle payload its source serves (record 0052): there is no signature, no publisher and no seq. Trust in it
// is who may write the source and which workload may read it.

// MaxDocument is the largest document a loader reads: 3 MiB (record 0019).
const MaxDocument = 3 << 20

// ErrNotPlain is the refusal of a signed document: it has the members of a JWS, and the document is the bundle payload itself. A source
// that still serves a JWS is found at the first read (record 0052).
var ErrNotPlain = errors.New("policy: not a plain document: it is a signed document (a JWS), and the loader reads the bundle payload itself")

// ErrTooLarge is the refusal of a document larger than MaxDocument.
var ErrTooLarge = errors.New("policy: the document is larger than the bound")

// readDocument checks the bound and refuses a JWS, and gives the digest of the bytes: the SHA-384 that sha384sum gives, which every
// decision and reload carries. The bytes are ParseBundle's.
func readDocument(doc []byte) ([48]byte, error) {
	if len(doc) > MaxDocument {
		return [48]byte{}, ErrTooLarge
	}
	// A JWS in the general serialisation has a payload string and a signatures list; a bundle has neither member.
	if top, ok := strictjson.ParseObject(doc); ok {
		_, isPayload := top.Str("payload")
		_, isSignatures := top.Arr("signatures")
		if isPayload && isSignatures {
			return [48]byte{}, ErrNotPlain
		}
	}
	return sha512.Sum384(doc), nil
}
