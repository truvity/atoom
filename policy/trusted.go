package policy

import (
	"crypto/sha512"
	"errors"

	"github.com/truvity/atoom/signed"
)

// Trust is how a host trusts the document its source serves (record 0051). A host chooses one explicitly; the zero value is TrustSigned,
// so that a host written before the choice existed keeps verifying, and a document is never read unsigned by omission.
type Trust int

const (
	// TrustSigned reads the document as a signed JWS, verified under Options.Publishers, with its seq held against the one in force
	// (record 0019). Options.Publishers is required.
	TrustSigned Trust = iota
	// TrustSource trusts the configuration by its delivery path, that is by who may write the source and by the workload identity of
	// the reader. The document is the bundle payload itself, not signed; there are no publishers and no seq floor. Options.Publishers
	// must be empty.
	TrustSource
)

func (t Trust) String() string {
	switch t {
	case TrustSigned:
		return "signed"
	case TrustSource:
		return "source"
	}
	return "unknown"
}

// ErrNotPlain is the refusal of a signed document by a loader that trusts its source: the document has the members of a JWS, and a
// plain document is the bundle payload itself. A host that serves signed documents runs TrustSigned.
var ErrNotPlain = errors.New("policy: trusted source: not a plain document: it is a signed document (a JWS), and the source mode reads the bundle payload itself")

// ErrTooLarge is the refusal of a plain document larger than MaxDocument.
var ErrTooLarge = errors.New("policy: trusted source: the document is larger than the bound")

// PlainDocument takes the bytes of a document of a trusted source as the payload of the bundle: the same bound as a signed document, no
// JWS, no seq (it is 0) and no signature. Its digest is the SHA-384 of the bytes, which is what DigestHex of the signed path says of the
// payload. The payload is ParseBundle's.
func PlainDocument(doc []byte) (*Verified, error) {
	if len(doc) > MaxDocument {
		return nil, ErrTooLarge
	}
	// A JWS in the general serialisation has a payload string and a signatures list; a bundle has neither member.
	if top, ok := signed.ParseObject(doc); ok {
		_, isPayload := top.Str("payload")
		_, isSignatures := top.Arr("signatures")
		if isPayload && isSignatures {
			return nil, ErrNotPlain
		}
	}
	return &Verified{Payload: doc, Digest: sha512.Sum384(doc)}, nil
}
