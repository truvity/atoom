package policy

import "github.com/truvity/atoom/signed"

// The signed document is verified by the module signed (record 0032), which links no Cedar so that a reader of signed config without
// it verifies the same way. The names below stay so that a caller of this package does not change.

// MaxDocument is the largest signed document a loader reads: 3 MiB (record 0019).
const MaxDocument = signed.MaxDocument

type (
	// Publisher is a key the host pins: signed.Publisher.
	Publisher = signed.Publisher
	// Refused is a document refused at a step of the signature layer: signed.Refused.
	Refused = signed.Refused
	// Verified is a document whose signatures verified: signed.Verified.
	Verified = signed.Verified
	// Sequence is what the sequence number says about a verified document: signed.Sequence.
	Sequence = signed.Sequence
)

// The verdicts of step 5: signed.Newer, signed.Same, signed.Conflict and signed.Older.
const (
	Newer    = signed.Newer
	Same     = signed.Same
	Conflict = signed.Conflict
	Older    = signed.Older
)

// PublisherFromSPKI is a Publisher from the DER of a SubjectPublicKeyInfo of a P-384 key: signed.PublisherFromSPKI.
func PublisherFromSPKI(kid string, spkiDER []byte, coSigns ...string) (Publisher, error) {
	return signed.PublisherFromSPKI(kid, spkiDER, coSigns...)
}

// VerifyDocument takes steps 1 to 4 of record 0019: signed.VerifyDocument. The payload is ParseBundle's.
func VerifyDocument(doc []byte, kind string, publishers []Publisher) (*Verified, error) {
	return signed.VerifyDocument(doc, kind, publishers)
}

// Compare is step 5: signed.Compare.
func Compare(inForce bool, seq uint64, digest [48]byte, v *Verified) Sequence {
	return signed.Compare(inForce, seq, digest, v)
}
