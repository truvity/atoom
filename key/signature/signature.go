// Package signature converts an ECDSA signature between the two forms that meet at the key port: the ASN.1 DER form that Sign
// returns (RFC 3279, section 2.2.3: SEQUENCE { r INTEGER, s INTEGER }) and the raw form that a JWS carries (RFC 7518, section 3.4:
// r then s, each as a fixed-length big-endian octet string, 64 octets for ES256 and 96 for ES384).
//
// The port returns DER and stays so (docs/algorithms.md, "DER and raw signatures"): every driver and every verifier already speaks it, and
// the conversion is a few lines that a JWS signer calls once. DERToRaw is that call. RS256 has no DER form and needs no conversion: its
// signature is the octet string of RFC 8017 that a JWS carries as it is.
package signature

import (
	"encoding/asn1"
	"errors"
	"math/big"
)

// The algorithms the conversion knows.
const (
	ES256 = "ES256"
	ES384 = "ES384"
)

// ErrAlgorithm is an algorithm that is not ES256 or ES384.
var ErrAlgorithm = errors.New("signature: the algorithm is not ES256 or ES384")

// ErrSignature is a signature that is not of the form it is said to be, or whose values do not fit the curve.
var ErrSignature = errors.New("signature: not a well-formed ECDSA signature for the algorithm")

// Size is the length in octets of each of r and s for the algorithm: 32 for ES256, 48 for ES384, and 0 for any other.
func Size(algorithm string) int {
	switch algorithm {
	case ES256:
		return 32
	case ES384:
		return 48
	}
	return 0
}

// ecdsaSig is the DER form.
type ecdsaSig struct{ R, S *big.Int }

// DERToRaw converts the DER signature that Sign returns to the raw r||s form of a JWS: 2 x Size(algorithm) octets. It reads the
// form that crypto/ecdsa's VerifyASN1 reads: one SEQUENCE of exactly two INTEGERs, r and s, in strict DER (minimal lengths and
// integers), with nothing after s inside the SEQUENCE and nothing after the SEQUENCE. It refuses any other input, and a signature whose
// r or s is zero, negative or wider than the curve's size in octets. It does not compare r and s with the curve order, as
// VerifyASN1 does; no verifier accepts a signature whose r or s is at or above the order.
func DERToRaw(algorithm string, der []byte) ([]byte, error) {
	n := Size(algorithm)
	if n == 0 {
		return nil, ErrAlgorithm
	}
	r, s, ok := parseDER(der)
	if !ok || r.Sign() <= 0 || s.Sign() <= 0 || r.BitLen() > n*8 || s.BitLen() > n*8 {
		return nil, ErrSignature
	}
	raw := make([]byte, 2*n)
	r.FillBytes(raw[:n])
	s.FillBytes(raw[n:])
	return raw, nil
}

// parseDER reads SEQUENCE { r INTEGER, s INTEGER } and requires that both the outer input and the body of the SEQUENCE are used up.
// encoding/asn1 alone would read a struct and skip whatever follows its last field inside the SEQUENCE, which VerifyASN1 refuses; so
// the SEQUENCE is read as a raw value and its two INTEGERs one by one. encoding/asn1 already refuses a length or an INTEGER that is
// not minimal and the indefinite length of BER.
func parseDER(der []byte) (r, s *big.Int, ok bool) {
	var seq asn1.RawValue
	rest, err := asn1.Unmarshal(der, &seq)
	if err != nil || len(rest) != 0 || seq.Class != asn1.ClassUniversal || seq.Tag != asn1.TagSequence || !seq.IsCompound {
		return nil, nil, false
	}
	inner, err := asn1.Unmarshal(seq.Bytes, &r)
	if err != nil {
		return nil, nil, false
	}
	inner, err = asn1.Unmarshal(inner, &s)
	if err != nil || len(inner) != 0 || r == nil || s == nil {
		return nil, nil, false
	}
	return r, s, true
}

// RawToDER is the other way: it converts the raw r||s of a JWS (2 x Size(algorithm) octets) to the DER form that crypto/ecdsa's
// VerifyASN1 and the port take. It refuses a raw signature of another length, and one whose r or s is zero.
func RawToDER(algorithm string, raw []byte) ([]byte, error) {
	n := Size(algorithm)
	if n == 0 {
		return nil, ErrAlgorithm
	}
	if len(raw) != 2*n {
		return nil, ErrSignature
	}
	sig := ecdsaSig{R: new(big.Int).SetBytes(raw[:n]), S: new(big.Int).SetBytes(raw[n:])}
	if sig.R.Sign() == 0 || sig.S.Sign() == 0 {
		return nil, ErrSignature
	}
	der, err := asn1.Marshal(sig)
	if err != nil {
		return nil, ErrSignature
	}
	return der, nil
}
