package jwks

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
)

// key is one key of a key set, with the algorithm it is good for.
type key struct {
	alg Algorithm
	pub crypto.PublicKey
}

// verify checks a signature over the signing input (the first two parts of the token, with the dot).
func (k key) verify(input string, sig []byte) bool {
	switch pub := k.pub.(type) {
	case *rsa.PublicKey:
		if k.alg != RS256 {
			return false
		}
		d := sha256.Sum256([]byte(input))
		return rsa.VerifyPKCS1v15(pub, crypto.SHA256, d[:], sig) == nil
	case *ecdsa.PublicKey:
		var digest []byte
		var n int
		switch k.alg {
		case ES256:
			d := sha256.Sum256([]byte(input))
			digest, n = d[:], 32
		case ES384:
			d := sha512.Sum384([]byte(input))
			digest, n = d[:], 48
		default:
			return false
		}
		if len(sig) != 2*n {
			return false
		}
		r, s := new(big.Int).SetBytes(sig[:n]), new(big.Int).SetBytes(sig[n:])
		return ecdsa.Verify(pub, digest, r, s)
	default:
		return false
	}
}

// jwk is one key of a JSON Web Key Set, as far as these tokens need.
type jwk struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Use string `json:"use"`
	Alg string `json:"alg"`
	N   string `json:"n"`
	E   string `json:"e"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

// parseKeySet reads the usable keys of a key set, by kid: RSA keys of 2048 bits or more (RS256), P-256 keys (ES256) and P-384 keys
// (ES384), each with a kid, for signatures. A key that is not usable is left out; a set with no usable key, or with more than MaxKeys
// entries, is a failure, so that the last good one is kept.
func parseKeySet(body []byte) (map[string][]key, error) {
	var set struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal(body, &set); err != nil {
		return nil, errors.New("the key set is not JSON")
	}
	if len(set.Keys) > MaxKeys {
		return nil, errors.New("the key set has too many keys")
	}
	out := map[string][]key{}
	for _, raw := range set.Keys {
		var k jwk
		if json.Unmarshal(raw, &k) != nil || k.Kid == "" || (k.Use != "" && k.Use != "sig") {
			continue
		}
		pk, ok := k.public()
		if !ok {
			continue
		}
		out[k.Kid] = append(out[k.Kid], pk)
	}
	if len(out) == 0 {
		return nil, errors.New("the key set has no usable key")
	}
	return out, nil
}

func (k jwk) public() (key, bool) {
	b64 := base64.RawURLEncoding.Strict()
	switch k.Kty {
	case "RSA":
		if k.Alg != "" && k.Alg != string(RS256) {
			return key{}, false
		}
		n, err1 := b64.DecodeString(k.N)
		e, err2 := b64.DecodeString(k.E)
		if err1 != nil || err2 != nil || len(e) == 0 || len(e) > 4 {
			return key{}, false
		}
		pub := &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}
		if pub.N.BitLen() < 2048 || pub.E < 3 || pub.E%2 == 0 {
			return key{}, false
		}
		return key{alg: RS256, pub: pub}, true
	case "EC":
		var alg Algorithm
		var curve elliptic.Curve
		var size int
		switch k.Crv {
		case "P-256":
			alg, curve, size = ES256, elliptic.P256(), 32
		case "P-384":
			alg, curve, size = ES384, elliptic.P384(), 48
		default:
			return key{}, false
		}
		if k.Alg != "" && k.Alg != string(alg) {
			return key{}, false
		}
		x, err1 := b64.DecodeString(k.X)
		y, err2 := b64.DecodeString(k.Y)
		if err1 != nil || err2 != nil || len(x) != size || len(y) != size {
			return key{}, false
		}
		pub, err := ecdsa.ParseUncompressedPublicKey(curve, append(append([]byte{4}, x...), y...))
		if err != nil {
			return key{}, false
		}
		return key{alg: alg, pub: pub}, true
	default:
		return key{}, false
	}
}

// ParseKeySet reports the usable keys of a JSON Web Key Set document: for each kid, the algorithms of its keys that are in allowed (all
// three when allowed is empty). An RSA key of 2048 bits or more is RS256, a P-256 key ES256 and a P-384 key ES384; a key with another
// "use" than "sig", another "alg" than its curve's, no kid or a weak size is left out. It errors on a set with no usable key or with more
// than MaxKeys entries. A host uses it to check a configured key set before it hands it to a verifier as Issuer.StaticKeys.
func ParseKeySet(body []byte, allowed ...Algorithm) (map[string][]Algorithm, error) {
	keys, err := parseKeySet(body)
	if err != nil {
		return nil, err
	}
	out := map[string][]Algorithm{}
	for kid, ks := range keys {
		for _, k := range ks {
			if len(allowed) > 0 && !containsAlg(allowed, k.alg) {
				continue
			}
			out[kid] = append(out[kid], k.alg)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("the key set has no usable key of the allowed algorithms")
	}
	return out, nil
}

func containsAlg(list []Algorithm, a Algorithm) bool {
	for _, x := range list {
		if x == a {
			return true
		}
	}
	return false
}
