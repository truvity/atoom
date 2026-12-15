package satoken

import (
	"time"

	"github.com/truvity/atoom/socket/jwks"
)

// The view that this profile has of a key set, over the package jwks: the algorithms of this profile are RS256 and ES256, so a P-384 key
// is not a usable key here. The unit tests of the profile hold the view to its rules.

const (
	algRS256 = jwks.RS256
	algES256 = jwks.ES256
)

// publicKey is one usable key of the key set, by its algorithm.
type publicKey struct{ alg jwks.Algorithm }

// parseKeySet reads the usable keys of a key set by kid, for the algorithms of this profile.
func parseKeySet(body []byte) (map[string][]publicKey, error) {
	set, err := jwks.ParseKeySet(body, algRS256, algES256)
	if err != nil {
		return nil, err
	}
	out := map[string][]publicKey{}
	for kid, algs := range set {
		for _, a := range algs {
			out[kid] = append(out[kid], publicKey{alg: a})
		}
	}
	return out, nil
}

// maxAgeOf reads max-age of a Cache-Control header; 0 when there is none.
func maxAgeOf(h string) time.Duration { return jwks.MaxAge(h) }

// nextRefresh is when the key set is fetched again after a good fetch.
func nextRefresh(maxAge time.Duration) time.Duration { return jwks.NextRefresh(maxAge) }
