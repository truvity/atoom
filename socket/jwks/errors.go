package jwks

// Error is the refusal of a token: a fixed word for the log, never the token. A caller tells the refusals apart with errors.Is
// (errors.Is(err, jwks.ErrExpired)) or errors.As.
type Error string

func (e Error) Error() string { return string(e) }

// The refusals, in the order in which a token meets them.
const (
	// ErrNoToken: the request has no token in the named header, or the header is empty (VerifyRequest and Middleware only). It is not
	// ErrMalformed: a host that also accepts a client certificate falls back to it on this one.
	ErrNoToken Error = "no_token"
	// ErrMalformed: too large, not three parts of strict base64url, a header or claims that are no strict JSON object (one object, no
	// duplicate member), a forbidden header (crit, jku, jwk, x5u, x5c), no alg or kid in the header, or a claim of the wrong type.
	ErrMalformed Error = "malformed"
	// ErrAlgorithm: the header's alg is none, an HMAC algorithm, any algorithm outside RS256, ES256 and ES384, or one the issuer's profile
	// does not accept.
	ErrAlgorithm Error = "algorithm"
	// ErrType: the header's typ is not in the profile's allow-set.
	ErrType Error = "typ"
	// ErrIssuer: iss is not one of the configured issuers (or, with one issuer, is not it).
	ErrIssuer Error = "issuer"
	// ErrKeys: the verifier holds no key set of the issuer recent enough to verify with (none fetched yet, or the last good one is older
	// than the keep-last-good window): the issuer's keys are unavailable.
	ErrKeys Error = "keys"
	// ErrKid: the issuer's key set has no key of the kid and the algorithm, even after the one fetch that an unknown kid may cause.
	ErrKid Error = "kid"
	// ErrSignature: the signature does not verify.
	ErrSignature Error = "signature"
	// ErrAudience: aud does not hold an accepted audience (or, in the exact rule, is not exactly one accepted value).
	ErrAudience Error = "audience"
	// ErrClaims: exp, or iat when the profile requires it, is missing or is no date; exp is not after iat; sub or jti is no string.
	ErrClaims Error = "claims"
	// ErrExpired: now >= exp + skew.
	ErrExpired Error = "expired"
	// ErrNotYetValid: iat or nbf is after now + skew.
	ErrNotYetValid Error = "not_yet_valid"
	// ErrLifetime: exp - iat is longer than the longest lifetime.
	ErrLifetime Error = "lifetime"
	// ErrIDToken: the token carries nonce or at_hash, which an access token does not: an ID token is not accepted.
	ErrIDToken Error = "id_token"
	// ErrCaller: the token is good but its sub is not on the caller list of the Middleware (answered 403).
	ErrCaller Error = "caller"
)
