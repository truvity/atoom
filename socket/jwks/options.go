package jwks

import (
	"encoding/json"
	"log/slog"
	"time"
)

// Algorithm is a JWS algorithm that this package verifies. Nothing else ever reaches a key: not none, not the HMAC family.
type Algorithm string

// The algorithms. An RSA key must be 2048 bits or more; an EC key must be P-256 with ES256 and P-384 with ES384.
const (
	RS256 Algorithm = "RS256" // RSASSA-PKCS1-v1_5 with SHA-256
	ES256 Algorithm = "ES256" // ECDSA on P-256 with SHA-256
	ES384 Algorithm = "ES384" // ECDSA on P-384 with SHA-384
)

// The values of a profile's Types: the typ headers a token may carry.
const (
	TypeAbsent = ""       // no typ header
	TypeJWT    = "JWT"    // "typ": "JWT" (an issuer that does not follow RFC 9068)
	TypeATJWT  = "at+jwt" // "typ": "at+jwt" (RFC 9068 access tokens)
)

// AudienceRule says how a token's aud is matched against the accepted audiences.
type AudienceRule uint8

const (
	// AudienceInherit on an Issuer takes the Profile's rule; on a Profile it means AudienceAny.
	AudienceInherit AudienceRule = iota
	// AudienceAny means that aud (a string or an array) holds at least one accepted audience; other values may be there too.
	AudienceAny
	// AudienceExact means that aud holds exactly one value (a string, or an array of one), and it is an accepted audience. A list that holds ours
	// plus others is refused.
	AudienceExact
)

// Limits and defaults.
const (
	// DefaultMaxTokenSize bounds a token (and a satoken Authorization header) when the profile sets none.
	DefaultMaxTokenSize = 16 << 10
	// DefaultSkew is the clock skew allowed when none is set; MaxSkew is the most that a skew may be.
	DefaultSkew = 60 * time.Second
	MaxSkew     = 5 * time.Minute
	// DefaultMaxLifetime is the longest exp - iat accepted when none is set.
	DefaultMaxLifetime = 24 * time.Hour
	// DefaultKeepLastGood is how long the last key set fetched is used when the fetches fail.
	DefaultKeepLastGood = 24 * time.Hour
	// RefreshEvery is how often a key set is fetched, unless the answer's max-age says otherwise within [MinMaxAge, MaxMaxAge].
	RefreshEvery = 15 * time.Minute
	MinMaxAge    = 5 * time.Minute
	MaxMaxAge    = 24 * time.Hour
	// DefaultUnknownKidFloor is the least time between two fetches that an unknown kid causes, per issuer.
	DefaultUnknownKidFloor = 30 * time.Second
	// RetryEvery is when a failed fetch is tried again by the background loop.
	RetryEvery = 30 * time.Second
	// FetchTimeout bounds one fetch (the discovery document and the key set each); MaxKeySetSize bounds the body of an answer; MaxKeys
	// bounds the number of keys in a set (a set with more is refused as a whole).
	FetchTimeout  = 10 * time.Second
	MaxKeySetSize = 256 << 10
	MaxKeys       = 64
)

// Profile is what a caller sets: the rules a token must meet. An Issuer may override the audiences, the algorithms, the longest
// lifetime and the skew; the rest holds for every issuer.
type Profile struct {
	// Audiences are the accepted audiences, one or a list. Required here or on each issuer (or per call, see [WithAudience], which
	// replaces them).
	Audiences []string
	// Audience is the rule for matching aud: AudienceAny (the default) or AudienceExact.
	Audience AudienceRule
	// Algorithms is the allow-set, from RS256, ES256 and ES384. Required here or on each issuer.
	Algorithms []Algorithm
	// Types is the allow-set of the typ header, from TypeAbsent, TypeJWT and TypeATJWT. Required here or on each issuer; an Issuer's own
	// Types replace it for that issuer.
	Types []string
	// IATOptional makes iat optional; by default iat is required. Without iat the lifetime cap is checked as exp - now (plus the skew).
	IATOptional bool
	// MaxLifetime is the longest exp - iat accepted: 0 means DefaultMaxLifetime.
	MaxLifetime time.Duration
	// Skew is the clock skew allowed: 0 means DefaultSkew; at most MaxSkew.
	Skew time.Duration
	// MaxTokenSize is the largest token in bytes: 0 means DefaultMaxTokenSize.
	MaxTokenSize int
}

// Issuer is one issuer a verifier trusts, keyed by its iss. A token whose iss is not among the issuers is refused before any key is
// looked for (with exactly one issuer, the signature is checked first, as satoken always has).
type Issuer struct {
	// Name is the issuer, compared with iss as an exact string. Required. Without JWKSURI and StaticKeys it is an https URL, and the
	// key set is found by its discovery document (<Name>/.well-known/openid-configuration), whose issuer must be exactly Name.
	Name string
	// JWKSURI, when set, is the https URL of the key set, in place of discovery. It must not be set together with StaticKeys.
	JWKSURI string
	// StaticKeys, when set, is a JSON Web Key Set document that is used as it is: nothing is fetched, the set never goes stale. It is
	// for a host that holds the keys itself and for the tests of a consumer (no HTTP).
	StaticKeys []byte
	// CAFile, when set, is the PEM file of the CAs the key endpoint is verified against; the default is the system's roots. It is read at
	// each fetch.
	CAFile string
	// BearerFile, when set, is a file whose content is sent as a bearer token with each fetch to the host of the configured source
	// (JWKSURI, or the issuer): the pod's own token, for a key set that the API server serves to authenticated callers. It is read at
	// each fetch.
	BearerFile string
	// AllowPrivate allows the key endpoint on a loopback, private (RFC 1918, unique-local) or shared (CGNAT) address: an in-cluster API
	// server, or a test server on 127.0.0.1. It is per issuer, and nothing else turns a check off: link-local (the metadata address),
	// multicast and unspecified addresses are refused even then.
	AllowPrivate bool

	// The overrides of the Profile, for this issuer; the zero value takes the Profile's.
	Audiences   []string
	Audience    AudienceRule
	Algorithms  []Algorithm
	Types       []string // the allow-set of typ for this issuer: one that sends no typ takes TypeAbsent, one that sends "JWT" takes TypeJWT
	MaxLifetime time.Duration
	Skew        time.Duration
}

// Options configure a Verifier.
type Options struct {
	// Profile holds the defaults and the rules of every issuer.
	Profile Profile
	// Issuers are the trusted issuers; at least one, with distinct names.
	Issuers []Issuer
	// KeepLastGood is how long the last key set fetched is used while the fetches fail: 0 means DefaultKeepLastGood.
	KeepLastGood time.Duration
	// UnknownKidFloor is the least time between two fetches that an unknown kid causes, per issuer: 0 means DefaultUnknownKidFloor.
	UnknownKidFloor time.Duration
	// Now is the clock of the token checks, of the age of the key sets and of the floor; nil means time.Now.
	Now func() time.Time
	// Logger receives the failures of the fetches; nil means slog.Default().
	Logger *slog.Logger
}

// Claims are the standard claims of a verified token. A claim the token does not carry is the zero value.
type Claims struct {
	Issuer    string    // iss
	Subject   string    // sub
	Audience  []string  // aud, as a list
	ID        string    // jti
	IssuedAt  time.Time // iat; zero when the profile made it optional and the token has none
	ExpiresAt time.Time // exp
	NotBefore time.Time // nbf; zero when absent
}

// Result is a verified token: it says that the token is genuine and acceptable under the profile, and nothing about what the caller is.
type Result struct {
	// Issuer is the configured issuer that matched.
	Issuer string
	// Claims are the standard claims, typed.
	Claims Claims
	// Raw is every claim, as decoded from the payload (numbers are json.Number).
	Raw map[string]any
	// Payload is the payload as the token carried it (verified, and one strict JSON object): for a profile that reads nested claims
	// itself, with its own rules.
	Payload json.RawMessage
	// Algorithm, KeyID and Type are the header's: Type is TypeAbsent when the token has no typ.
	Algorithm Algorithm
	KeyID     string
	Type      string
}

// VerifyOption changes one call of Verify.
type VerifyOption func(*callOptions)

type callOptions struct{ audiences []string }

// WithAudience replaces the accepted audiences, for this call, of every issuer: the audience a caller chooses per request. The issuer's
// rule (any or exact) still applies.
func WithAudience(audiences ...string) VerifyOption {
	return func(c *callOptions) { c.audiences = audiences }
}
