// Package satoken verifies projected Kubernetes ServiceAccount tokens in the process, against the key set of the cluster's issuer
// (record 0027): the token check of the network listener of github.com/truvity/atoom/socket, which hands it to the listener through
// socket.TokenAuthenticator. It uses the standard library only.
//
// It is the Kubernetes ServiceAccount profile of [github.com/truvity/atoom/socket/jwks] (record 0046), which holds the rules of the
// verification: one issuer, RS256 and ES256, a typ absent or "JWT", iat required, and the longest lifetime. What stays here is the
// extraction of the kubernetes.io claims into an [Identity].
//
// A token is accepted when, in this order: the Authorization header is "Bearer" and at most 16 KiB; the token is three parts of strict
// base64url; its header is one strict JSON object with alg RS256 or ES256, a kid, a typ absent or "JWT", and none of crit, jku, jwk, x5u
// and x5c; the key set has the kid, of the header's algorithm (an RSA key of 2048 bits or more); the signature verifies; iss is the
// configured issuer; aud (a string or an array) holds the configured audience; exp and iat are present, now < exp + skew, iat <= now +
// skew and exp - iat <= the longest lifetime; nbf, when present, is <= now + skew; sub is system:serviceaccount:<namespace>:<name> and
// agrees with the kubernetes.io claims; kubernetes.io holds the namespace, the ServiceAccount's name and uid, and the pod's name and
// uid (the token is bound to a pod). The pod's liveness is not checked: a token of a deleted pod is accepted until it expires.
//
// Every refusal is an [Error], a fixed word for the log ("missing", "malformed", "signature", "kid", "issuer", "audience", "expired",
// "not_yet_valid", "lifetime", "claims", "keys"), never the token. "keys" means that the verifier holds no key set recent enough to
// verify with.
//
// The key set is fetched in the background from the issuer's discovery document (or a configured URL), refreshed every 15 minutes (or
// at the answer's Cache-Control max-age, when it is between 5 minutes and 24 hours), fetched again for an unknown kid at most once per
// 30 seconds by one fetch that every waiting request shares, and kept for at most 24 hours when a refresh fails. The fetch is https
// only, follows no redirect and reads no proxy variable; the key endpoint may be on a loopback or private address (the API server of
// the cluster), and never on a link-local one.
package satoken

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/truvity/atoom/socket/jwks"
)

// Error is the refusal of a token: a fixed word for the log.
type Error string

func (e Error) Error() string { return string(e) }

// The refusals.
const (
	ErrMissing     Error = "missing"       // no Authorization header
	ErrMalformed   Error = "malformed"     // not "Bearer", too large, not three parts of base64url, a header or claims that are no strict JSON object, a header outside the rule
	ErrKid         Error = "kid"           // the key set has no key of the kid and the algorithm, even after a fetch
	ErrSignature   Error = "signature"     // the signature does not verify
	ErrIssuer      Error = "issuer"        // iss is not the configured issuer
	ErrAudience    Error = "audience"      // aud does not hold the configured audience
	ErrExpired     Error = "expired"       // now >= exp + skew
	ErrNotYetValid Error = "not_yet_valid" // iat or nbf after now + skew
	ErrLifetime    Error = "lifetime"      // exp - iat longer than the longest lifetime
	ErrClaims      Error = "claims"        // exp or iat missing, or sub and the kubernetes.io claims missing or disagreeing
	ErrKeys        Error = "keys"          // no key set recent enough to verify with
)

// Limits and defaults of record 0027 (the package jwks holds them).
const (
	// MaxTokenSize bounds the value of the Authorization header.
	MaxTokenSize = jwks.DefaultMaxTokenSize
	// DefaultSkew is the clock skew allowed by default; MaxSkew is the most that Options.Skew may be.
	DefaultSkew = jwks.DefaultSkew
	MaxSkew     = jwks.MaxSkew
	// DefaultMaxLifetime is the longest lifetime (exp - iat) accepted by default.
	DefaultMaxLifetime = jwks.DefaultMaxLifetime
	// DefaultKeepLastGood is how long the last key set that was fetched is used when the fetches fail.
	DefaultKeepLastGood = jwks.DefaultKeepLastGood
	// RefreshEvery is how often the key set is fetched, unless the answer's max-age says otherwise within [MinMaxAge, MaxMaxAge].
	RefreshEvery = jwks.RefreshEvery
	MinMaxAge    = jwks.MinMaxAge
	MaxMaxAge    = jwks.MaxMaxAge
	// UnknownKidEvery bounds the fetches that an unknown kid causes.
	UnknownKidEvery = jwks.DefaultUnknownKidFloor
	// RetryEvery is when a failed fetch is tried again by the background loop.
	RetryEvery = jwks.RetryEvery
	// FetchTimeout and MaxKeySetSize bound one fetch (the discovery document and the key set each).
	FetchTimeout  = jwks.FetchTimeout
	MaxKeySetSize = jwks.MaxKeySetSize
)

// Options configure a Verifier.
type Options struct {
	// Issuer is the cluster's issuer, compared with iss as an exact string. Required. Without JWKSURL it is an https URL, and the key
	// set is found by its discovery document (<issuer>/.well-known/openid-configuration), whose issuer must be this one.
	Issuer string
	// Audience is the host's audience, one per service, which aud must hold. Required.
	Audience string
	// JWKSURL, when set, is the https URL of the key set, in place of the issuer's discovery: the API server's own /openid/v1/jwks
	// inside a cluster without egress.
	JWKSURL string
	// JWKSCAFile, when set, is the PEM file of the CAs the key set's server is verified against (the cluster's CA file); the default is
	// the system's roots. It is read at each fetch.
	JWKSCAFile string
	// JWKSBearerFile, when set, is a file whose content is sent as a bearer token with each fetch to the host of the configured source
	// (JWKSURL, or the issuer): the pod's own token, for a key set the API server serves to authenticated callers. It is read at each
	// fetch.
	JWKSBearerFile string
	// Skew is the clock skew allowed: 0 means DefaultSkew; at most MaxSkew.
	Skew time.Duration
	// MaxLifetime is the longest exp - iat accepted: 0 means DefaultMaxLifetime.
	MaxLifetime time.Duration
	// KeepLastGood is how long the last key set fetched is used while the fetches fail: 0 means DefaultKeepLastGood.
	KeepLastGood time.Duration
	// Now is the clock of the token checks, of the age of the key set and of the limit of fetches for an unknown kid; nil means
	// time.Now.
	Now func() time.Time
	// Logger receives the failures of the fetches; nil means slog.Default().
	Logger *slog.Logger
}

// Identity is what a verified token says.
type Identity struct {
	Issuer            string
	Namespace         string
	ServiceAccount    string
	ServiceAccountUID string
	Pod, PodUID       string
	Node, NodeUID     string // empty when the cluster does not set them
	TokenID           string // jti, empty when the cluster does not set it
	Expiry            time.Time
}

// Verifier verifies tokens of one issuer and one audience. It is safe for use from several goroutines.
type Verifier struct {
	v *jwks.Verifier
}

// New checks the options and starts fetching the key set in the background, until ctx ends. Until the first key set is in, every
// token is refused with [ErrKeys]; [Verifier.Ready] says when it is in.
func New(ctx context.Context, o Options) (*Verifier, error) {
	switch {
	case o.Issuer == "":
		return nil, errors.New("satoken: an issuer is required")
	case o.Audience == "":
		return nil, errors.New("satoken: an audience is required")
	case o.Skew < 0 || o.Skew > MaxSkew:
		return nil, errors.New("satoken: the skew is from 0 to 5 minutes")
	case o.MaxLifetime < 0 || o.KeepLastGood < 0:
		return nil, errors.New("satoken: a duration is not negative")
	}
	v, err := jwks.New(ctx, jwks.Options{
		Profile: jwks.Profile{
			Audiences:   []string{o.Audience},
			Algorithms:  []jwks.Algorithm{jwks.RS256, jwks.ES256},
			Types:       []string{jwks.TypeAbsent, jwks.TypeJWT},
			Skew:        o.Skew,
			MaxLifetime: o.MaxLifetime,
		},
		Issuers: []jwks.Issuer{{
			Name:       o.Issuer,
			JWKSURI:    o.JWKSURL,
			CAFile:     o.JWKSCAFile,
			BearerFile: o.JWKSBearerFile,
			// The key endpoint is the cluster's API server, which is on a private address (and a test issuer is on the loopback).
			AllowPrivate: true,
		}},
		KeepLastGood: o.KeepLastGood,
		Now:          o.Now,
		Logger:       o.Logger,
	})
	if err != nil {
		return nil, errors.New("satoken: " + strings.TrimPrefix(err.Error(), "jwks: "))
	}
	// The key set is fetched now, in the background, and refreshed (the listener's readiness waits for it).
	v.Start(ctx)
	return &Verifier{v: v}, nil
}

// Ready reports whether the verifier holds a key set recent enough to verify with: for the readiness of the host.
func (v *Verifier) Ready() bool { return v.v.Ready() }

// Verify reads the Authorization header of a request and verifies its bearer token.
func (v *Verifier) Verify(ctx context.Context, h http.Header) (Identity, error) {
	vals := h.Values("Authorization")
	if len(vals) == 0 {
		return Identity{}, ErrMissing
	}
	if len(vals) != 1 || len(vals[0]) > MaxTokenSize {
		return Identity{}, ErrMalformed
	}
	scheme, token, ok := strings.Cut(vals[0], " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return Identity{}, ErrMalformed
	}
	return v.VerifyToken(ctx, token)
}

// VerifyToken verifies a token.
func (v *Verifier) VerifyToken(ctx context.Context, token string) (Identity, error) {
	res, err := v.v.Verify(ctx, token)
	if err != nil {
		return Identity{}, refusal(err)
	}
	id, err := identity(res.Payload)
	if err != nil {
		return Identity{}, err
	}
	id.Issuer = res.Issuer
	id.Expiry = res.Claims.ExpiresAt
	id.TokenID = res.Claims.ID
	return id, nil
}

// refusal maps a refusal of the package jwks to the word of this package: the rules of the header (an algorithm or a typ outside the
// profile) are "malformed" here, and an ID token's claims are "claims".
func refusal(err error) error {
	var e jwks.Error
	if !errors.As(err, &e) {
		return ErrMalformed
	}
	switch e {
	case jwks.ErrKid:
		return ErrKid
	case jwks.ErrSignature:
		return ErrSignature
	case jwks.ErrIssuer:
		return ErrIssuer
	case jwks.ErrAudience:
		return ErrAudience
	case jwks.ErrExpired:
		return ErrExpired
	case jwks.ErrNotYetValid:
		return ErrNotYetValid
	case jwks.ErrLifetime:
		return ErrLifetime
	case jwks.ErrClaims, jwks.ErrIDToken:
		return ErrClaims
	case jwks.ErrKeys:
		return ErrKeys
	default: // malformed, algorithm, typ
		return ErrMalformed
	}
}
