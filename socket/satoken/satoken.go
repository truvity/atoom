// Package satoken verifies projected Kubernetes ServiceAccount tokens in the process, against the key set of the cluster's issuer
// (record 0027): the token check of the network listener of github.com/truvity/atoom/socket, which hands it to the listener through
// socket.TokenAuthenticator. It uses the standard library only.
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
// 30 seconds by one fetch that every waiting request shares, and kept for at most 24 hours when a refresh fails.
package satoken

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"log/slog"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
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

// Limits and defaults of record 0027.
const (
	// MaxTokenSize bounds the value of the Authorization header.
	MaxTokenSize = 16 << 10
	// DefaultSkew is the clock skew allowed by default; MaxSkew is the most that Options.Skew may be.
	DefaultSkew = 60 * time.Second
	MaxSkew     = 5 * time.Minute
	// DefaultMaxLifetime is the longest lifetime (exp - iat) accepted by default.
	DefaultMaxLifetime = 24 * time.Hour
	// DefaultKeepLastGood is how long the last key set that was fetched is used when the fetches fail.
	DefaultKeepLastGood = 24 * time.Hour
	// RefreshEvery is how often the key set is fetched, unless the answer's max-age says otherwise within [MinMaxAge, MaxMaxAge].
	RefreshEvery = 15 * time.Minute
	MinMaxAge    = 5 * time.Minute
	MaxMaxAge    = 24 * time.Hour
	// UnknownKidEvery bounds the fetches that an unknown kid causes.
	UnknownKidEvery = 30 * time.Second
	// RetryEvery is when a failed fetch is tried again by the background loop.
	RetryEvery = 30 * time.Second
	// FetchTimeout and MaxKeySetSize bound one fetch (the discovery document and the key set each).
	FetchTimeout  = 10 * time.Second
	MaxKeySetSize = 256 << 10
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
	ctx     context.Context // the fetches run until it ends
	o       Options
	client  *http.Client
	srcHost string

	mu           sync.Mutex
	keys         map[string][]publicKey // by kid
	fetched      time.Time              // when the keys were fetched (o.Now)
	inflight     chan struct{}
	lastKidFetch time.Time
	next         time.Duration // when the loop fetches again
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
	if o.Skew == 0 {
		o.Skew = DefaultSkew
	}
	if o.MaxLifetime == 0 {
		o.MaxLifetime = DefaultMaxLifetime
	}
	if o.KeepLastGood == 0 {
		o.KeepLastGood = DefaultKeepLastGood
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	src := o.JWKSURL
	if src == "" {
		src = o.Issuer
	}
	u, err := url.Parse(src)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		if o.JWKSURL == "" {
			return nil, errors.New("satoken: without a key-set URL the issuer is an https URL (its discovery document)")
		}
		return nil, errors.New("satoken: the key-set URL is an https URL")
	}
	if o.JWKSCAFile != "" {
		if _, err := rootsOf(o.JWKSCAFile); err != nil {
			return nil, err
		}
	}
	v := &Verifier{ctx: ctx, o: o, srcHost: u.Host, next: RefreshEvery}
	v.client = &http.Client{
		Timeout: FetchTimeout,
		CheckRedirect: func(r *http.Request, via []*http.Request) error {
			if len(via) >= 3 || r.URL.Scheme != "https" {
				return errors.New("a redirect that is not https, or too many")
			}
			return nil
		},
	}
	go v.loop(ctx)
	return v, nil
}

// Ready reports whether the verifier holds a key set recent enough to verify with: for the readiness of the host.
func (v *Verifier) Ready() bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.freshLocked()
}

func (v *Verifier) freshLocked() bool {
	return v.keys != nil && v.o.Now().Sub(v.fetched) <= v.o.KeepLastGood
}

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
	if len(token) > MaxTokenSize {
		return Identity{}, ErrMalformed
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return Identity{}, ErrMalformed
	}
	var raw [3][]byte
	for i, p := range parts {
		b, err := base64.RawURLEncoding.Strict().DecodeString(p)
		if err != nil || len(b) == 0 {
			return Identity{}, ErrMalformed
		}
		raw[i] = b
	}
	alg, kid, err := parseHeader(raw[0])
	if err != nil {
		return Identity{}, err
	}
	key, err := v.key(ctx, kid, alg)
	if err != nil {
		return Identity{}, err
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if !key.verify(digest[:], raw[2]) {
		return Identity{}, ErrSignature
	}
	return v.claims(raw[1])
}

// key finds the key of kid and alg, fetching the key set once more when the kid is not known.
func (v *Verifier) key(ctx context.Context, kid, alg string) (publicKey, error) {
	v.mu.Lock()
	if !v.freshLocked() {
		v.mu.Unlock()
		return publicKey{}, ErrKeys
	}
	if k, ok := v.lookupLocked(kid, alg); ok {
		v.mu.Unlock()
		return k, nil
	}
	if _, known := v.keys[kid]; known {
		// The kid is known with another algorithm: a fetch would not change that.
		v.mu.Unlock()
		return publicKey{}, ErrKid
	}
	var wait chan struct{}
	switch {
	case v.inflight != nil:
		wait = v.inflight
	case v.lastKidFetch.IsZero() || v.o.Now().Sub(v.lastKidFetch) >= UnknownKidEvery:
		v.lastKidFetch = v.o.Now()
		wait = v.startFetchLocked(v.ctx)
	}
	v.mu.Unlock()
	if wait == nil {
		return publicKey{}, ErrKid
	}
	select {
	case <-wait:
	case <-ctx.Done():
		return publicKey{}, ErrKid
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if !v.freshLocked() {
		return publicKey{}, ErrKeys
	}
	if k, ok := v.lookupLocked(kid, alg); ok {
		return k, nil
	}
	return publicKey{}, ErrKid
}

func (v *Verifier) lookupLocked(kid, alg string) (publicKey, bool) {
	for _, k := range v.keys[kid] {
		if k.alg == alg {
			return k, true
		}
	}
	return publicKey{}, false
}

// loop fetches the key set at the start and then at each refresh, until ctx ends.
func (v *Verifier) loop(ctx context.Context) {
	for {
		v.mu.Lock()
		wait := v.inflight
		if wait == nil {
			wait = v.startFetchLocked(ctx)
		}
		v.mu.Unlock()
		select {
		case <-wait:
		case <-ctx.Done():
			return
		}
		v.mu.Lock()
		next := v.next
		v.mu.Unlock()
		t := time.NewTimer(next)
		select {
		case <-t.C:
		case <-ctx.Done():
			t.Stop()
			return
		}
	}
}

// startFetchLocked starts one fetch, which every caller shares, and returns the channel closed when it is done. v.mu is held.
func (v *Verifier) startFetchLocked(ctx context.Context) chan struct{} {
	done := make(chan struct{})
	v.inflight = done
	go func() {
		keys, maxAge, err := v.fetch(ctx)
		v.mu.Lock()
		if err != nil {
			v.next = RetryEvery
			v.o.Logger.Warn("satoken: the key set was not fetched; the last one is kept", "issuer", v.o.Issuer, "error", err,
				"last_fetched", v.fetched)
		} else {
			v.keys, v.fetched = keys, v.o.Now()
			v.next = nextRefresh(maxAge)
		}
		v.inflight = nil
		v.mu.Unlock()
		close(done)
	}()
	return done
}

// nextRefresh is when the key set is fetched again after a good fetch: at the answer's max-age when it is within [MinMaxAge, MaxMaxAge],
// else RefreshEvery.
func nextRefresh(maxAge time.Duration) time.Duration {
	if maxAge >= MinMaxAge && maxAge <= MaxMaxAge {
		return maxAge
	}
	return RefreshEvery
}

// publicKey is one key of the key set.
type publicKey struct {
	alg string
	pub crypto.PublicKey
}

func (k publicKey) verify(digest, sig []byte) bool {
	switch pub := k.pub.(type) {
	case *rsa.PublicKey:
		return rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest, sig) == nil
	case *ecdsa.PublicKey:
		if len(sig) != 64 {
			return false
		}
		r, s := new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])
		return ecdsa.Verify(pub, digest, r, s)
	default:
		return false
	}
}

// readSecretFile reads a small file whose content is a token.
func readSecretFile(path string) (string, error) {
	b, err := os.ReadFile(path) //nolint:gosec // the host names the file
	if err != nil {
		return "", err
	}
	s := strings.TrimSpace(string(b))
	if s == "" {
		return "", errors.New("the bearer token file is empty")
	}
	return s, nil
}
