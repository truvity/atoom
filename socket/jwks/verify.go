package jwks

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"time"
)

func errorf(format string, a ...any) error { return fmt.Errorf("jwks: "+format, a...) }

// issuer is a configured issuer with the profile resolved for it.
type issuer struct {
	name        string
	src         *source
	algs        []Algorithm
	types       []string
	auds        []string
	rule        AudienceRule
	maxLifetime time.Duration
	skew        time.Duration
}

// Verifier verifies tokens of the configured issuers under one profile. It is safe for use from many goroutines at once, per request,
// with its key sets shared: the cache is read under a short lock, a fetch for an unknown kid is made once while other requests go on
// verifying with the keys they have, and every request that waits for a fetch shares its result.
type Verifier struct {
	ctx     context.Context // the fetches run until it ends
	o       Options
	byName  map[string]*issuer
	only    *issuer // the one issuer, when there is exactly one
	order   []*issuer
	started sync.Once
	maxSize int
	iatOpt  bool
}

// New checks the options and returns a verifier. It makes no request and starts nothing: a missing discovery document or key set shows
// as [ErrKeys] on each request, never as an error of New. The first request that needs a key set fetches it (one fetch, shared, and at
// most one attempt in 30 seconds when it fails; a request waits for it at most the fetch timeout), and a set that is older than its
// refresh interval is refreshed by the first request that sees it. ctx bounds those fetches. A host that wants to fail fast calls
// [Verifier.Prefetch] at startup; one that wants the key sets kept warm with no request calls [Verifier.Start].
func New(ctx context.Context, o Options) (*Verifier, error) {
	p := o.Profile
	switch {
	case len(o.Issuers) == 0:
		return nil, errors.New("jwks: an issuer is required")
	case p.Skew < 0 || p.Skew > MaxSkew:
		return nil, errors.New("jwks: the skew is from 0 to 5 minutes")
	case p.MaxLifetime < 0 || o.KeepLastGood < 0 || o.UnknownKidFloor < 0 || p.MaxTokenSize < 0:
		return nil, errors.New("jwks: a duration or a size is not negative")
	}
	if p.Skew == 0 {
		p.Skew = DefaultSkew
	}
	if p.MaxLifetime == 0 {
		p.MaxLifetime = DefaultMaxLifetime
	}
	if p.MaxTokenSize == 0 {
		p.MaxTokenSize = DefaultMaxTokenSize
	}
	if o.KeepLastGood == 0 {
		o.KeepLastGood = DefaultKeepLastGood
	}
	if o.UnknownKidFloor == 0 {
		o.UnknownKidFloor = DefaultUnknownKidFloor
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	o.Profile = p
	v := &Verifier{ctx: ctx, o: o, byName: map[string]*issuer{}, maxSize: p.MaxTokenSize, iatOpt: p.IATOptional}
	for _, c := range o.Issuers {
		is, err := v.resolve(c)
		if err != nil {
			return nil, err
		}
		if _, dup := v.byName[c.Name]; dup {
			return nil, errorf("issuer %q twice", c.Name)
		}
		v.byName[c.Name] = is
		v.order = append(v.order, is)
	}
	if len(o.Issuers) == 1 {
		v.only = v.byName[o.Issuers[0].Name]
	}
	return v, nil
}

// Start fetches the key sets in the background, now and at each refresh (retrying a failure every 30 seconds), until ctx ends: a host
// that wants them warm before the first request, and [Verifier.Ready] to say when they are in. It returns at once; a second call does
// nothing. Without it the key sets are fetched by the requests that need them.
func (v *Verifier) Start(ctx context.Context) {
	v.started.Do(func() {
		for _, is := range v.order {
			if !is.src.static {
				go is.src.loop(ctx)
			}
		}
	})
}

// Prefetch fetches the key set of every issuer now and returns an error that names each issuer whose set could not be fetched (and why,
// with no credential in it), for a host that wants to fail at startup. The fetches run in parallel and end with ctx. A failure is not
// final: the verifier fetches again on a request. A static issuer has nothing to fetch.
func (v *Verifier) Prefetch(ctx context.Context) error {
	waits := make([]chan struct{}, len(v.order))
	for n, is := range v.order {
		s := is.src
		if s.static {
			continue
		}
		s.mu.Lock()
		waits[n] = s.inflight
		if waits[n] == nil {
			waits[n] = s.startFetchLocked(ctx)
		}
		s.mu.Unlock()
	}
	var errs []error
	for n, is := range v.order {
		if waits[n] == nil {
			continue
		}
		select {
		case <-waits[n]:
		case <-ctx.Done():
			errs = append(errs, errorf("issuer %q: %v", is.name, ctx.Err()))
			continue
		}
		s := is.src
		s.mu.Lock()
		fresh, why := s.freshLocked(), s.lastErr
		s.mu.Unlock()
		if !fresh {
			errs = append(errs, errorf("issuer %q: the key set was not fetched: %s", is.name, why))
		}
	}
	return errors.Join(errs...)
}

// resolve checks an issuer entry and applies the profile's defaults to it.
func (v *Verifier) resolve(c Issuer) (*issuer, error) {
	p := v.o.Profile
	if c.Name == "" {
		return nil, errors.New("jwks: an issuer needs a name")
	}
	if len(c.StaticKeys) > 0 && c.JWKSURI != "" {
		return nil, errorf("issuer %q: StaticKeys and JWKSURI are exclusive", c.Name)
	}
	is := &issuer{name: c.Name, algs: p.Algorithms, types: p.Types, auds: p.Audiences, rule: p.Audience, maxLifetime: p.MaxLifetime, skew: p.Skew}
	if len(c.Algorithms) > 0 {
		is.algs = c.Algorithms
	}
	if len(c.Types) > 0 {
		is.types = c.Types
	}
	if len(c.Audiences) > 0 {
		is.auds = c.Audiences
	}
	if c.Audience != AudienceInherit {
		is.rule = c.Audience
	}
	if c.MaxLifetime < 0 || c.Skew < 0 || c.Skew > MaxSkew {
		return nil, errorf("issuer %q: a lifetime is not negative and the skew is from 0 to 5 minutes", c.Name)
	}
	if c.MaxLifetime > 0 {
		is.maxLifetime = c.MaxLifetime
	}
	if c.Skew > 0 {
		is.skew = c.Skew
	}
	if is.rule == AudienceInherit {
		is.rule = AudienceAny
	}
	if len(is.algs) == 0 {
		return nil, errorf("issuer %q: no algorithm (set them on the profile or the issuer)", c.Name)
	}
	for _, a := range is.algs {
		if a != RS256 && a != ES256 && a != ES384 {
			return nil, errorf("issuer %q: an algorithm outside RS256, ES256 and ES384", c.Name)
		}
	}
	if len(is.types) == 0 {
		return nil, errorf("issuer %q: no token type (set them on the profile or the issuer: TypeAbsent, TypeJWT, TypeATJWT)", c.Name)
	}
	for _, t := range is.types {
		if t != TypeAbsent && t != TypeJWT && t != TypeATJWT {
			return nil, errorf("issuer %q: an unknown token type %q", c.Name, t)
		}
	}
	if len(is.auds) == 0 {
		return nil, errorf("issuer %q: no audience (set it on the profile or the issuer)", c.Name)
	}
	for _, a := range is.auds {
		if a == "" {
			return nil, errorf("issuer %q: an empty audience", c.Name)
		}
	}
	src, err := newSource(v, c)
	if err != nil {
		return nil, err
	}
	is.src = src
	return is, nil
}

// Ready reports whether every issuer holds a key set recent enough to verify with: for the readiness of a host.
func (v *Verifier) Ready() bool {
	for _, is := range v.order {
		if !is.src.ready() {
			return false
		}
	}
	return true
}

// IssuerReady reports whether the named issuer holds a key set recent enough to verify with; false for a name that is not configured.
func (v *Verifier) IssuerReady(name string) bool {
	is, ok := v.byName[name]
	return ok && is.src.ready()
}

// Verify verifies a token under the profile: in this order, its shape and header, the issuer (picked by iss before any key is looked
// for when there are several), the key, the signature, then the claims. A refusal is an [Error]; the token never appears in it.
func (v *Verifier) Verify(ctx context.Context, token string, opts ...VerifyOption) (Result, error) {
	var call callOptions
	for _, f := range opts {
		f(&call)
	}
	if len(token) > v.maxSize {
		return Result{}, ErrMalformed
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return Result{}, ErrMalformed
	}
	var raw [3][]byte
	for i, p := range parts {
		b, err := base64.RawURLEncoding.Strict().DecodeString(p)
		if err != nil || len(b) == 0 {
			return Result{}, ErrMalformed
		}
		raw[i] = b
	}
	h, err := parseHeader(raw[0])
	if err != nil {
		return Result{}, err
	}
	is := v.only
	if is == nil {
		// Several issuers: the issuer picks the keys, and only the keys. Nothing else of the unverified payload is read before the
		// signature has verified.
		c, err := strictObject(raw[1])
		if err != nil {
			return Result{}, ErrMalformed
		}
		iss, _, err := stringOf(c, "iss")
		if err != nil || iss == "" {
			return Result{}, ErrIssuer
		}
		if is = v.byName[iss]; is == nil {
			return Result{}, ErrIssuer
		}
	}
	if !slices.Contains(is.types, h.typ) {
		return Result{}, ErrType
	}
	if !containsAlg(is.algs, h.alg) {
		return Result{}, ErrAlgorithm
	}
	keys, err := is.src.key(ctx, h.kid, h.alg)
	if err != nil {
		return Result{}, err
	}
	sig := raw[2]
	ok := false
	for _, k := range keys {
		if k.verify(parts[0]+"."+parts[1], sig) {
			ok = true
			break
		}
	}
	if !ok {
		return Result{}, ErrSignature
	}
	c, err := v.claims(is, raw[1], call.audiences)
	if err != nil {
		return Result{}, err
	}
	var rawMap map[string]any
	dec := json.NewDecoder(strings.NewReader(string(raw[1])))
	dec.UseNumber()
	if err := dec.Decode(&rawMap); err != nil {
		return Result{}, ErrMalformed
	}
	return Result{Issuer: is.name, Claims: c, Raw: rawMap, Payload: raw[1], Algorithm: h.alg, KeyID: h.kid, Type: h.typ}, nil
}

// claims checks the claims of a token whose signature verified, in the order of record 0027.
func (v *Verifier) claims(is *issuer, b []byte, callAuds []string) (Claims, error) {
	m, err := strictObject(b)
	if err != nil {
		return Claims{}, ErrMalformed
	}
	var c Claims
	if iss, _, err := stringOf(m, "iss"); err != nil || iss != is.name {
		return Claims{}, ErrIssuer
	}
	c.Issuer = is.name
	accepted := is.auds
	if len(callAuds) > 0 {
		accepted = callAuds
	}
	have, ok := audiences(m["aud"])
	if !ok || !audienceMatches(have, accepted, is.rule) {
		return Claims{}, ErrAudience
	}
	c.Audience = have
	if _, ok := m["nonce"]; ok {
		return Claims{}, ErrIDToken
	}
	if _, ok := m["at_hash"]; ok {
		return Claims{}, ErrIDToken
	}
	now, skew := v.o.Now(), is.skew
	exp, okExp, errExp := numericDate(m, "exp")
	iat, okIat, errIat := numericDate(m, "iat")
	if !okExp || errExp != nil || errIat != nil || (!okIat && !v.iatOpt) {
		return Claims{}, ErrClaims
	}
	if !now.Before(exp.Add(skew)) {
		return Claims{}, ErrExpired
	}
	if okIat {
		if iat.After(now.Add(skew)) {
			return Claims{}, ErrNotYetValid
		}
		if exp.Sub(iat) > is.maxLifetime {
			return Claims{}, ErrLifetime
		}
		if !exp.After(iat) {
			return Claims{}, ErrClaims
		}
		c.IssuedAt = iat
	} else if exp.Sub(now) > is.maxLifetime+skew {
		// No iat: the cap holds from now.
		return Claims{}, ErrLifetime
	}
	if nbf, ok, err := numericDate(m, "nbf"); err != nil {
		return Claims{}, ErrClaims
	} else if ok {
		if nbf.After(now.Add(skew)) {
			return Claims{}, ErrNotYetValid
		}
		c.NotBefore = nbf
	}
	c.ExpiresAt = exp
	var errSub, errJTI error
	c.Subject, _, errSub = stringOf(m, "sub")
	c.ID, _, errJTI = stringOf(m, "jti")
	if errSub != nil || errJTI != nil {
		return Claims{}, ErrClaims
	}
	return c, nil
}
