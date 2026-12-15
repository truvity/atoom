package jwks_test

import (
	"context"
	"errors"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/truvity/atoom/socket/jwks"
)

type env struct {
	iss   *testIssuer
	clock *clock
	v     *jwks.Verifier
}

// ready makes a verifier of one test issuer (the profile changed by the functions) and waits for its first key set.
func ready(t *testing.T, change ...func(*jwks.Options)) env {
	t.Helper()
	iss := newTestIssuer(t)
	c := newClock()
	o := jwks.Options{Profile: baseProfile(), Issuers: []jwks.Issuer{issuerOf(iss)}, Now: c.Now}
	for _, f := range change {
		f(&o)
	}
	v := newVerifier(t, o)
	waitReady(t, v)
	return env{iss: iss, clock: c, v: v}
}

func (e env) claims() map[string]any { return claimsAt(e.iss.URL, e.clock.Now()) }

func (e env) verify(t *testing.T, kid string, header, claims map[string]any, opts ...jwks.VerifyOption) (jwks.Result, error) {
	t.Helper()
	return e.v.Verify(context.Background(), e.iss.mint(t, kid, header, claims), opts...)
}

func wantErr(t *testing.T, what string, err, want error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Errorf("%s: %v; want %q", what, err, want)
	}
}

func TestAnAccessTokenOfATJWTVerifiesWithItsTypedClaims(t *testing.T) {
	e := ready(t, func(o *jwks.Options) { o.Profile.Types = []string{jwks.TypeATJWT} })
	c := e.claims()
	c["nbf"] = e.clock.Now().Add(-time.Minute).Unix()
	c["scope"] = "read write"
	res, err := e.verify(t, "ec-1", map[string]any{"typ": "at+jwt"}, c)
	if err != nil {
		t.Fatal(err)
	}
	now := e.clock.Now()
	want := jwks.Claims{
		Issuer: e.iss.URL, Subject: "subject-1", Audience: []string{aud}, ID: "jti-1",
		IssuedAt: time.Unix(now.Unix(), 0), ExpiresAt: time.Unix(now.Add(5*time.Minute).Unix(), 0), NotBefore: time.Unix(now.Add(-time.Minute).Unix(), 0),
	}
	if res.Issuer != e.iss.URL || res.Claims.Issuer != want.Issuer || res.Claims.Subject != want.Subject || res.Claims.ID != want.ID ||
		len(res.Claims.Audience) != 1 || res.Claims.Audience[0] != aud || !res.Claims.IssuedAt.Equal(want.IssuedAt) ||
		!res.Claims.ExpiresAt.Equal(want.ExpiresAt) || !res.Claims.NotBefore.Equal(want.NotBefore) {
		t.Fatalf("%+v; want %+v", res, want)
	}
	if res.Raw["scope"] != "read write" || res.Algorithm != jwks.ES256 || res.KeyID != "ec-1" || res.Type != jwks.TypeATJWT || len(res.Payload) == 0 {
		t.Fatalf("%+v", res)
	}
	// The same issuer's token without typ is refused: this profile takes at+jwt only.
	_, err = e.verify(t, "ec-1", nil, e.claims())
	wantErr(t, "no typ in an at+jwt profile", err, jwks.ErrType)
	_, err = e.verify(t, "ec-1", map[string]any{"typ": "JWT"}, e.claims())
	wantErr(t, "typ JWT in an at+jwt profile", err, jwks.ErrType)
}

func TestATokenOfTypJWTOrNoTypVerifiesWhereTheProfileAllowsIt(t *testing.T) {
	e := ready(t, func(o *jwks.Options) { o.Profile.Types = []string{jwks.TypeJWT, jwks.TypeAbsent} })
	for _, typ := range []any{"JWT", nil} {
		if _, err := e.verify(t, "rsa-1", map[string]any{"typ": typ}, e.claims()); err != nil {
			t.Errorf("typ %v: %v", typ, err)
		}
	}
	_, err := e.verify(t, "rsa-1", map[string]any{"typ": "at+jwt"}, e.claims())
	wantErr(t, "at+jwt in a JWT profile", err, jwks.ErrType)
	_, err = e.verify(t, "rsa-1", map[string]any{"typ": "id_token+jwt"}, e.claims())
	wantErr(t, "another typ", err, jwks.ErrType)
	_, err = e.verify(t, "rsa-1", map[string]any{"typ": ""}, e.claims())
	wantErr(t, "an empty typ", err, jwks.ErrType)
}

func TestAnES384TokenOnAP384KeyVerifies(t *testing.T) {
	e := ready(t)
	res, err := e.verify(t, "ec384-1", nil, e.claims())
	if err != nil || res.Algorithm != jwks.ES384 {
		t.Fatalf("%+v %v", res, err)
	}
	// A token that says ES256 with the P-384 key's kid finds no key of that kid and algorithm.
	_, err = e.v.Verify(context.Background(), e.iss.mint(t, "ec384-1", map[string]any{"alg": "ES256"}, e.claims()))
	wantErr(t, "ES256 on a P-384 kid", err, jwks.ErrKid)
	// A changed signature does not verify.
	tok := e.iss.mint(t, "ec384-1", nil, e.claims())
	other := ownKey(t, "ec384-1", jwks.ES384)
	forged := sign(t, other, nil, e.claims())
	if tok == forged {
		t.Fatal("same token")
	}
	_, err = e.v.Verify(context.Background(), forged)
	wantErr(t, "a P-384 signature of another key", err, jwks.ErrSignature)
}

func TestAMissingIATIsRefusedUnlessTheProfileMakesItOptional(t *testing.T) {
	e := ready(t)
	c := e.claims()
	delete(c, "iat")
	_, err := e.verify(t, "rsa-1", nil, c)
	wantErr(t, "no iat", err, jwks.ErrClaims)

	e = ready(t, func(o *jwks.Options) { o.Profile.IATOptional = true; o.Profile.MaxLifetime = 10 * time.Minute })
	c = e.claims()
	delete(c, "iat")
	res, err := e.verify(t, "rsa-1", nil, c)
	if err != nil || !res.Claims.IssuedAt.IsZero() {
		t.Fatalf("%+v %v", res, err)
	}
	// Without iat the cap holds from now.
	c["exp"] = e.clock.Now().Add(time.Hour).Unix()
	_, err = e.verify(t, "rsa-1", nil, c)
	wantErr(t, "a long exp without iat", err, jwks.ErrLifetime)
}

func TestTheLifetimeCapIsPerIssuer(t *testing.T) {
	a, b := newTestIssuer(t), newTestIssuer(t)
	c := newClock()
	ib := issuerOf(b)
	ib.MaxLifetime = 600 * time.Second
	p := baseProfile()
	p.MaxLifetime = 300 * time.Second
	v := newVerifier(t, jwks.Options{Profile: p, Issuers: []jwks.Issuer{issuerOf(a), ib}, Now: c.Now})
	waitReady(t, v)
	long := func(i *testIssuer, life time.Duration) error {
		cl := claimsAt(i.URL, c.Now())
		cl["exp"] = c.Now().Add(life).Unix()
		_, err := v.Verify(context.Background(), i.mint(t, "rsa-1", nil, cl))
		return err
	}
	if err := long(a, 300*time.Second); err != nil {
		t.Fatal(err)
	}
	wantErr(t, "301 s on the default cap", long(a, 301*time.Second), jwks.ErrLifetime)
	if err := long(b, 600*time.Second); err != nil {
		t.Fatal(err)
	}
	wantErr(t, "601 s on the issuer's cap", long(b, 601*time.Second), jwks.ErrLifetime)
}

func TestTheSkewIsPerIssuer(t *testing.T) {
	a, b := newTestIssuer(t), newTestIssuer(t)
	c := newClock()
	ib := issuerOf(b)
	ib.Skew = 5 * time.Minute
	v := newVerifier(t, jwks.Options{Profile: baseProfile(), Issuers: []jwks.Issuer{issuerOf(a), ib}, Now: c.Now})
	waitReady(t, v)
	expired := func(i *testIssuer) error {
		cl := claimsAt(i.URL, c.Now())
		cl["iat"], cl["exp"] = c.Now().Add(-time.Hour).Unix(), c.Now().Add(-2*time.Minute).Unix()
		_, err := v.Verify(context.Background(), i.mint(t, "ec-1", nil, cl))
		return err
	}
	wantErr(t, "expired 2 minutes ago, skew 1", expired(a), jwks.ErrExpired)
	if err := expired(b); err != nil {
		t.Fatalf("expired 2 minutes ago, skew 5: %v", err)
	}
}

func TestAnIDTokenIsRefused(t *testing.T) {
	e := ready(t)
	for _, claim := range []string{"nonce", "at_hash"} {
		c := e.claims()
		c[claim] = "x"
		_, err := e.verify(t, "rsa-1", nil, c)
		wantErr(t, claim, err, jwks.ErrIDToken)
	}
}

func TestTheRefusalsOfTheClaims(t *testing.T) {
	e := ready(t)
	now := e.clock.Now()
	change := func(f func(map[string]any)) map[string]any { c := e.claims(); f(c); return c }
	rows := []struct {
		what   string
		claims map[string]any
		want   error
	}{
		{"another issuer", change(func(c map[string]any) { c["iss"] = "https://other.example" }), jwks.ErrIssuer},
		{"no issuer", change(func(c map[string]any) { delete(c, "iss") }), jwks.ErrIssuer},
		{"another audience", change(func(c map[string]any) { c["aud"] = "other" }), jwks.ErrAudience},
		{"no audience", change(func(c map[string]any) { delete(c, "aud") }), jwks.ErrAudience},
		{"an empty audience list", change(func(c map[string]any) { c["aud"] = []string{} }), jwks.ErrAudience},
		{"no exp", change(func(c map[string]any) { delete(c, "exp") }), jwks.ErrClaims},
		{"an exp that is no date", change(func(c map[string]any) { c["exp"] = "soon" }), jwks.ErrClaims},
		{"an exp before iat", change(func(c map[string]any) { c["exp"] = now.Add(-time.Minute).Unix() }), jwks.ErrExpired},
		{"expired past the skew", change(func(c map[string]any) {
			c["iat"], c["exp"] = now.Add(-time.Hour).Unix(), now.Add(-61*time.Second).Unix()
		}), jwks.ErrExpired},
		{"issued past the skew", change(func(c map[string]any) { c["iat"] = now.Add(2 * time.Minute).Unix() }), jwks.ErrNotYetValid},
		{"nbf past the skew", change(func(c map[string]any) { c["nbf"] = now.Add(2 * time.Minute).Unix() }), jwks.ErrNotYetValid},
		{"a lifetime over the cap", change(func(c map[string]any) { c["exp"] = now.Add(25 * time.Hour).Unix() }), jwks.ErrLifetime},
		{"a sub that is no string", change(func(c map[string]any) { c["sub"] = 7 }), jwks.ErrClaims},
		{"a jti that is no string", change(func(c map[string]any) { c["jti"] = 7 }), jwks.ErrClaims},
	}
	for _, r := range rows {
		_, err := e.verify(t, "rsa-1", nil, r.claims)
		wantErr(t, r.what, err, r.want)
	}
	// Within the skew is still good, and a token with no sub and no jti is good.
	c := change(func(c map[string]any) {
		c["iat"], c["exp"] = now.Add(-time.Hour).Unix(), now.Add(-30*time.Second).Unix()
		delete(c, "sub")
		delete(c, "jti")
	})
	if _, err := e.verify(t, "rsa-1", nil, c); err != nil {
		t.Errorf("expired within the skew: %v", err)
	}
}

func TestAnIssuerOutsideTheSetIsRefusedBeforeAnyKeyIsLooked(t *testing.T) {
	a, b := newTestIssuer(t), newTestIssuer(t)
	c := newClock()
	v := newVerifier(t, jwks.Options{Profile: baseProfile(), Issuers: []jwks.Issuer{issuerOf(a), issuerOf(b)}, Now: c.Now})
	waitReady(t, v)
	if !v.IssuerReady(a.URL) || v.IssuerReady("https://nobody.example") {
		t.Fatal("IssuerReady")
	}
	before := a.Fetches() + b.Fetches()
	// A token that no configured key signed, of an issuer that is not configured, with a kid that no set holds.
	rogue := ownKey(t, "made-up", jwks.ES256)
	for what, cl := range map[string]map[string]any{
		"another issuer": claimsAt("https://other.example", c.Now()),
		"no issuer":      {"aud": aud, "exp": c.Now().Add(time.Minute).Unix()},
	} {
		_, err := v.Verify(context.Background(), sign(t, rogue, nil, cl))
		wantErr(t, what, err, jwks.ErrIssuer)
	}
	if got := a.Fetches() + b.Fetches() - before; got != 0 {
		t.Fatalf("%d fetches for a token of an issuer outside the set", got)
	}
	// Each configured issuer's token verifies, with the issuer that matched.
	for _, i := range []*testIssuer{a, b} {
		res, err := v.Verify(context.Background(), i.mint(t, "ec-1", nil, claimsAt(i.URL, c.Now())))
		if err != nil || res.Issuer != i.URL {
			t.Fatalf("%+v %v", res, err)
		}
	}
	// A token of issuer a signed by a key of issuer b has b's kid but a's iss: a's key set holds no such key.
	_, err := v.Verify(context.Background(), b.mint(t, "ec-1", nil, claimsAt(a.URL, c.Now())))
	wantErr(t, "a's token signed by b's key", err, jwks.ErrSignature)
}

func TestAnAlgorithmOutsideTheProfileNeverReachesAKey(t *testing.T) {
	e := ready(t, func(o *jwks.Options) { o.Profile.Algorithms = []jwks.Algorithm{jwks.RS256, jwks.ES256} })
	before := e.iss.Fetches()
	_, err := e.verify(t, "ec384-1", nil, e.claims())
	wantErr(t, "ES384 outside the profile", err, jwks.ErrAlgorithm)
	for _, alg := range []string{"none", "HS256", "HS384", "RS384", "PS256", "EdDSA", "es256", ""} {
		_, err := e.verify(t, "rsa-1", map[string]any{"alg": alg}, e.claims())
		wantErr(t, "alg "+strconv.Quote(alg), err, jwks.ErrAlgorithm)
	}
	_, err = e.verify(t, "rsa-1", map[string]any{"alg": nil}, e.claims())
	wantErr(t, "no alg", err, jwks.ErrMalformed)
	if e.iss.Fetches() != before {
		t.Fatal("a fetch for a token of an algorithm outside the profile")
	}
}

func TestTheAlgorithmsArePerIssuer(t *testing.T) {
	a, b := newTestIssuer(t), newTestIssuer(t)
	c := newClock()
	ia, ib := issuerOf(a), issuerOf(b)
	ia.Algorithms = []jwks.Algorithm{jwks.ES384}
	ib.Algorithms = []jwks.Algorithm{jwks.RS256}
	v := newVerifier(t, jwks.Options{Profile: baseProfile(), Issuers: []jwks.Issuer{ia, ib}, Now: c.Now})
	waitReady(t, v)
	try := func(i *testIssuer, kid string) error {
		_, err := v.Verify(context.Background(), i.mint(t, kid, nil, claimsAt(i.URL, c.Now())))
		return err
	}
	if err := try(a, "ec384-1"); err != nil {
		t.Fatal(err)
	}
	wantErr(t, "RS256 at the ES384 issuer", try(a, "rsa-1"), jwks.ErrAlgorithm)
	if err := try(b, "rsa-1"); err != nil {
		t.Fatal(err)
	}
	wantErr(t, "ES384 at the RS256 issuer", try(b, "ec384-1"), jwks.ErrAlgorithm)
}

func TestTheHeaderRules(t *testing.T) {
	e := ready(t)
	rows := map[string]map[string]any{
		"crit": {"crit": []string{"x"}}, "jku": {"jku": "https://elsewhere.example"}, "jwk": {"jwk": map[string]any{}},
		"x5u": {"x5u": "https://elsewhere.example"}, "x5c": {"x5c": []string{"AA"}},
		"no kid": {"kid": nil}, "an empty kid": {"kid": ""}, "a kid that is no string": {"kid": 1}, "a typ that is no string": {"typ": 1},
	}
	for what, h := range rows {
		_, err := e.verify(t, "rsa-1", h, e.claims())
		wantErr(t, what, err, jwks.ErrMalformed)
	}
}

func TestStrictJSONAndBase64(t *testing.T) {
	e := ready(t)
	key := ownKey(t, "rsa-1", jwks.RS256)
	good := e.iss.mint(t, "rsa-1", nil, e.claims())
	rows := map[string]string{
		"a header member twice":      signRaw(t, key, []byte(`{"alg":"RS256","kid":"rsa-1","kid":"rsa-1"}`), []byte(`{}`)),
		"something after the header": signRaw(t, key, []byte(`{"alg":"RS256","kid":"rsa-1"}{}`), []byte(`{}`)),
		"a header that is no object": signRaw(t, key, []byte(`["RS256"]`), []byte(`{}`)),
		"two parts":                  good[:len(good)-5],
		"four parts":                 good + ".x",
		"padding":                    good[:len(good)/4] + "=" + good[len(good)/4:],
		"an empty signature":         good[:len(good)-342] + ".",
		"standard base64":            "+" + good[1:],
		"larger than the maximum":    good + string(make([]byte, jwks.DefaultMaxTokenSize)),
	}
	for what, tok := range rows {
		_, err := e.v.Verify(context.Background(), tok)
		if !errors.Is(err, jwks.ErrMalformed) {
			t.Errorf("%s: %v; want malformed", what, err)
		}
	}
	// A claim twice and a payload that is no object are refused after the signature verified.
	e.iss.mu.Lock()
	k := e.iss.keys[0]
	e.iss.mu.Unlock()
	for what, raw := range map[string]string{"a claim twice": `{"iss":"a","iss":"b"}`, "a payload that is no object": `"x"`} {
		_, err := e.v.Verify(context.Background(), signRaw(t, &k, []byte(`{"alg":"RS256","kid":"rsa-1"}`), []byte(raw)))
		wantErr(t, what, err, jwks.ErrMalformed)
	}
}

func TestTheAudienceRules(t *testing.T) {
	e := ready(t, func(o *jwks.Options) { o.Profile.Audiences = []string{aud, "aud-2"} })
	one := func(a any) error {
		c := e.claims()
		c["aud"] = a
		_, err := e.verify(t, "rsa-1", nil, c)
		return err
	}
	for what, a := range map[string]any{"a string": aud, "the second accepted": "aud-2", "a list of one": []string{aud}, "a list with others": []string{"x", aud, "y"}} {
		if err := one(a); err != nil {
			t.Errorf("any, %s: %v", what, err)
		}
	}
	wantErr(t, "another", one("other"), jwks.ErrAudience)
	wantErr(t, "a list of others", one([]string{"x", "y"}), jwks.ErrAudience)
	wantErr(t, "a number", one(7), jwks.ErrAudience)

	// Exact: one value, and an accepted one; set once, at construction.
	x := ready(t, func(o *jwks.Options) { o.Profile.Audience = jwks.AudienceExact })
	one = func(a any) error {
		c := x.claims()
		c["aud"] = a
		_, err := x.verify(t, "rsa-1", nil, c)
		return err
	}
	for what, a := range map[string]any{"a string": aud, "a list of one": []string{aud}} {
		if err := one(a); err != nil {
			t.Errorf("exact, %s: %v", what, err)
		}
	}
	wantErr(t, "ours and another", one([]string{aud, "other"}), jwks.ErrAudience)
	wantErr(t, "ours twice", one([]string{aud, aud}), jwks.ErrAudience)
	wantErr(t, "another", one("other"), jwks.ErrAudience)

	// Per call: the audience replaces the verifier's.
	c := x.claims()
	c["aud"] = "per-call"
	if _, err := x.verify(t, "rsa-1", nil, c, jwks.WithAudience("per-call")); err != nil {
		t.Fatal(err)
	}
	_, err := x.verify(t, "rsa-1", nil, c)
	wantErr(t, "a per-call audience on a call without it", err, jwks.ErrAudience)
	c["aud"] = []string{"per-call", "other"}
	_, err = x.verify(t, "rsa-1", nil, c, jwks.WithAudience("per-call"))
	wantErr(t, "exact still holds per call", err, jwks.ErrAudience)
}

func TestTheAudienceIsPerIssuer(t *testing.T) {
	a, b := newTestIssuer(t), newTestIssuer(t)
	c := newClock()
	ib := issuerOf(b)
	ib.Audiences = []string{"aud-b"}
	ib.Audience = jwks.AudienceExact
	v := newVerifier(t, jwks.Options{Profile: baseProfile(), Issuers: []jwks.Issuer{issuerOf(a), ib}, Now: c.Now})
	waitReady(t, v)
	try := func(i *testIssuer, aud any) error {
		cl := claimsAt(i.URL, c.Now())
		cl["aud"] = aud
		_, err := v.Verify(context.Background(), i.mint(t, "rsa-1", nil, cl))
		return err
	}
	if err := try(a, []string{aud, "x"}); err != nil {
		t.Fatal(err)
	}
	wantErr(t, "b takes its own audience", try(b, aud), jwks.ErrAudience)
	wantErr(t, "b is exact", try(b, []string{"aud-b", "x"}), jwks.ErrAudience)
	if err := try(b, "aud-b"); err != nil {
		t.Fatal(err)
	}
}

func TestAnUnknownKidIsFetchedOnceAndThenFound(t *testing.T) {
	e := ready(t)
	before := e.iss.Fetches()
	e.iss.AddKey(t, "rsa-2", jwks.RS256)
	tok := e.iss.mint(t, "rsa-2", nil, e.claims())
	for range 2 {
		if _, err := e.v.Verify(context.Background(), tok); err != nil {
			t.Fatalf("a new key was not fetched: %v", err)
		}
	}
	if got := e.iss.Fetches() - before; got != 1 {
		t.Fatalf("%d fetches; want 1", got)
	}
}

func TestAFloodOfMadeUpKidsMakesOneFetchPerFloor(t *testing.T) {
	e := ready(t)
	before := e.iss.Fetches()
	var wg sync.WaitGroup
	for n := range 64 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := e.verify(t, "rsa-1", map[string]any{"kid": "made-up-" + strconv.Itoa(n)}, e.claims())
			wantErr(t, "a made-up kid", err, jwks.ErrKid)
		}()
	}
	wg.Wait()
	if got := e.iss.Fetches() - before; got != 1 {
		t.Fatalf("%d fetches for a flood; want 1", got)
	}
	e.clock.Add(29 * time.Second)
	_, err := e.verify(t, "rsa-1", map[string]any{"kid": "made-up-again"}, e.claims())
	wantErr(t, "within the floor", err, jwks.ErrKid)
	if got := e.iss.Fetches() - before; got != 1 {
		t.Fatalf("%d fetches within the floor; want 1", got)
	}
	e.clock.Add(time.Second)
	_, err = e.verify(t, "rsa-1", map[string]any{"kid": "made-up-after"}, e.claims())
	wantErr(t, "after the floor", err, jwks.ErrKid)
	if got := e.iss.Fetches() - before; got != 2 {
		t.Fatalf("%d fetches after the floor; want 2", got)
	}
}

func TestTheFloorIsPerIssuer(t *testing.T) {
	a, b := newTestIssuer(t), newTestIssuer(t)
	c := newClock()
	v := newVerifier(t, jwks.Options{Profile: baseProfile(), Issuers: []jwks.Issuer{issuerOf(a), issuerOf(b)}, Now: c.Now, UnknownKidFloor: time.Minute})
	waitReady(t, v)
	ba, bb := a.Fetches(), b.Fetches()
	for _, i := range []*testIssuer{a, a, b, b} {
		_, err := v.Verify(context.Background(), i.mint(t, "rsa-1", map[string]any{"kid": "nope"}, claimsAt(i.URL, c.Now())))
		wantErr(t, "unknown kid", err, jwks.ErrKid)
	}
	if a.Fetches()-ba != 1 || b.Fetches()-bb != 1 {
		t.Fatalf("fetches a %d, b %d; want 1 each", a.Fetches()-ba, b.Fetches()-bb)
	}
}

func TestAWarmCacheMakesNoNetworkCallOnTheVerifyPath(t *testing.T) {
	e := ready(t)
	hits := e.iss.Hits()
	for n := range 200 {
		kid := []string{"rsa-1", "ec-1", "ec384-1"}[n%3]
		if _, err := e.verify(t, kid, nil, e.claims()); err != nil {
			t.Fatal(err)
		}
	}
	// Refusals that need no key set (an issuer, an audience, an expired token) make none either.
	c := e.claims()
	c["aud"] = "other"
	_, _ = e.verify(t, "rsa-1", nil, c)
	if got := e.iss.Hits() - hits; got != 0 {
		t.Fatalf("%d requests to the issuer on the verify path of a warm cache; want 0", got)
	}
}

func TestAFailedRefreshKeepsTheLastSetThenAnswersKeys(t *testing.T) {
	e := ready(t, func(o *jwks.Options) { o.KeepLastGood = time.Hour })
	e.iss.set(func() { e.iss.failing = true })
	e.clock.Add(time.Minute)
	// The refetch of an unknown kid fails; the set that was fetched still verifies.
	_, err := e.verify(t, "rsa-1", map[string]any{"kid": "made-up"}, e.claims())
	wantErr(t, "an unknown kid while the issuer fails", err, jwks.ErrKid)
	if _, err := e.verify(t, "rsa-1", nil, e.claims()); err != nil {
		t.Fatalf("the last set was not kept: %v", err)
	}
	e.clock.Add(time.Hour)
	if e.v.Ready() {
		t.Fatal("ready with a stale set")
	}
	_, err = e.verify(t, "rsa-1", nil, e.claims())
	wantErr(t, "a set older than the window", err, jwks.ErrKeys)
}

func TestTheKeysAreUnavailableUntilTheFirstFetch(t *testing.T) {
	iss := newTestIssuer(t)
	iss.set(func() { iss.failing = true })
	c := newClock()
	v := newVerifier(t, jwks.Options{Profile: baseProfile(), Issuers: []jwks.Issuer{issuerOf(iss)}, Now: c.Now})
	deadline := time.Now().Add(5 * time.Second)
	for iss.Fetches() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if v.Ready() {
		t.Fatal("ready without a key set")
	}
	_, err := v.Verify(context.Background(), iss.mint(t, "rsa-1", nil, claimsAt(iss.URL, c.Now())))
	wantErr(t, "before the first fetch", err, jwks.ErrKeys)
}

func TestTheRefreshFollowsMaxAge(t *testing.T) {
	for h, want := range map[string]time.Duration{
		"": jwks.RefreshEvery, "no-cache": jwks.RefreshEvery, "max-age=60": jwks.RefreshEvery, "max-age=300": 5 * time.Minute,
		"public, max-age=3600": time.Hour, "max-age=86400": 24 * time.Hour, "max-age=86401": jwks.RefreshEvery, "max-age=x": jwks.RefreshEvery,
		`max-age="600", must-revalidate`: 10 * time.Minute,
	} {
		if got := jwks.NextRefresh(jwks.MaxAge(h)); got != want {
			t.Errorf("%q: %v; want %v", h, got, want)
		}
	}
}

func TestStaticKeysNeedNoHTTP(t *testing.T) {
	src := newTestIssuer(t)
	c := newClock()
	// The issuer here is no URL at all, and no server is asked.
	v := newVerifier(t, jwks.Options{Profile: baseProfile(), Issuers: []jwks.Issuer{{Name: "test-issuer", StaticKeys: src.JWKS()}}, Now: c.Now})
	if !v.Ready() {
		t.Fatal("static keys are ready at once")
	}
	before := src.Hits()
	res, err := v.Verify(context.Background(), src.mint(t, "ec384-1", nil, claimsAt("test-issuer", c.Now())))
	if err != nil || res.Issuer != "test-issuer" {
		t.Fatalf("%+v %v", res, err)
	}
	// An unknown kid is refused with no fetch, and the set never goes stale.
	_, err = v.Verify(context.Background(), src.mint(t, "ec-1", map[string]any{"kid": "nope"}, claimsAt("test-issuer", c.Now())))
	wantErr(t, "an unknown kid", err, jwks.ErrKid)
	c.Add(1000 * time.Hour)
	if !v.Ready() {
		t.Fatal("static keys went stale")
	}
	if src.Hits() != before {
		t.Fatal("a request to a server with static keys")
	}
}

func TestTheTypesArePerIssuer(t *testing.T) {
	a, b, c3 := newTestIssuer(t), newTestIssuer(t), newTestIssuer(t)
	clk := newClock()
	ia, ib, ic := issuerOf(a), issuerOf(b), issuerOf(c3)
	ia.Types = []string{jwks.TypeAbsent} // a cluster's projected tokens carry no typ
	ib.Types = []string{jwks.TypeJWT}    // another issuer's say JWT
	p := baseProfile()
	p.Types = []string{jwks.TypeATJWT} // the profile's, which the third issuer inherits
	v := newVerifier(t, jwks.Options{Profile: p, Issuers: []jwks.Issuer{ia, ib, ic}, Now: clk.Now})
	waitReady(t, v)
	try := func(i *testIssuer, typ any) error {
		_, err := v.Verify(context.Background(), i.mint(t, "ec-1", map[string]any{"typ": typ}, claimsAt(i.URL, clk.Now())))
		return err
	}
	if err := try(a, nil); err != nil {
		t.Fatalf("A takes no typ: %v", err)
	}
	wantErr(t, "A refuses typ JWT", try(a, "JWT"), jwks.ErrType)
	wantErr(t, "A refuses at+jwt", try(a, "at+jwt"), jwks.ErrType)
	if err := try(b, "JWT"); err != nil {
		t.Fatalf("B takes JWT: %v", err)
	}
	wantErr(t, "B refuses no typ", try(b, nil), jwks.ErrType)
	if err := try(c3, "at+jwt"); err != nil {
		t.Fatalf("C inherits the profile: %v", err)
	}
	wantErr(t, "C refuses no typ", try(c3, nil), jwks.ErrType)
	wantErr(t, "C refuses JWT", try(c3, "JWT"), jwks.ErrType)

	// Types need not be on the profile when every issuer sets its own; one issuer without them is refused.
	p.Types = nil
	ctx := context.Background()
	if _, err := jwks.New(ctx, jwks.Options{Profile: p, Issuers: []jwks.Issuer{ia, ib}}); err != nil {
		t.Fatalf("every issuer sets its types: %v", err)
	}
	if _, err := jwks.New(ctx, jwks.Options{Profile: p, Issuers: []jwks.Issuer{ia, ic}}); err == nil {
		t.Fatal("an issuer with no types and a profile with none was taken")
	}
}
