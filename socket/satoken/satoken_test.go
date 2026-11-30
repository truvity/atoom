package satoken_test

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/truvity/atoom/socket/satoken"
	"github.com/truvity/atoom/socket/sockettest"
)

const audience = "seal-test"

// clock is a clock the test moves.
type clock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *clock) Add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

type env struct {
	iss   *sockettest.Issuer
	clock *clock
	v     *satoken.Verifier
}

// ready makes a verifier of a fake issuer, through its discovery document, and waits for its first key set.
func ready(t *testing.T, change ...func(*satoken.Options)) env {
	t.Helper()
	iss := sockettest.NewIssuer(t)
	c := &clock{now: time.Now()}
	o := satoken.Options{Issuer: iss.URL, Audience: audience, JWKSCAFile: iss.CAFile, Now: c.Now}
	for _, f := range change {
		f(&o)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	v, err := satoken.New(ctx, o)
	if err != nil {
		t.Fatal(err)
	}
	waitReady(t, v)
	return env{iss: iss, clock: c, v: v}
}

func waitReady(t *testing.T, v *satoken.Verifier) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !v.Ready() {
		if time.Now().After(deadline) {
			t.Fatal("no key set in 5 seconds")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func (e env) claims() map[string]any { return e.iss.Claims(audience, "ns1", "writer", e.clock.Now()) }

func (e env) verify(token string) (satoken.Identity, error) {
	h := http.Header{}
	h.Set("Authorization", "Bearer "+token)
	return e.v.Verify(context.Background(), h)
}

func wantErr(t *testing.T, what string, err error, want satoken.Error) {
	t.Helper()
	var got satoken.Error
	if !errors.As(err, &got) || got != want {
		t.Errorf("%s: %v; want %q", what, err, want)
	}
}

func TestAGoodTokenOfEitherAlgorithmVerifies(t *testing.T) {
	e := ready(t)
	for _, kid := range []string{"rsa-1", "ec-1"} {
		id, err := e.verify(e.iss.Mint(t, sockettest.Token{Kid: kid, Claims: e.claims()}))
		if err != nil {
			t.Fatalf("%s: %v", kid, err)
		}
		want := satoken.Identity{ //nolint:gosec // test claims, no credential
			Issuer: e.iss.URL, Namespace: "ns1", ServiceAccount: "writer", ServiceAccountUID: "sa-uid-writer",
			Pod: "writer-pod", PodUID: "pod-uid-writer", Node: "node-1", NodeUID: "node-uid-1", TokenID: "jti-ns1-writer",
			Expiry: time.Unix(e.clock.Now().Add(time.Hour).Unix(), 0)}
		if id != want {
			t.Fatalf("%s: %+v; want %+v", kid, id, want)
		}
	}
	// typ JWT, an audience as a string, a token with no node and no jti, no nbf: all accepted.
	c := e.claims()
	c["aud"] = audience
	delete(c, "jti")
	delete(c, "nbf")
	delete(c["kubernetes.io"].(map[string]any), "node")
	id, err := e.verify(e.iss.Mint(t, sockettest.Token{Header: map[string]any{"typ": "JWT"}, Claims: c}))
	if err != nil || id.Node != "" || id.TokenID != "" {
		t.Fatalf("%+v %v", id, err)
	}
}

// Each row of the table of record 0027, broken one at a time.
func TestEachRuleRefusesWithItsWord(t *testing.T) {
	e := ready(t)
	e.iss.AddKey(t, "rogue", "RS256")
	e.iss.Unpublish("rogue")
	now := e.clock.Now()
	b64 := base64.RawURLEncoding.EncodeToString
	good := e.iss.Mint(t, sockettest.Token{Claims: e.claims()})
	parts := strings.Split(good, ".")
	k8s := func(c map[string]any) map[string]any { return c["kubernetes.io"].(map[string]any) }
	claims := func(f func(map[string]any)) sockettest.Token {
		c := e.claims()
		f(c)
		return sockettest.Token{Claims: c}
	}
	rows := []struct {
		what  string
		token string // used when tok is nil
		tok   *sockettest.Token
		want  satoken.Error
	}{
		// Size and shape.
		{what: "larger than 16 KiB", token: strings.Repeat("a", satoken.MaxTokenSize+1), want: satoken.ErrMalformed},
		{what: "two parts", token: parts[0] + "." + parts[1], want: satoken.ErrMalformed},
		{what: "four parts", token: good + ".x", want: satoken.ErrMalformed},
		{what: "padding", token: parts[0] + "=." + parts[1] + "." + parts[2], want: satoken.ErrMalformed},
		{what: "standard base64", token: strings.ReplaceAll(parts[0], "-", "+") + "+." + parts[1] + "." + parts[2], want: satoken.ErrMalformed},
		{what: "an empty signature", token: parts[0] + "." + parts[1] + ".", want: satoken.ErrMalformed},
		// Header.
		{what: "alg none", tok: &sockettest.Token{Header: map[string]any{"alg": "none"}, Claims: e.claims()}, want: satoken.ErrMalformed},
		{what: "alg HS256", tok: &sockettest.Token{Header: map[string]any{"alg": "HS256"}, Claims: e.claims()}, want: satoken.ErrMalformed},
		{what: "alg RS384", tok: &sockettest.Token{Header: map[string]any{"alg": "RS384"}, Claims: e.claims()}, want: satoken.ErrMalformed},
		{what: "no alg", tok: &sockettest.Token{Header: map[string]any{"alg": nil}, Claims: e.claims()}, want: satoken.ErrMalformed},
		{what: "no kid", tok: &sockettest.Token{Header: map[string]any{"kid": nil}, Claims: e.claims()}, want: satoken.ErrMalformed},
		{what: "an empty kid", tok: &sockettest.Token{Header: map[string]any{"kid": ""}, Claims: e.claims()}, want: satoken.ErrMalformed},
		{what: "a kid that is no string", tok: &sockettest.Token{Header: map[string]any{"kid": 1}, Claims: e.claims()}, want: satoken.ErrMalformed},
		{what: "typ at+jwt", tok: &sockettest.Token{Header: map[string]any{"typ": "at+jwt"}, Claims: e.claims()}, want: satoken.ErrMalformed},
		{what: "crit", tok: &sockettest.Token{Header: map[string]any{"crit": []string{"x"}}, Claims: e.claims()}, want: satoken.ErrMalformed},
		{what: "jku", tok: &sockettest.Token{Header: map[string]any{"jku": "https://elsewhere.example"}, Claims: e.claims()}, want: satoken.ErrMalformed},
		{what: "jwk", tok: &sockettest.Token{Header: map[string]any{"jwk": map[string]any{}}, Claims: e.claims()}, want: satoken.ErrMalformed},
		{what: "x5u", tok: &sockettest.Token{Header: map[string]any{"x5u": "https://elsewhere.example"}, Claims: e.claims()}, want: satoken.ErrMalformed},
		{what: "x5c", tok: &sockettest.Token{Header: map[string]any{"x5c": []string{"AA"}}, Claims: e.claims()}, want: satoken.ErrMalformed},
		{what: "a header member twice", tok: &sockettest.Token{RawHeader: []byte(`{"alg":"RS256","kid":"rsa-1","kid":"rsa-1"}`), Claims: e.claims()}, want: satoken.ErrMalformed},
		{what: "something after the header", tok: &sockettest.Token{RawHeader: []byte(`{"alg":"RS256","kid":"rsa-1"}{}`), Claims: e.claims()}, want: satoken.ErrMalformed},
		{what: "a header that is no object", tok: &sockettest.Token{RawHeader: []byte(`["RS256"]`), Claims: e.claims()}, want: satoken.ErrMalformed},
		// Key.
		{what: "an unknown kid", tok: &sockettest.Token{Header: map[string]any{"kid": "made-up"}, Claims: e.claims()}, want: satoken.ErrKid},
		{what: "a kid of another algorithm", tok: &sockettest.Token{Kid: "ec-1", Header: map[string]any{"kid": "rsa-1"}, Claims: e.claims()}, want: satoken.ErrKid},
		// Signature.
		{what: "a key that is not the kid's", tok: &sockettest.Token{Kid: "rogue", Header: map[string]any{"kid": "rsa-1"}, Claims: e.claims()}, want: satoken.ErrSignature},
		{what: "a changed payload", token: parts[0] + "." + b64([]byte(`{"iss":"x"}`)) + "." + parts[2], want: satoken.ErrSignature},
		// Claims.
		{what: "payload that is no object", tok: &sockettest.Token{RawClaims: []byte(`"x"`)}, want: satoken.ErrMalformed},
		{what: "a claim twice", tok: &sockettest.Token{RawClaims: []byte(`{"iss":"a","iss":"b"}`)}, want: satoken.ErrMalformed},
		{what: "another issuer", tok: ptr(claims(func(c map[string]any) { c["iss"] = "https://other.example" })), want: satoken.ErrIssuer},
		{what: "no issuer", tok: ptr(claims(func(c map[string]any) { delete(c, "iss") })), want: satoken.ErrIssuer},
		{what: "another audience", tok: ptr(claims(func(c map[string]any) { c["aud"] = []string{"https://kubernetes.default.svc"} })), want: satoken.ErrAudience},
		{what: "another audience as a string", tok: ptr(claims(func(c map[string]any) { c["aud"] = "other" })), want: satoken.ErrAudience},
		{what: "no audience", tok: ptr(claims(func(c map[string]any) { delete(c, "aud") })), want: satoken.ErrAudience},
		{what: "no exp (a legacy Secret token)", tok: ptr(claims(func(c map[string]any) { delete(c, "exp") })), want: satoken.ErrClaims},
		{what: "no iat", tok: ptr(claims(func(c map[string]any) { delete(c, "iat") })), want: satoken.ErrClaims},
		{what: "an exp that is no number", tok: ptr(claims(func(c map[string]any) { c["exp"] = "soon" })), want: satoken.ErrClaims},
		{what: "expired past the skew", tok: ptr(claims(func(c map[string]any) {
			c["iat"], c["nbf"], c["exp"] = now.Add(-2*time.Hour).Unix(), now.Add(-2*time.Hour).Unix(), now.Add(-61*time.Second).Unix()
		})), want: satoken.ErrExpired},
		{what: "issued after now and the skew", tok: ptr(claims(func(c map[string]any) {
			c["iat"], c["exp"] = now.Add(2*time.Minute).Unix(), now.Add(time.Hour).Unix()
		})), want: satoken.ErrNotYetValid},
		{what: "a lifetime of a year", tok: ptr(claims(func(c map[string]any) { c["exp"] = now.Add(365 * 24 * time.Hour).Unix() })), want: satoken.ErrLifetime},
		{what: "a lifetime of 24 hours and a second", tok: ptr(claims(func(c map[string]any) { c["exp"] = now.Add(24*time.Hour + time.Second).Unix() })), want: satoken.ErrLifetime},
		{what: "nbf after now and the skew", tok: ptr(claims(func(c map[string]any) { c["nbf"] = now.Add(2 * time.Minute).Unix() })), want: satoken.ErrNotYetValid},
		{what: "a sub of another account", tok: ptr(claims(func(c map[string]any) { c["sub"] = "system:serviceaccount:ns1:reader" })), want: satoken.ErrClaims},
		{what: "no sub", tok: ptr(claims(func(c map[string]any) { delete(c, "sub") })), want: satoken.ErrClaims},
		{what: "no kubernetes.io", tok: ptr(claims(func(c map[string]any) { delete(c, "kubernetes.io") })), want: satoken.ErrClaims},
		{what: "an empty namespace", tok: ptr(claims(func(c map[string]any) { k8s(c)["namespace"] = "" })), want: satoken.ErrClaims},
		{what: "a namespace that disagrees with sub", tok: ptr(claims(func(c map[string]any) { k8s(c)["namespace"] = "ns2" })), want: satoken.ErrClaims},
		{what: "no serviceaccount uid", tok: ptr(claims(func(c map[string]any) { k8s(c)["serviceaccount"] = map[string]any{"name": "writer"} })), want: satoken.ErrClaims},
		{what: "no pod (a token not bound to a pod)", tok: ptr(claims(func(c map[string]any) { delete(k8s(c), "pod") })), want: satoken.ErrClaims},
		{what: "a pod with no uid", tok: ptr(claims(func(c map[string]any) { k8s(c)["pod"] = map[string]any{"name": "p"} })), want: satoken.ErrClaims},
		{what: "a node with no uid", tok: ptr(claims(func(c map[string]any) { k8s(c)["node"] = map[string]any{"name": "n"} })), want: satoken.ErrClaims},
	}
	for _, r := range rows {
		token := r.token
		if r.tok != nil {
			token = e.iss.Mint(t, *r.tok)
		}
		_, err := e.verify(token)
		wantErr(t, r.what, err, r.want)
	}
	// Within the skew is still good: expired 30 seconds ago, issued 30 seconds ahead.
	for what, f := range map[string]func(map[string]any){
		"expired within the skew": func(c map[string]any) {
			c["iat"], c["exp"] = now.Add(-time.Hour).Unix(), now.Add(-30*time.Second).Unix()
		},
		"issued within the skew": func(c map[string]any) {
			c["iat"], c["nbf"] = now.Add(30*time.Second).Unix(), now.Add(30*time.Second).Unix()
		},
		"a lifetime of 24 hours": func(c map[string]any) { c["exp"] = now.Add(24 * time.Hour).Unix() },
	} {
		if _, err := e.verify(e.iss.Mint(t, claims(f))); err != nil {
			t.Errorf("%s: %v", what, err)
		}
	}
}

func ptr[T any](v T) *T { return &v }

func TestTheAuthorizationHeader(t *testing.T) {
	e := ready(t)
	good := e.iss.Mint(t, sockettest.Token{Claims: e.claims()})
	for what, set := range map[string]func(http.Header){
		"absent":         func(http.Header) {},
		"not Bearer":     func(h http.Header) { h.Set("Authorization", "Basic "+good) },
		"no space":       func(h http.Header) { h.Set("Authorization", "Bearer"+good) },
		"twice":          func(h http.Header) { h.Add("Authorization", "Bearer "+good); h.Add("Authorization", "Bearer "+good) },
		"too large":      func(h http.Header) { h.Set("Authorization", "Bearer "+strings.Repeat("a", satoken.MaxTokenSize)) },
		"a lower bearer": func(h http.Header) { h.Set("Authorization", "bearer "+good) },
	} {
		h := http.Header{}
		set(h)
		_, err := e.v.Verify(context.Background(), h)
		switch what {
		case "absent":
			wantErr(t, what, err, satoken.ErrMissing)
		case "a lower bearer":
			if err != nil {
				t.Errorf("%s: %v", what, err)
			}
		default:
			wantErr(t, what, err, satoken.ErrMalformed)
		}
	}
}

func TestAnUnknownKidIsFetchedOnceAndThenFound(t *testing.T) {
	e := ready(t)
	before := e.iss.Fetches()
	e.iss.AddKey(t, "rsa-2", "RS256")
	tok := e.iss.Mint(t, sockettest.Token{Kid: "rsa-2", Claims: e.claims()})
	if _, err := e.verify(tok); err != nil {
		t.Fatalf("a new key was not fetched: %v", err)
	}
	if _, err := e.verify(tok); err != nil {
		t.Fatal(err)
	}
	if got := e.iss.Fetches() - before; got != 1 {
		t.Fatalf("%d fetches; want 1", got)
	}
}

func TestAFloodOfMadeUpKidsMakesOneFetchPerInterval(t *testing.T) {
	e := ready(t)
	before := e.iss.Fetches()
	var wg sync.WaitGroup
	for n := range 64 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			tok := e.iss.Mint(t, sockettest.Token{Header: map[string]any{"kid": "made-up-" + strconv.Itoa(n)}, Claims: e.claims()})
			_, err := e.verify(tok)
			wantErr(t, "a made-up kid", err, satoken.ErrKid)
		}()
	}
	wg.Wait()
	if got := e.iss.Fetches() - before; got != 1 {
		t.Fatalf("%d fetches for a flood; want 1", got)
	}
	e.clock.Add(29 * time.Second)
	_, err := e.verify(e.iss.Mint(t, sockettest.Token{Header: map[string]any{"kid": "made-up-again"}, Claims: e.claims()}))
	wantErr(t, "within the interval", err, satoken.ErrKid)
	if got := e.iss.Fetches() - before; got != 1 {
		t.Fatalf("%d fetches within the interval; want 1", got)
	}
	e.clock.Add(time.Second)
	_, err = e.verify(e.iss.Mint(t, sockettest.Token{Header: map[string]any{"kid": "made-up-after"}, Claims: e.claims()}))
	wantErr(t, "after the interval", err, satoken.ErrKid)
	if got := e.iss.Fetches() - before; got != 2 {
		t.Fatalf("%d fetches after the interval; want 2", got)
	}
}

func TestAFailedRefreshKeepsTheLastSetForADayThenAnswersKeys(t *testing.T) {
	e := ready(t)
	e.iss.SetFailing(true)
	e.clock.Add(time.Minute)
	// The refetch of an unknown kid fails; the set that was fetched still verifies.
	_, err := e.verify(e.iss.Mint(t, sockettest.Token{Header: map[string]any{"kid": "made-up"}, Claims: e.claims()}))
	wantErr(t, "an unknown kid while the issuer fails", err, satoken.ErrKid)
	if _, err := e.verify(e.iss.Mint(t, sockettest.Token{Claims: e.claims()})); err != nil {
		t.Fatalf("the last set was not kept: %v", err)
	}
	e.clock.Add(satoken.DefaultKeepLastGood)
	if e.v.Ready() {
		t.Fatal("ready with a set older than a day")
	}
	_, err = e.verify(e.iss.Mint(t, sockettest.Token{Claims: e.claims()}))
	wantErr(t, "a set older than a day", err, satoken.ErrKeys)
}

func TestTheKeysAreUnavailableUntilTheFirstFetch(t *testing.T) {
	iss := sockettest.NewIssuer(t)
	iss.SetFailing(true)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	v, err := satoken.New(ctx, satoken.Options{Issuer: iss.URL, Audience: audience, JWKSCAFile: iss.CAFile})
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for iss.Fetches() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if v.Ready() {
		t.Fatal("ready without a key set")
	}
	_, err = v.VerifyToken(context.Background(), iss.Mint(t, sockettest.Token{Claims: iss.Claims(audience, "ns", "a", time.Now())}))
	wantErr(t, "before the first fetch", err, satoken.ErrKeys)
}

func TestAKeySetURLWithACAAndABearerFile(t *testing.T) {
	iss := sockettest.NewIssuer(t)
	iss.RequireBearer("the-pods-own-token")
	bearer := filepath.Join(t.TempDir(), "token")
	sockettest.WriteFile(t, bearer, []byte("the-pods-own-token\n"))
	// The issuer is not a URL here (any string a cluster is configured with): the key set is at the configured URL.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	v, err := satoken.New(ctx, satoken.Options{Issuer: "kubernetes-issuer", Audience: audience, JWKSURL: iss.JWKSURL(), JWKSCAFile: iss.CAFile, JWKSBearerFile: bearer})
	if err != nil {
		t.Fatal(err)
	}
	waitReady(t, v)
	c := iss.Claims(audience, "ns", "a", time.Now())
	c["iss"] = "kubernetes-issuer"
	if _, err := v.VerifyToken(context.Background(), iss.Mint(t, sockettest.Token{Claims: c})); err != nil {
		t.Fatal(err)
	}
	// Without the bearer file the key set is not served, and the verifier stays unready.
	v2, err := satoken.New(ctx, satoken.Options{Issuer: "kubernetes-issuer", Audience: audience, JWKSURL: iss.JWKSURL(), JWKSCAFile: iss.CAFile})
	if err != nil {
		t.Fatal(err)
	}
	before := iss.Fetches()
	for iss.Fetches() == before {
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond)
	if v2.Ready() {
		t.Fatal("ready without the bearer token")
	}
}

func TestADiscoveryDocumentOfAnotherIssuerIsRefused(t *testing.T) {
	iss := sockettest.NewIssuer(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// The discovery document of iss.URL names iss.URL, not iss.URL + "/".
	v, err := satoken.New(ctx, satoken.Options{Issuer: iss.URL + "/", Audience: audience, JWKSCAFile: iss.CAFile})
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(300 * time.Millisecond)
	if v.Ready() || iss.Fetches() != 0 {
		t.Fatalf("ready %v, %d key-set fetches; want no key set", v.Ready(), iss.Fetches())
	}
}

func TestAServerTheCADidNotSignIsNotFetchedFrom(t *testing.T) {
	iss := sockettest.NewIssuer(t)
	other := sockettest.NewCA(t, "other")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	v, err := satoken.New(ctx, satoken.Options{Issuer: iss.URL, Audience: audience, JWKSCAFile: other.File()})
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(300 * time.Millisecond)
	if v.Ready() {
		t.Fatal("a key set was taken from a server the CA did not sign")
	}
}

func TestNewRefusesWhatIsNotRight(t *testing.T) {
	iss := sockettest.NewIssuer(t)
	good := satoken.Options{Issuer: iss.URL, Audience: audience, JWKSCAFile: iss.CAFile}
	for what, f := range map[string]func(*satoken.Options){
		"no issuer":                 func(o *satoken.Options) { o.Issuer = "" },
		"no audience":               func(o *satoken.Options) { o.Audience = "" },
		"an issuer that is no URL":  func(o *satoken.Options) { o.Issuer = "kubernetes" },
		"an http issuer":            func(o *satoken.Options) { o.Issuer = "http://issuer.example" },
		"an http key-set URL":       func(o *satoken.Options) { o.JWKSURL = "http://issuer.example/keys" },
		"a skew over 5 minutes":     func(o *satoken.Options) { o.Skew = 6 * time.Minute },
		"a negative skew":           func(o *satoken.Options) { o.Skew = -time.Second },
		"a negative lifetime":       func(o *satoken.Options) { o.MaxLifetime = -time.Second },
		"a CA file that is missing": func(o *satoken.Options) { o.JWKSCAFile = filepath.Join(t.TempDir(), "none") },
	} {
		o := good
		f(&o)
		if _, err := satoken.New(context.Background(), o); err == nil {
			t.Errorf("%s: taken", what)
		}
	}
}
