package jwks_test

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/truvity/atoom/socket/jwks"
)

type mwEnv struct {
	iss   *testIssuer
	clock *clock
	v     *jwks.Verifier
}

func newMW(t *testing.T) mwEnv {
	t.Helper()
	iss := newTestIssuer(t)
	c := newClock()
	v := newVerifier(t, jwks.Options{Profile: baseProfile(), Issuers: []jwks.Issuer{{Name: "workload-issuer", StaticKeys: iss.JWKS()}}, Now: c.Now})
	return mwEnv{iss, c, v}
}

func (e mwEnv) token(t *testing.T, sub string) string {
	t.Helper()
	c := claimsAt("workload-issuer", e.clock.Now())
	c["sub"] = sub
	return e.iss.mint(t, "ec-1", nil, c)
}

// call runs a request with the header (when set) through the middleware, and returns the status, the body and the Result the handler saw.
func (e mwEnv) call(t *testing.T, header, value string, opts ...jwks.MiddlewareOption) (int, string, *jwks.Result) {
	t.Helper()
	var seen *jwks.Result
	h := jwks.Middleware(e.v, "X-Workload-Token", opts...)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if res, ok := jwks.FromContext(r.Context()); ok {
			seen = &res
		}
		_, _ = w.Write([]byte("hello"))
	}))
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	if header != "" {
		r.Header.Set(header, value)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w.Code, w.Body.String(), seen
}

func TestTheMiddlewareAdmitsAGoodTokenAndPutsTheResultInTheContext(t *testing.T) {
	e := newMW(t)
	tok := e.token(t, "caller-1")
	for what, value := range map[string]string{"bare": tok, "Bearer": "Bearer " + tok, "bearer": "bearer " + tok} {
		code, body, seen := e.call(t, "X-Workload-Token", value)
		if code != 200 || body != "hello" || seen == nil || seen.Claims.Subject != "caller-1" || seen.Issuer != "workload-issuer" {
			t.Errorf("%s: %d %q %+v", what, code, body, seen)
		}
	}
	// The result is in no context that the middleware did not make.
	if _, ok := jwks.FromContext(httptest.NewRequest(http.MethodGet, "/", nil).Context()); ok {
		t.Fatal("a Result from nowhere")
	}
}

func TestTheMiddlewareAnswers401ToAMissingOrBadTokenWithNoEcho(t *testing.T) {
	e := newMW(t)
	var words []jwks.Error
	opt := jwks.WithOnRefused(func(_ *http.Request, why jwks.Error) { words = append(words, why) })
	good := e.token(t, "caller-1")
	expired := func() string {
		c := claimsAt("workload-issuer", e.clock.Now())
		c["iat"], c["exp"] = e.clock.Now().Add(-time.Hour).Unix(), e.clock.Now().Add(-30*time.Minute).Unix()
		return e.iss.mint(t, "ec-1", nil, c)
	}()
	rows := []struct{ what, header, value, word string }{
		{"no header", "", "", "no_token"},
		{"an empty header", "X-Workload-Token", "  ", "no_token"},
		{"only the scheme", "X-Workload-Token", "Bearer ", "no_token"},
		{"another header", "Authorization", "Bearer " + good, "no_token"},
		{"not a token", "X-Workload-Token", "garbage-token-value", "malformed"},
		{"a token with a changed signature", "X-Workload-Token", good[:len(good)-4] + "AAAA", "signature"},
		{"an expired token", "X-Workload-Token", expired, "expired"},
	}
	for _, r := range rows {
		words = nil
		code, body, seen := e.call(t, r.header, r.value, opt)
		if code != http.StatusUnauthorized || seen != nil || body != "unauthorized\n" {
			t.Errorf("%s: %d %q", r.what, code, body)
		}
		if len(r.value) > 12 && strings.Contains(body, strings.TrimPrefix(r.value, "Bearer ")) {
			t.Errorf("%s: the body echoes the token", r.what)
		}
		if len(words) != 1 || string(words[0]) != r.word {
			t.Errorf("%s: told %v; want %q", r.what, words, r.word)
		}
	}
	// The header twice.
	h := jwks.Middleware(e.v, "X-Workload-Token")(http.NotFoundHandler())
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Add("X-Workload-Token", good)
	req.Header.Add("X-Workload-Token", good)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Errorf("a header twice: %d", w.Code)
	}
	if w.Header().Get("WWW-Authenticate") != "Bearer" {
		t.Error("no WWW-Authenticate")
	}
}

func TestTheRefusalHookIsNotHandedTheToken(t *testing.T) {
	e := newMW(t)
	good := e.token(t, "caller-1")
	h := jwks.Middleware(e.v, "X-Workload-Token", jwks.WithCallers(), jwks.WithOnRefused(func(r *http.Request, why jwks.Error) {
		for _, name := range []string{"X-Workload-Token", "Authorization"} {
			if v := r.Header.Values(name); len(v) != 0 {
				t.Errorf("%s: the hook was handed %s: %q", why, name, v)
			}
		}
		if r.Header.Get("X-Other") != "kept" || r.URL.Path != "/p" || r.Method != http.MethodPost {
			t.Errorf("%s: the hook lost what it may read: %s %s %v", why, r.Method, r.URL.Path, r.Header)
		}
	}))(http.NotFoundHandler())
	for what, token := range map[string]string{"a bad token": "garbage-token-value", "a good token of no listed caller": good} {
		req := httptest.NewRequest(http.MethodPost, "/p", nil)
		req.Header.Set("X-Workload-Token", "Bearer "+token)
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("X-Other", "kept")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code == http.StatusOK {
			t.Fatalf("%s: admitted", what)
		}
		if req.Header.Get("X-Workload-Token") == "" {
			t.Errorf("%s: the request itself lost its header", what)
		}
	}
}

func TestTheMiddlewareAnswers403ToACallerThatIsNotOnTheList(t *testing.T) {
	e := newMW(t)
	var word jwks.Error
	opts := []jwks.MiddlewareOption{jwks.WithCallers(jwks.Caller{Issuer: "workload-issuer", Subject: "caller-1"}, jwks.Caller{Issuer: "workload-issuer", Subject: "caller-2"}), jwks.WithOnRefused(func(_ *http.Request, why jwks.Error) { word = why })}
	for _, sub := range []string{"caller-1", "caller-2"} {
		if code, _, seen := e.call(t, "X-Workload-Token", e.token(t, sub), opts...); code != 200 || seen == nil || seen.Claims.Subject != sub {
			t.Errorf("%s: %d", sub, code)
		}
	}
	for _, sub := range []string{"caller-3", "Caller-1", "caller-1 ", ""} {
		word = ""
		code, body, seen := e.call(t, "X-Workload-Token", e.token(t, sub), opts...)
		if code != http.StatusForbidden || body != "forbidden\n" || seen != nil || word != jwks.ErrCaller {
			t.Errorf("sub %q: %d %q %q", sub, code, body, word)
		}
	}
	// A bad token is a 401 even when the list is set; the list is asked of good tokens only.
	if code, _, _ := e.call(t, "X-Workload-Token", "garbage", opts...); code != http.StatusUnauthorized {
		t.Errorf("a bad token with a list: %d", code)
	}
	// An empty list lets nobody in; no option lets every good token in.
	if code, _, _ := e.call(t, "X-Workload-Token", e.token(t, "caller-1"), jwks.WithCallers()); code != http.StatusForbidden {
		t.Errorf("an empty list: %d", code)
	}
	if code, _, _ := e.call(t, "X-Workload-Token", e.token(t, "anyone")); code != 200 {
		t.Errorf("no list: %d", code)
	}
}

func TestTheMiddlewareAnswers503WhileTheKeysAreUnavailable(t *testing.T) {
	iss := newTestIssuer(t)
	iss.set(func() { iss.failing = true })
	c := newClock()
	v := newVerifier(t, jwks.Options{Profile: baseProfile(), Issuers: []jwks.Issuer{issuerOf(iss)}, Now: c.Now})
	time.Sleep(200 * time.Millisecond)
	tok := iss.mint(t, "ec-1", nil, claimsAt(iss.URL, c.Now()))
	h := jwks.Middleware(v, "X-Workload-Token")(http.NotFoundHandler())
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("X-Workload-Token", tok)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusServiceUnavailable || w.Body.String() != "unavailable\n" {
		t.Fatalf("%d %q", w.Code, w.Body.String())
	}
}

func TestTheMiddlewarePassesVerifyOptions(t *testing.T) {
	e := newMW(t)
	c := claimsAt("workload-issuer", e.clock.Now())
	c["aud"] = "per-request"
	tok := e.iss.mint(t, "ec-1", nil, c)
	if code, _, _ := e.call(t, "X-Workload-Token", tok); code != http.StatusUnauthorized {
		t.Fatalf("%d", code)
	}
	if code, _, _ := e.call(t, "X-Workload-Token", tok, jwks.WithVerifyOptions(jwks.WithAudience("per-request"))); code != 200 {
		t.Fatalf("%d", code)
	}
}

func TestVerifyRequestOnItsOwn(t *testing.T) {
	e := newMW(t)
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	_, err := e.v.VerifyRequest(r, "Authorization")
	wantErr(t, "no header", err, jwks.ErrNoToken)
	for _, empty := range []string{"", "   ", "Bearer", "Bearer  "} {
		r.Header.Set("Authorization", empty)
		_, err = e.v.VerifyRequest(r, "Authorization")
		wantErr(t, "an empty header "+strconv.Quote(empty), err, jwks.ErrNoToken)
		if errors.Is(err, jwks.ErrMalformed) {
			t.Errorf("%q is malformed, not absent", empty)
		}
	}
	r.Header.Set("Authorization", "garbage")
	_, err = e.v.VerifyRequest(r, "Authorization")
	wantErr(t, "a token that is no token", err, jwks.ErrMalformed)
	if errors.Is(err, jwks.ErrNoToken) {
		t.Error("a bad token is not an absent one")
	}
	r.Header.Set("Authorization", "Bearer "+e.token(t, "caller-1"))
	res, err := e.v.VerifyRequest(r, "Authorization")
	if err != nil || res.Claims.Subject != "caller-1" {
		t.Fatalf("%+v %v", res, err)
	}
}

func TestTheCallerListIsKeyedByIssuerAndSub(t *testing.T) {
	a, b := newTestIssuer(t), newTestIssuer(t)
	c := newClock()
	v := newVerifier(t, jwks.Options{Profile: baseProfile(), Now: c.Now, Issuers: []jwks.Issuer{
		{Name: "cluster-a", StaticKeys: a.JWKS()}, {Name: "cluster-b", StaticKeys: b.JWKS()}}})
	const sub = "system:serviceaccount:ns:sa"
	h := jwks.Middleware(v, "X-Workload-Token", jwks.WithCallers(jwks.Caller{Issuer: "cluster-a", Subject: sub}))(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	try := func(i *testIssuer, iss string) int {
		cl := claimsAt(iss, c.Now())
		cl["sub"] = sub
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.Header.Set("X-Workload-Token", i.mint(t, "ec-1", nil, cl))
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	if got := try(a, "cluster-a"); got != 200 {
		t.Errorf("the listed pair: %d", got)
	}
	if got := try(b, "cluster-b"); got != http.StatusForbidden {
		t.Errorf("the same sub of another issuer: %d", got)
	}
}
