package socket_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"flag"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"

	commonv1alpha1 "github.com/truvity/atoom/common/gen/atoom/common/v1alpha1"
	"github.com/truvity/atoom/socket"
	"github.com/truvity/atoom/socket/satoken"
	"github.com/truvity/atoom/socket/sockettest"
)

// The network listener with the verifier of projected ServiceAccount tokens (socket/satoken) against a fake issuer: every row of the
// token table of record 0027 is refused before the handler, in every shape.

const tokenAudience = "seal-test"

func tokenVerifier(t *testing.T, iss *sockettest.Issuer) *satoken.Verifier {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	v, err := satoken.New(ctx, satoken.Options{Issuer: iss.URL, Audience: tokenAudience, JWKSCAFile: iss.CAFile})
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for !v.Ready() {
		if time.Now().After(deadline) {
			t.Fatal("no key set in 5 seconds")
		}
		time.Sleep(5 * time.Millisecond)
	}
	return v
}

func TestAProjectedTokenReachesTheHandlerAsItsWorkload(t *testing.T) {
	iss := sockettest.NewIssuer(t)
	var mu sync.Mutex
	var seen socket.Caller
	n := serveTLS(t, socket.TLSConfig{
		Authenticator: socket.TokenAuthenticator(tokenVerifier(t, iss)),
		Allow: socket.AllowCaller(func(c socket.Caller, _ string) string {
			mu.Lock()
			seen = c
			mu.Unlock()
			return ""
		}),
	})
	got, err := askWith(n.dial(t, iss.Mint(t, sockettest.Token{Claims: iss.Claims(tokenAudience, "ns1", "writer", time.Now())})))
	if err != nil {
		t.Fatal(err)
	}
	if got.GetReason() != "sa:ns1/writer" || got.GetFieldPath() != "workload" {
		t.Fatalf("the handler saw %q %q", got.GetReason(), got.GetFieldPath())
	}
	want := socket.Workload{ //nolint:gosec // test claims, no credential
		Issuer: iss.URL, Namespace: "ns1", ServiceAccount: "writer", ServiceAccountUID: "sa-uid-writer",
		Pod: "writer-pod", PodUID: "pod-uid-writer", Node: "node-1", NodeUID: "node-uid-1", TokenID: "jti-ns1-writer"}
	mu.Lock()
	defer mu.Unlock()
	if seen.Kind != socket.CallerWorkload || seen.Workload != want || seen.Remote == "" {
		t.Fatalf("the rule saw %+v; want %+v", seen, want)
	}
}

func TestEveryRowOfTheTokenTableIsRefusedBeforeTheHandlerInEveryShape(t *testing.T) {
	iss := sockettest.NewIssuer(t)
	n := serveTLS(t, socket.TLSConfig{Authenticator: socket.TokenAuthenticator(tokenVerifier(t, iss))})
	now := time.Now()
	claims := func(f func(map[string]any)) string {
		c := iss.Claims(tokenAudience, "ns1", "writer", now)
		f(c)
		return iss.Mint(t, sockettest.Token{Claims: c})
	}
	good := claims(func(map[string]any) {})
	rows := []struct{ what, token, detail string }{
		{"too large", strings.Repeat("a", satoken.MaxTokenSize+1), "malformed"},
		{"not three parts", "a.b", "malformed"},
		{"a header outside the rule", iss.Mint(t, sockettest.Token{Header: map[string]any{"typ": "at+jwt"}, Claims: iss.Claims(tokenAudience, "ns1", "writer", now)}), "malformed"},
		{"an unknown kid", iss.Mint(t, sockettest.Token{Header: map[string]any{"kid": "made-up"}, Claims: iss.Claims(tokenAudience, "ns1", "writer", now)}), "kid"},
		{"a signature that does not verify", good[:strings.LastIndex(good, ".")+1] + "AAAA", "signature"},
		{"another issuer", claims(func(c map[string]any) { c["iss"] = "https://other.example" }), "issuer"},
		{"another audience", claims(func(c map[string]any) { c["aud"] = "other" }), "audience"},
		{"expired", claims(func(c map[string]any) { c["iat"], c["exp"] = now.Add(-2*time.Hour).Unix(), now.Add(-time.Hour).Unix() }), "expired"},
		{"not yet valid", claims(func(c map[string]any) { c["nbf"] = now.Add(time.Hour).Unix() }), "not_yet_valid"},
		{"too long a lifetime", claims(func(c map[string]any) { c["exp"] = now.Add(48 * time.Hour).Unix() }), "lifetime"},
		{"a sub that disagrees", claims(func(c map[string]any) { c["sub"] = "system:serviceaccount:ns1:other" }), "claims"},
		{"no pod binding", claims(func(c map[string]any) { delete(c["kubernetes.io"].(map[string]any), "pod") }), "claims"},
	}
	heard := 0
	for _, r := range rows {
		for shape, err := range shapes(n.dial(t, r.token)) {
			wantRefusal(t, r.what+", "+shape, err, connect.CodeUnauthenticated, socket.ReasonToken)
		}
		h := n.refusals()[heard:]
		heard += len(h)
		if len(h) != 3 {
			t.Fatalf("%s: the observer heard %+v", r.what, h)
		}
		for _, f := range h {
			if f.Detail != r.detail || f.Known || f.Caller.Workload != (socket.Workload{}) {
				t.Fatalf("%s: the observer heard %+v; want the detail %q and no workload", r.what, f, r.detail)
			}
		}
	}
	// No Authorization header at all: a client of our own, since DialTLS never sends a call without a token.
	pool := x509.NewCertPool()
	pool.AddCert(n.ca.Cert)
	bare := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13}, ForceAttemptHTTP2: true}}
	c := connect.NewClient[commonv1alpha1.Refusal, commonv1alpha1.Refusal](bare, "https://"+n.addr+procedure)
	_, err := c.CallUnary(context.Background(), connect.NewRequest(&commonv1alpha1.Refusal{}))
	wantRefusal(t, "no token", err, connect.CodeUnauthenticated, socket.ReasonToken)
	if h := n.refusals(); h[len(h)-1].Detail != "missing" {
		t.Fatalf("no token: the observer heard %+v", h[len(h)-1])
	}
	if n.calls.Load() != 0 {
		t.Fatal("a refused call reached the handler")
	}
}

func TestBeforeTheFirstKeySetTheListenerIsUnavailableAndNotReady(t *testing.T) {
	iss := sockettest.NewIssuer(t)
	iss.SetFailing(true)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	v, err := satoken.New(ctx, satoken.Options{Issuer: iss.URL, Audience: tokenAudience, JWKSCAFile: iss.CAFile})
	if err != nil {
		t.Fatal(err)
	}
	cfg := socket.TLSConfig{Authenticator: socket.TokenAuthenticator(v)}
	if cfg.Ready() {
		t.Fatal("ready without a key set")
	}
	n := serveTLS(t, cfg)
	for shape, err := range shapes(n.dial(t, iss.Mint(t, sockettest.Token{Claims: iss.Claims(tokenAudience, "ns1", "writer", time.Now())}))) {
		wantRefusal(t, shape, err, connect.CodeUnavailable, socket.ReasonKeys)
	}
	if (socket.TLSConfig{Authenticator: fakeAuth{}}).Ready() != true || (socket.TLSConfig{}).Ready() {
		t.Fatal("Ready of an authenticator without state, or of none")
	}
}

func TestTheTLSFlagsMakeTheConfiguration(t *testing.T) {
	iss := sockettest.NewIssuer(t)
	ca := sockettest.NewCA(t, "ca")
	cert, key := ca.ServerFiles(t, "127.0.0.1")
	parse := func(args ...string) (socket.TLSConfig, error) {
		var f socket.TLSFlags
		fs := flag.NewFlagSet("t", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		f.Register(fs)
		if err := fs.Parse(args); err != nil {
			return socket.TLSConfig{}, err
		}
		ctx, cancel := context.WithCancel(context.Background())
		t.Cleanup(cancel)
		return f.Config(ctx)
	}
	base := []string{"--listen", "127.0.0.1:0", "--tls-cert", cert, "--tls-key", key, "--token-issuer", iss.URL, "--token-audience", tokenAudience, "--token-jwks-ca", iss.CAFile}
	cfg, err := parse(base...)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Listen != "127.0.0.1:0" || cfg.CertFile != cert || cfg.KeyFile != key || cfg.Authenticator == nil {
		t.Fatalf("%+v", cfg)
	}
	deadline := time.Now().Add(5 * time.Second)
	for !cfg.Ready() {
		if time.Now().After(deadline) {
			t.Fatal("the verifier of the flags fetched no key set")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if _, err := parse(append(base, "--token-jwks-url", iss.JWKSURL(), "--token-max-lifetime", "1h")...); err != nil {
		t.Fatal(err)
	}
	for what, args := range map[string][]string{
		"no --listen":              {"--tls-cert", cert, "--tls-key", key, "--token-issuer", iss.URL, "--token-audience", "a"},
		"no --tls-key":             {"--listen", ":1", "--tls-cert", cert, "--token-issuer", iss.URL, "--token-audience", "a"},
		"no --token-issuer":        {"--listen", ":1", "--tls-cert", cert, "--tls-key", key, "--token-audience", "a"},
		"no --token-audience":      {"--listen", ":1", "--tls-cert", cert, "--tls-key", key, "--token-issuer", iss.URL},
		"an http --token-jwks-url": append(base, "--token-jwks-url", "http://issuer.example/keys"),
		"a zero lifetime":          append(base, "--token-max-lifetime", "0s"),
	} {
		if _, err := parse(args...); err == nil {
			t.Errorf("%s: taken", what)
		}
	}
}
