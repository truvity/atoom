package jwks_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/truvity/atoom/socket/jwks"
)

// clock is a clock the test moves.
type clock struct {
	mu  sync.Mutex
	now time.Time
}

func newClock() *clock { return &clock{now: time.Now()} }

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

type testKey struct {
	kid    string
	alg    jwks.Algorithm
	signer crypto.Signer
}

// testIssuer is a TLS server with a discovery document and a key set, on the loopback.
type testIssuer struct {
	URL    string
	CAFile string

	srv       *httptest.Server
	mu        sync.Mutex
	keys      []testKey
	jwksHits  int
	totalHits int
	failing   bool
	redirect  bool
	maxAge    time.Duration
}

func newTestIssuer(t testing.TB, keys ...string) *testIssuer {
	t.Helper()
	i := &testIssuer{}
	i.srv = httptest.NewTLSServer(http.HandlerFunc(i.serve))
	t.Cleanup(i.srv.Close)
	i.URL = i.srv.URL
	i.CAFile = filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(i.CAFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: i.srv.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	if len(keys) == 0 {
		keys = []string{"rsa-1:RS256", "ec-1:ES256", "ec384-1:ES384"}
	}
	for _, k := range keys {
		kid, alg := k[:len(k)-6], jwks.Algorithm(k[len(k)-5:])
		i.AddKey(t, kid, alg)
	}
	return i
}

func (i *testIssuer) AddKey(t testing.TB, kid string, alg jwks.Algorithm) {
	t.Helper()
	var s crypto.Signer
	var err error
	switch alg {
	case jwks.RS256:
		s, err = rsa.GenerateKey(rand.Reader, 2048)
	case jwks.ES256:
		s, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case jwks.ES384:
		s, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	}
	if err != nil {
		t.Fatal(err)
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	i.keys = append(i.keys, testKey{kid, alg, s})
}

func (i *testIssuer) set(f func()) {
	i.mu.Lock()
	defer i.mu.Unlock()
	f()
}

func (i *testIssuer) Fetches() int {
	i.mu.Lock()
	defer i.mu.Unlock()
	return i.jwksHits
}

func (i *testIssuer) Hits() int {
	i.mu.Lock()
	defer i.mu.Unlock()
	return i.totalHits
}

func (i *testIssuer) serve(w http.ResponseWriter, r *http.Request) {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.totalHits++
	if r.URL.Path == "/jwks" {
		i.jwksHits++
	}
	switch {
	case i.failing:
		http.Error(w, "failing", http.StatusServiceUnavailable)
		return
	case i.redirect:
		http.Redirect(w, r, i.URL+"/elsewhere", http.StatusFound)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	switch r.URL.Path {
	case "/.well-known/openid-configuration":
		_ = json.NewEncoder(w).Encode(map[string]any{"issuer": i.URL, "jwks_uri": i.URL + "/jwks"})
	case "/jwks":
		if i.maxAge > 0 {
			w.Header().Set("Cache-Control", "max-age="+strconv.Itoa(int(i.maxAge/time.Second)))
		}
		_, _ = w.Write(i.jwksLocked())
	default:
		http.NotFound(w, r)
	}
}

// JWKS is the key set document, for Issuer.StaticKeys.
func (i *testIssuer) JWKS() []byte {
	i.mu.Lock()
	defer i.mu.Unlock()
	return i.jwksLocked()
}

func (i *testIssuer) jwksLocked() []byte {
	b64 := base64.RawURLEncoding.EncodeToString
	var keys []map[string]string
	for _, k := range i.keys {
		switch pub := k.signer.Public().(type) {
		case *rsa.PublicKey:
			keys = append(keys, map[string]string{"kty": "RSA", "kid": k.kid, "use": "sig", "alg": string(k.alg), "n": b64(pub.N.Bytes()), "e": b64(big.NewInt(int64(pub.E)).Bytes())})
		case *ecdsa.PublicKey:
			raw, _ := pub.Bytes()
			n := (len(raw) - 1) / 2
			crv := map[jwks.Algorithm]string{jwks.ES256: "P-256", jwks.ES384: "P-384"}[k.alg]
			keys = append(keys, map[string]string{"kty": "EC", "kid": k.kid, "use": "sig", "alg": string(k.alg), "crv": crv, "x": b64(raw[1 : 1+n]), "y": b64(raw[1+n:])})
		}
	}
	b, _ := json.Marshal(map[string]any{"keys": keys})
	return b
}

// mint signs a token with the key of kid; header and claims fields are set over the defaults, and a nil value removes one.
func (i *testIssuer) mint(t testing.TB, kid string, header, claims map[string]any) string {
	t.Helper()
	i.mu.Lock()
	var key *testKey
	for n := range i.keys {
		if i.keys[n].kid == kid {
			key = &i.keys[n]
		}
	}
	i.mu.Unlock()
	if key == nil {
		t.Fatalf("no key %q", kid)
	}
	return sign(t, key, header, claims)
}

func sign(t testing.TB, key *testKey, header, claims map[string]any) string {
	t.Helper()
	h := map[string]any{"alg": string(key.alg), "kid": key.kid}
	for k, v := range header {
		if v == nil {
			delete(h, k)
		} else {
			h[k] = v
		}
	}
	hb, err := json.Marshal(h)
	if err != nil {
		t.Fatal(err)
	}
	cb, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	return signRaw(t, key, hb, cb)
}

func signRaw(t testing.TB, key *testKey, header, claims []byte) string {
	t.Helper()
	b64 := base64.RawURLEncoding.EncodeToString
	input := b64(header) + "." + b64(claims)
	var sig []byte
	switch s := key.signer.(type) {
	case *rsa.PrivateKey:
		d := sha256.Sum256([]byte(input))
		var err error
		if sig, err = rsa.SignPKCS1v15(rand.Reader, s, crypto.SHA256, d[:]); err != nil {
			t.Fatal(err)
		}
	case *ecdsa.PrivateKey:
		var digest []byte
		n := 32
		if key.alg == jwks.ES384 {
			d := sha512.Sum384([]byte(input))
			digest, n = d[:], 48
		} else {
			d := sha256.Sum256([]byte(input))
			digest = d[:]
		}
		r, ss, err := ecdsa.Sign(rand.Reader, s, digest)
		if err != nil {
			t.Fatal(err)
		}
		sig = make([]byte, 2*n)
		r.FillBytes(sig[:n])
		ss.FillBytes(sig[n:])
	}
	return input + "." + b64(sig)
}

// ownKey makes a key that is in no issuer.
func ownKey(t testing.TB, kid string, alg jwks.Algorithm) *testKey {
	t.Helper()
	i := &testIssuer{}
	i.AddKey(t, kid, alg)
	return &i.keys[0]
}

const aud = "aud-1"

func claimsAt(iss string, now time.Time) map[string]any {
	return map[string]any{
		"iss": iss, "sub": "subject-1", "aud": aud, "jti": "jti-1",
		"iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(),
	}
}

func baseProfile() jwks.Profile {
	return jwks.Profile{
		Audiences:  []string{aud},
		Algorithms: []jwks.Algorithm{jwks.RS256, jwks.ES256, jwks.ES384},
		Types:      []string{jwks.TypeAbsent, jwks.TypeJWT, jwks.TypeATJWT},
	}
}

// issuerOf is the entry of a test issuer, which is on the loopback: the allowance is explicit.
func issuerOf(i *testIssuer) jwks.Issuer {
	return jwks.Issuer{Name: i.URL, JWKSURI: i.URL + "/jwks", CAFile: i.CAFile, AllowPrivate: true}
}

func newVerifier(t testing.TB, o jwks.Options) *jwks.Verifier {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	v, err := jwks.New(ctx, o)
	if err != nil {
		t.Fatal(err)
	}
	v.Start(ctx) // keep the key sets warm in the background; the lazy mode has its own tests
	return v
}

func waitReady(t testing.TB, v *jwks.Verifier) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !v.Ready() {
		if time.Now().After(deadline) {
			t.Fatal("no key set in 5 seconds")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func writeCert(t testing.TB, path string, srv *httptest.Server) {
	t.Helper()
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
}
