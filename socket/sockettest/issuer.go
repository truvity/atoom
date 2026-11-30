package sockettest

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"
)

// Issuer is a TEST ONLY fake of a cluster's ServiceAccount token issuer: an https server on the loopback with the discovery document
// (/.well-known/openid-configuration) and the key set (/openid/v1/jwks), and a minter of tokens with every header field and claim
// settable. It starts with one RSA key ("rsa-1", RS256) and one P-256 key ("ec-1", ES256).
type Issuer struct {
	// URL is the issuer: the server's https URL, also the iss of the tokens it mints.
	URL string
	// CAFile is the PEM file of the server's certificate: what a verifier takes as its key-set CA file.
	CAFile string

	srv *httptest.Server

	mu        sync.Mutex
	keys      []signingKey
	published map[string]bool
	failing   bool
	bearer    string
	maxAge    time.Duration
	fetches   int
}

type signingKey struct {
	kid    string
	alg    string
	signer crypto.Signer
}

// NewIssuer starts a fake issuer for the life of the test.
func NewIssuer(t testing.TB) *Issuer {
	t.Helper()
	i := &Issuer{published: map[string]bool{}}
	i.srv = httptest.NewTLSServer(http.HandlerFunc(i.serve))
	t.Cleanup(i.srv.Close)
	i.URL = i.srv.URL
	i.CAFile = filepath.Join(t.TempDir(), "issuer-ca.pem")
	writeFile(t, i.CAFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: i.srv.Certificate().Raw}))
	i.AddKey(t, "rsa-1", "RS256")
	i.AddKey(t, "ec-1", "ES256")
	return i
}

// JWKSURL is the URL of the key set, for a verifier configured with it in place of the discovery.
func (i *Issuer) JWKSURL() string { return i.URL + "/openid/v1/jwks" }

// AddKey makes a key of alg (RS256: RSA 2048; ES256: P-256) under kid and publishes it in the key set.
func (i *Issuer) AddKey(t testing.TB, kid, alg string) {
	t.Helper()
	var s crypto.Signer
	var err error
	switch alg {
	case "RS256":
		s, err = rsa.GenerateKey(rand.Reader, 2048)
	case "ES256":
		s, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	default:
		t.Fatalf("sockettest: no key of %q", alg)
	}
	if err != nil {
		t.Fatal(err)
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	i.keys = append(i.keys, signingKey{kid: kid, alg: alg, signer: s})
	i.published[kid] = true
}

// Unpublish leaves the key of kid out of the key set; the issuer can still sign with it.
func (i *Issuer) Unpublish(kid string) {
	i.mu.Lock()
	defer i.mu.Unlock()
	delete(i.published, kid)
}

// SetFailing makes every request answer 503 (true) or be served again (false).
func (i *Issuer) SetFailing(failing bool) {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.failing = failing
}

// RequireBearer makes the server answer 401 to a request without "Authorization: Bearer <token>"; "" requires nothing.
func (i *Issuer) RequireBearer(token string) {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.bearer = token
}

// SetMaxAge makes the key set's answer carry Cache-Control max-age (0: none).
func (i *Issuer) SetMaxAge(d time.Duration) {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.maxAge = d
}

// Fetches is how many times the key set was requested.
func (i *Issuer) Fetches() int {
	i.mu.Lock()
	defer i.mu.Unlock()
	return i.fetches
}

func (i *Issuer) serve(w http.ResponseWriter, r *http.Request) {
	i.mu.Lock()
	defer i.mu.Unlock()
	if r.URL.Path == "/openid/v1/jwks" {
		i.fetches++
	}
	switch {
	case i.failing:
		http.Error(w, "failing", http.StatusServiceUnavailable)
		return
	case i.bearer != "" && r.Header.Get("Authorization") != "Bearer "+i.bearer:
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	switch r.URL.Path {
	case "/.well-known/openid-configuration":
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                                i.URL,
			"jwks_uri":                              i.URL + "/openid/v1/jwks",
			"response_types_supported":              []string{"id_token"},
			"subject_types_supported":               []string{"public"},
			"id_token_signing_alg_values_supported": []string{"RS256", "ES256"},
		})
	case "/openid/v1/jwks":
		if i.maxAge > 0 {
			w.Header().Set("Cache-Control", "max-age="+strconv.Itoa(int(i.maxAge/time.Second)))
		}
		var keys []map[string]string
		for _, k := range i.keys {
			if !i.published[k.kid] {
				continue
			}
			keys = append(keys, jwkOf(k))
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": keys})
	default:
		http.NotFound(w, r)
	}
}

func jwkOf(k signingKey) map[string]string {
	b64 := base64.RawURLEncoding.EncodeToString
	switch pub := k.signer.Public().(type) {
	case *rsa.PublicKey:
		return map[string]string{"kty": "RSA", "kid": k.kid, "use": "sig", "alg": k.alg, "n": b64(pub.N.Bytes()), "e": b64(big.NewInt(int64(pub.E)).Bytes())}
	case *ecdsa.PublicKey:
		raw, _ := pub.Bytes() // 0x04 || X || Y
		return map[string]string{"kty": "EC", "kid": k.kid, "use": "sig", "alg": k.alg, "crv": "P-256", "x": b64(raw[1:33]), "y": b64(raw[33:])}
	}
	return nil
}

// Claims returns the claims of a good projected token of the issuer for audience, of the ServiceAccount namespace/name in a pod, issued
// at now for an hour, with a node and a jti: what a kubelet projects. A test changes or deletes entries to break one rule.
func (i *Issuer) Claims(audience, namespace, name string, now time.Time) map[string]any {
	return map[string]any{
		"iss": i.URL,
		"aud": []string{audience},
		"sub": "system:serviceaccount:" + namespace + ":" + name,
		"iat": now.Unix(),
		"nbf": now.Unix(),
		"exp": now.Add(time.Hour).Unix(),
		"jti": "jti-" + namespace + "-" + name,
		"kubernetes.io": map[string]any{
			"namespace":      namespace,
			"serviceaccount": map[string]any{"name": name, "uid": "sa-uid-" + name},
			"pod":            map[string]any{"name": name + "-pod", "uid": "pod-uid-" + name},
			"node":           map[string]any{"name": "node-1", "uid": "node-uid-1"},
		},
	}
}

// Token says what to mint.
type Token struct {
	// Kid names the key that signs; the default is "rsa-1". The header's kid is this one unless Header sets another.
	Kid string
	// Header holds header fields that are set over the default ones (alg of the key, kid, no typ); a nil value removes a field.
	Header map[string]any
	// Claims is the payload, as Issuer.Claims makes it.
	Claims map[string]any
	// RawHeader and RawClaims, when set, are the JSON of the header and of the payload as they are sent, in place of Header and Claims: for a token
	// whose JSON is malformed on purpose.
	RawHeader, RawClaims []byte
}

// Mint signs a token.
func (i *Issuer) Mint(t testing.TB, tok Token) string {
	t.Helper()
	kid := tok.Kid
	if kid == "" {
		kid = "rsa-1"
	}
	i.mu.Lock()
	var key *signingKey
	for n := range i.keys {
		if i.keys[n].kid == kid {
			key = &i.keys[n]
		}
	}
	i.mu.Unlock()
	if key == nil {
		t.Fatalf("sockettest: no key %q", kid)
		return ""
	}
	header := tok.RawHeader
	if header == nil {
		h := map[string]any{"alg": key.alg, "kid": kid}
		for k, v := range tok.Header {
			if v == nil {
				delete(h, k)
			} else {
				h[k] = v
			}
		}
		header = mustJSON(t, h)
	}
	claims := tok.RawClaims
	if claims == nil {
		claims = mustJSON(t, tok.Claims)
	}
	b64 := base64.RawURLEncoding.EncodeToString
	input := b64(header) + "." + b64(claims)
	digest := sha256.Sum256([]byte(input))
	var sig []byte
	switch s := key.signer.(type) {
	case *rsa.PrivateKey:
		var err error
		if sig, err = rsa.SignPKCS1v15(rand.Reader, s, crypto.SHA256, digest[:]); err != nil {
			t.Fatal(err)
		}
	case *ecdsa.PrivateKey:
		r, ss, err := ecdsa.Sign(rand.Reader, s, digest[:])
		if err != nil {
			t.Fatal(err)
		}
		sig = make([]byte, 64)
		r.FillBytes(sig[:32])
		ss.FillBytes(sig[32:])
	}
	return input + "." + b64(sig)
}

func mustJSON(t testing.TB, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
