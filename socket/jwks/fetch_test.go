package jwks_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/truvity/atoom/socket/jwks"
)

// notReady waits a little and says that the verifier never got a key set.
func notReady(t *testing.T, v *jwks.Verifier) {
	t.Helper()
	time.Sleep(300 * time.Millisecond)
	if v.Ready() {
		t.Fatal("a key set was taken")
	}
}

func TestAKeyEndpointThatRedirectsIsRefused(t *testing.T) {
	iss := newTestIssuer(t)
	iss.set(func() { iss.redirect = true })
	v := newVerifier(t, jwks.Options{Profile: baseProfile(), Issuers: []jwks.Issuer{issuerOf(iss)}})
	notReady(t, v)
	if iss.Fetches() == 0 {
		t.Fatal("the endpoint was not asked")
	}
	// The same through discovery: the discovery document redirects.
	iss2 := newTestIssuer(t)
	iss2.set(func() { iss2.redirect = true })
	v2 := newVerifier(t, jwks.Options{Profile: baseProfile(), Issuers: []jwks.Issuer{{Name: iss2.URL, CAFile: iss2.CAFile, AllowPrivate: true}}})
	notReady(t, v2)
	for range 3 {
		if iss2.Hits() > 0 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if iss2.Fetches() != 0 {
		t.Fatal("the redirect was followed")
	}
}

func TestAKeyEndpointOnAPrivateAddressNeedsTheIssuersAllowance(t *testing.T) {
	iss := newTestIssuer(t) // on 127.0.0.1
	without := issuerOf(iss)
	without.AllowPrivate = false
	v := newVerifier(t, jwks.Options{Profile: baseProfile(), Issuers: []jwks.Issuer{without}})
	notReady(t, v)
	if iss.Hits() != 0 {
		t.Fatalf("%d requests reached a loopback server without the allowance", iss.Hits())
	}
	// With the allowance, by discovery too.
	for what, i := range map[string]jwks.Issuer{
		"a configured URI": issuerOf(iss),
		"discovery":        {Name: iss.URL, CAFile: iss.CAFile, AllowPrivate: true},
	} {
		w := newVerifier(t, jwks.Options{Profile: baseProfile(), Issuers: []jwks.Issuer{i}})
		waitReady(t, w)
		_ = what
	}
	// The allowance of one issuer is not the other's.
	other := newTestIssuer(t)
	v2 := newVerifier(t, jwks.Options{Profile: baseProfile(), Issuers: []jwks.Issuer{issuerOf(iss), func() jwks.Issuer { i := issuerOf(other); i.AllowPrivate = false; return i }()}})
	deadline := time.Now().Add(5 * time.Second)
	for !v2.IssuerReady(iss.URL) && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(200 * time.Millisecond)
	if !v2.IssuerReady(iss.URL) || v2.IssuerReady(other.URL) || v2.Ready() || other.Hits() != 0 {
		t.Fatal("the allowance leaked to another issuer")
	}
}

func TestADiscoveryDocumentOfAnotherIssuerIsRefused(t *testing.T) {
	iss := newTestIssuer(t)
	// The discovery document of iss.URL names iss.URL, not iss.URL + "/".
	v := newVerifier(t, jwks.Options{Profile: baseProfile(), Issuers: []jwks.Issuer{{Name: iss.URL + "/", CAFile: iss.CAFile, AllowPrivate: true}}})
	notReady(t, v)
	if iss.Fetches() != 0 {
		t.Fatal("the key set was fetched")
	}
}

func TestAServerTheCADidNotSignIsNotFetchedFrom(t *testing.T) {
	iss := newTestIssuer(t)
	i := issuerOf(iss)
	i.CAFile = foreignCA(t)
	v := newVerifier(t, jwks.Options{Profile: baseProfile(), Issuers: []jwks.Issuer{i}})
	notReady(t, v)
	if iss.Fetches() != 0 {
		t.Fatal("a key set was taken from a server the CA did not sign")
	}
}

func TestABodyOverTheCapIsRefused(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"keys":[],"pad":"` + strings.Repeat("a", jwks.MaxKeySetSize) + `"}`))
	}))
	t.Cleanup(srv.Close)
	ca := filepath.Join(t.TempDir(), "ca.pem")
	writeCert(t, ca, srv)
	v := newVerifier(t, jwks.Options{Profile: baseProfile(), Issuers: []jwks.Issuer{{Name: "x", JWKSURI: srv.URL, CAFile: ca, AllowPrivate: true}}})
	notReady(t, v)
}

func TestASetWithTooManyKeysOrNoUsableKeyIsRefused(t *testing.T) {
	src := newTestIssuer(t)
	for n := range jwks.MaxKeys {
		src.AddKey(t, "extra-"+string(rune('a'+n%26))+string(rune('a'+n/26)), jwks.ES256)
	}
	_, err := jwks.New(context.Background(), jwks.Options{Profile: baseProfile(), Issuers: []jwks.Issuer{{Name: "x", StaticKeys: src.JWKS()}}})
	if err == nil {
		t.Fatal("a set of more than MaxKeys keys was taken")
	}
	_, err = jwks.New(context.Background(), jwks.Options{Profile: baseProfile(), Issuers: []jwks.Issuer{{Name: "x", StaticKeys: []byte(`{"keys":[]}`)}}})
	if err == nil {
		t.Fatal("a set with no key was taken")
	}
}

func TestTheBearerFileGoesToTheSourceOnly(t *testing.T) {
	var got []string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = append(got, r.URL.Path+" "+r.Header.Get("Authorization"))
		if r.Header.Get("Authorization") != "Bearer pods-token" {
			http.Error(w, "no", http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{}})
	}))
	t.Cleanup(srv.Close)
	ca := filepath.Join(t.TempDir(), "ca.pem")
	writeCert(t, ca, srv)
	bearer := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(bearer, []byte("pods-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// The server sends a bearer to its key endpoint; the key set is empty, so the verifier is not ready, but the request was made.
	v := newVerifier(t, jwks.Options{Profile: baseProfile(), Issuers: []jwks.Issuer{{Name: "k8s", JWKSURI: srv.URL + "/keys", CAFile: ca, BearerFile: bearer, AllowPrivate: true}}})
	notReady(t, v)
	if len(got) == 0 || got[0] != "/keys Bearer pods-token" {
		t.Fatalf("%q", got)
	}
}

func TestNewRefusesWhatIsNotRight(t *testing.T) {
	iss := newTestIssuer(t)
	good := func() jwks.Options {
		return jwks.Options{Profile: baseProfile(), Issuers: []jwks.Issuer{issuerOf(iss)}}
	}
	if _, err := jwks.New(context.Background(), good()); err != nil {
		t.Fatal(err)
	}
	for what, f := range map[string]func(*jwks.Options){
		"no issuer":                  func(o *jwks.Options) { o.Issuers = nil },
		"an issuer with no name":     func(o *jwks.Options) { o.Issuers[0].Name = "" },
		"an issuer twice":            func(o *jwks.Options) { o.Issuers = append(o.Issuers, o.Issuers[0]) },
		"no audience":                func(o *jwks.Options) { o.Profile.Audiences = nil },
		"an empty audience":          func(o *jwks.Options) { o.Profile.Audiences = []string{""} },
		"no algorithm":               func(o *jwks.Options) { o.Profile.Algorithms = nil },
		"an algorithm outside three": func(o *jwks.Options) { o.Profile.Algorithms = []jwks.Algorithm{"HS256"} },
		"no types":                   func(o *jwks.Options) { o.Profile.Types = nil },
		"an unknown type":            func(o *jwks.Options) { o.Profile.Types = []string{"jose"} },
		"an unknown issuer type":     func(o *jwks.Options) { o.Issuers[0].Types = []string{"jose"} },
		"an issuer that is no URL":   func(o *jwks.Options) { o.Issuers[0] = jwks.Issuer{Name: "kubernetes"} },
		"an http issuer":             func(o *jwks.Options) { o.Issuers[0] = jwks.Issuer{Name: "http://issuer.example"} },
		"an http key-set URL":        func(o *jwks.Options) { o.Issuers[0].JWKSURI = "http://issuer.example/keys" },
		"static keys and a URI":      func(o *jwks.Options) { o.Issuers[0].StaticKeys = iss.JWKS() },
		"a skew over 5 minutes":      func(o *jwks.Options) { o.Profile.Skew = 6 * time.Minute },
		"a negative skew":            func(o *jwks.Options) { o.Profile.Skew = -time.Second },
		"an issuer's skew over five": func(o *jwks.Options) { o.Issuers[0].Skew = 6 * time.Minute },
		"a negative lifetime":        func(o *jwks.Options) { o.Profile.MaxLifetime = -time.Second },
		"a CA file that is missing":  func(o *jwks.Options) { o.Issuers[0].CAFile = filepath.Join(t.TempDir(), "none") },
		"a CA file with no cert":     func(o *jwks.Options) { o.Issuers[0].CAFile = writeFile(t, "ca", "not a cert") },
	} {
		o := good()
		f(&o)
		if _, err := jwks.New(context.Background(), o); err == nil {
			t.Errorf("%s: taken", what)
		}
	}
}

func TestParseKeySetKeepsOnlyUsableKeys(t *testing.T) {
	src := newTestIssuer(t)
	all, err := jwks.ParseKeySet(src.JWKS())
	if err != nil || len(all) != 3 || all["ec384-1"][0] != jwks.ES384 {
		t.Fatalf("%v %v", all, err)
	}
	some, err := jwks.ParseKeySet(src.JWKS(), jwks.RS256, jwks.ES256)
	if err != nil || len(some) != 2 {
		t.Fatalf("%v %v", some, err)
	}
	if _, err := jwks.ParseKeySet(src.JWKS(), "none"); err == nil {
		t.Fatal("no allowed key")
	}
	if _, err := jwks.ParseKeySet([]byte("x")); err == nil {
		t.Fatal("not JSON")
	}
}

func writeFile(t *testing.T, name, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// foreignCA writes a CA certificate that signed nothing here.
func foreignCA(t *testing.T) string {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "foreign"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return writeFile(t, "foreign.pem", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})))
}
