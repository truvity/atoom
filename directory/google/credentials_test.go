package google_test

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"atoom.id/directory"
	"atoom.id/directory/directorytest"
	"atoom.id/directory/google"
	"atoom.id/directory/google/googletest"
)

// The key is made for the test run and lives nowhere else.
func testKey(t *testing.T, tokenURI string) (*rsa.PrivateKey, []byte) {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	file, err := json.Marshal(map[string]string{
		"type": "service_account", "client_email": "reader@project.example", "private_key_id": "k1", "token_uri": tokenURI,
		"private_key": string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})),
	})
	if err != nil {
		t.Fatal(err)
	}
	return k, file
}

func TestServiceAccountKey(t *testing.T) {
	var private *rsa.PrivateKey
	var asked atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked.Add(1)
		parts := strings.Split(r.PostFormValue("assertion"), ".")
		if r.PostFormValue("grant_type") != "urn:ietf:params:oauth:grant-type:jwt-bearer" || len(parts) != 3 {
			t.Error("not a JWT bearer grant")
			return
		}
		sig, err := base64.RawURLEncoding.DecodeString(parts[2])
		if err != nil {
			t.Error(err)
		}
		sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
		if err := rsa.VerifyPKCS1v15(&private.PublicKey, crypto.SHA256, sum[:], sig); err != nil {
			t.Error(err)
		}
		payload, err := base64.RawURLEncoding.DecodeString(parts[1])
		if err != nil {
			t.Error(err)
		}
		var claims map[string]any
		if err := json.Unmarshal(payload, &claims); err != nil {
			t.Error(err)
		}
		if claims["sub"] != "admin@example.com" || claims["iss"] != "reader@project.example" ||
			claims["scope"] != strings.Join(google.Scopes(), " ") {
			t.Errorf("claims = %v", claims)
		}
		_, _ = w.Write([]byte(`{"access_token":"minted","expires_in":3600}`))
	}))
	defer server.Close()
	private, file := testKey(t, server.URL)

	tokens, err := google.ServiceAccountKey(file, " Admin@Example.com ", google.TokenOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for range 5 {
		wg.Go(func() {
			if got, err := tokens(context.Background()); err != nil || got != "minted" {
				t.Error(got, err)
			}
		})
	}
	wg.Wait()
	if asked.Load() != 1 {
		t.Fatalf("%d token requests, want 1 (cached)", asked.Load())
	}
}

func TestRefreshTokenRefusalHoldsNoSecret(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.PostFormValue("grant_type") != "refresh_token" || r.PostFormValue("refresh_token") != "SECRET-REFRESH" {
			t.Error("not a refresh grant")
		}
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"invalid_grant","error_description":"SECRET-REFRESH SECRET-CLIENT"}`))
	}))
	defer server.Close()
	tokens, err := google.RefreshToken("client", "SECRET-CLIENT", "SECRET-REFRESH", google.TokenOptions{TokenURL: server.URL})
	if err != nil {
		t.Fatal(err)
	}
	d, err := google.New(google.Options{Tokens: tokens, BaseURL: server.URL})
	if err != nil {
		t.Fatal(err)
	}
	_, err = d.People(context.Background())
	var e *directory.Error
	if !errors.As(err, &e) || e.Code != "invalid_grant" || strings.Contains(err.Error(), "SECRET") {
		t.Fatal(err)
	}
	if !errors.Is(err, directory.ErrNotAllowed) || errors.Is(err, directory.ErrUnavailable) {
		t.Fatal("a refused grant is not allowed", err)
	}
}

// The two credentials a host has, each from the token request to the people: the id comes beside the address, and suspension with it.
func TestBothCredentialsReadTheDirectory(t *testing.T) {
	grants := map[string]string{}
	var mu sync.Mutex
	tokenServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		grants[r.PostFormValue("grant_type")] = r.PostFormValue("client_id") + " " + r.PostFormValue("client_secret")
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": googletest.Token, "expires_in": 3600})
	}))
	defer tokenServer.Close()
	_, key := testKey(t, tokenServer.URL)
	fromKey, err := google.ServiceAccountKey(key, "admin@example.com", google.TokenOptions{})
	if err != nil {
		t.Fatal(err)
	}
	fromRefresh, err := google.RefreshToken("client", "client-secret", "refresh", google.TokenOptions{TokenURL: tokenServer.URL})
	if err != nil {
		t.Fatal(err)
	}
	server := googletest.New(t, directorytest.NewFixture())
	for name, tokens := range map[string]directory.TokenSource{"service-account key": fromKey, "refresh token": fromRefresh} {
		o := server.Options()
		o.Tokens = tokens
		d, err := google.New(o)
		if err != nil {
			t.Fatal(err)
		}
		people, err := d.People(context.Background())
		if err != nil || len(people) != 3 {
			t.Fatal(name, people, err)
		}
		p, err := d.Person(context.Background(), "bob@example.com")
		if err != nil || p.ID != directorytest.Suspended || p.Email != "bob@example.com" || !p.Suspended {
			t.Fatal(name, p, err)
		}
		if members, err := d.Members(context.Background(), "eng@example.com"); err != nil || len(members) != 3 {
			t.Fatal(name, members, err)
		}
	}
	if grants["refresh_token"] != "client client-secret" {
		t.Errorf("grants = %v", grants)
	}
	if _, ok := grants["urn:ietf:params:oauth:grant-type:jwt-bearer"]; !ok {
		t.Errorf("no JWT grant: %v", grants)
	}
}

func TestACallersSourceErrorIsNotRepeated(t *testing.T) {
	cause := errors.New("SECRET in the text")
	d, err := google.New(google.Options{Tokens: func(context.Context) (string, error) { return "", cause }})
	if err != nil {
		t.Fatal(err)
	}
	_, err = d.Groups(context.Background())
	if !errors.Is(err, cause) || strings.Contains(err.Error(), "SECRET") {
		t.Fatal(err)
	}
}

func TestBadCredentials(t *testing.T) {
	_, file := testKey(t, "")
	for name, run := range map[string]func() error{
		"no subject": func() error { _, err := google.ServiceAccountKey(file, "", google.TokenOptions{}); return err },
		"not a key": func() error {
			_, err := google.ServiceAccountKey([]byte(`{"type":"external_account"}`), "a@example.com", google.TokenOptions{})
			return err
		},
		"bad pem": func() error {
			_, err := google.ServiceAccountKey([]byte(`{"type":"service_account","client_email":"a","private_key":"SECRET"}`), "a@example.com", google.TokenOptions{})
			return err
		},
		"no refresh token": func() error { _, err := google.RefreshToken("a", "b", "", google.TokenOptions{}); return err },
		"no source":        func() error { _, err := google.New(google.Options{}); return err },
	} {
		if err := run(); err == nil || strings.Contains(err.Error(), "SECRET") {
			t.Errorf("%s: %v", name, err)
		}
	}
}
