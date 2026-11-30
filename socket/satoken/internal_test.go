package satoken

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"testing"
	"time"
)

func TestTheRefreshFollowsMaxAgeWithinItsBounds(t *testing.T) {
	for h, want := range map[string]time.Duration{
		"":                               RefreshEvery,
		"no-cache":                       RefreshEvery,
		"max-age=60":                     RefreshEvery, // under 5 minutes
		"max-age=300":                    5 * time.Minute,
		"public, max-age=3600":           time.Hour,
		"max-age=86400":                  24 * time.Hour,
		"max-age=86401":                  RefreshEvery, // over 24 hours
		"max-age=x":                      RefreshEvery,
		`max-age="600", must-revalidate`: 10 * time.Minute,
	} {
		if got := nextRefresh(maxAgeOf(h)); got != want {
			t.Errorf("%q: %v; want %v", h, got, want)
		}
	}
}

func TestOnlyUsableKeysAreKept(t *testing.T) {
	b64 := base64.RawURLEncoding.EncodeToString
	rsaKey := func(bits int) map[string]string {
		k, err := rsa.GenerateKey(rand.Reader, bits)
		if err != nil {
			t.Fatal(err)
		}
		return map[string]string{"kty": "RSA", "n": b64(k.N.Bytes()), "e": b64(big.NewInt(int64(k.E)).Bytes())}
	}
	ecKey := func(c elliptic.Curve, crv string) map[string]string {
		k, err := ecdsa.GenerateKey(c, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := k.PublicKey.Bytes()
		n := (len(raw) - 1) / 2
		return map[string]string{"kty": "EC", "crv": crv, "x": b64(raw[1 : 1+n]), "y": b64(raw[1+n:])}
	}
	with := func(k map[string]string, kv ...string) map[string]string {
		out := map[string]string{}
		for a, b := range k {
			out[a] = b
		}
		for i := 0; i+1 < len(kv); i += 2 {
			out[kv[i]] = kv[i+1]
		}
		return out
	}
	good := rsaKey(2048)
	keys := []map[string]string{
		with(good, "kid", "good-rsa"),
		with(ecKey(elliptic.P256(), "P-256"), "kid", "good-ec", "use", "sig", "alg", "ES256"),
		with(rsaKey(1024), "kid", "small"),
		with(ecKey(elliptic.P384(), "P-384"), "kid", "p384"),
		good,                                   // no kid
		with(good, "kid", "enc", "use", "enc"), // not for signatures
		with(good, "kid", "ps256", "alg", "PS256"), // another algorithm
		with(good, "kid", "oct", "kty", "oct"),
		with(good, "kid", "padded", "n", good["n"]+"="),
	}
	body, _ := json.Marshal(map[string]any{"keys": keys})
	set, err := parseKeySet(body)
	if err != nil {
		t.Fatal(err)
	}
	if len(set) != 2 || set["good-rsa"][0].alg != algRS256 || set["good-ec"][0].alg != algES256 {
		t.Fatalf("kept %v", set)
	}
	if _, err := parseKeySet([]byte(`{"keys":[]}`)); err == nil {
		t.Fatal("a set with no usable key was taken")
	}
	if _, err := parseKeySet([]byte(`not json`)); err == nil {
		t.Fatal("a set that is no JSON was taken")
	}
}
