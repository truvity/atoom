package satoken

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// rootsOf reads a PEM file of CA certificates.
func rootsOf(path string) (*x509.CertPool, error) {
	b, err := os.ReadFile(path) //nolint:gosec // the host names the file
	if err != nil {
		return nil, fmt.Errorf("satoken: the key-set CA file: %w", err)
	}
	p := x509.NewCertPool()
	if !p.AppendCertsFromPEM(b) {
		return nil, errors.New("satoken: the key-set CA file holds no certificate")
	}
	return p, nil
}

// fetch reads the key set: through the issuer's discovery document, or at the configured URL. It returns the usable keys by kid and the
// max-age of the key set's answer (0 when it says none).
func (v *Verifier) fetch(ctx context.Context) (map[string][]publicKey, time.Duration, error) {
	ctx, cancel := context.WithTimeout(ctx, FetchTimeout)
	defer cancel()
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	if v.o.JWKSCAFile != "" {
		roots, err := rootsOf(v.o.JWKSCAFile)
		if err != nil {
			return nil, 0, err
		}
		tr.TLSClientConfig.RootCAs = roots
	}
	defer tr.CloseIdleConnections()
	client := *v.client
	client.Transport = tr
	var bearer string
	if v.o.JWKSBearerFile != "" {
		b, err := readSecretFile(v.o.JWKSBearerFile)
		if err != nil {
			return nil, 0, fmt.Errorf("the bearer token file: %w", err)
		}
		bearer = b
	}
	jwksURL := v.o.JWKSURL
	if jwksURL == "" {
		var doc struct {
			Issuer  string `json:"issuer"`
			JWKSURI string `json:"jwks_uri"`
		}
		body, _, err := v.get(ctx, &client, strings.TrimSuffix(v.o.Issuer, "/")+"/.well-known/openid-configuration", bearer)
		if err != nil {
			return nil, 0, fmt.Errorf("the discovery document: %w", err)
		}
		if err := json.Unmarshal(body, &doc); err != nil {
			return nil, 0, errors.New("the discovery document is not JSON")
		}
		if doc.Issuer != v.o.Issuer {
			return nil, 0, errors.New("the discovery document names another issuer")
		}
		u, err := url.Parse(doc.JWKSURI)
		if err != nil || u.Scheme != "https" || u.Host == "" {
			return nil, 0, errors.New("the discovery document's jwks_uri is not an https URL")
		}
		jwksURL = doc.JWKSURI
	}
	body, maxAge, err := v.get(ctx, &client, jwksURL, bearer)
	if err != nil {
		return nil, 0, fmt.Errorf("the key set: %w", err)
	}
	keys, err := parseKeySet(body)
	if err != nil {
		return nil, 0, err
	}
	return keys, maxAge, nil
}

// get fetches one document over https: at most MaxKeySetSize bytes, a status of 200. The bearer token goes only to the host of the
// configured source.
func (v *Verifier) get(ctx context.Context, c *http.Client, rawURL, bearer string) ([]byte, time.Duration, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, 0, err
	}
	if req.URL.Scheme != "https" {
		return nil, 0, errors.New("not an https URL")
	}
	req.Header.Set("Accept", "application/json")
	if bearer != "" && req.URL.Host == v.srcHost {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	res, err := c.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		return nil, 0, fmt.Errorf("status %d", res.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, MaxKeySetSize+1))
	if err != nil {
		return nil, 0, err
	}
	if len(body) > MaxKeySetSize {
		return nil, 0, errors.New("larger than 256 KiB")
	}
	return body, maxAgeOf(res.Header.Get("Cache-Control")), nil
}

// maxAgeOf reads max-age of a Cache-Control header; 0 when there is none.
func maxAgeOf(h string) time.Duration {
	for _, d := range strings.Split(h, ",") {
		k, val, ok := strings.Cut(strings.TrimSpace(d), "=")
		if !ok || !strings.EqualFold(k, "max-age") {
			continue
		}
		n, err := strconv.ParseInt(strings.Trim(val, `"`), 10, 64)
		if err != nil || n <= 0 || n > int64(MaxMaxAge/time.Second)*2 {
			return 0
		}
		return time.Duration(n) * time.Second
	}
	return 0
}

// jwk is one key of a JSON Web Key Set, as far as these tokens need.
type jwk struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Use string `json:"use"`
	Alg string `json:"alg"`
	N   string `json:"n"`
	E   string `json:"e"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

// parseKeySet reads the usable keys of a key set: RSA keys of 2048 bits or more for RS256, P-256 keys for ES256, each with a kid, for
// signatures. A key that is not usable is left out; a set with no usable key is a failure, so that the last good one is kept.
func parseKeySet(body []byte) (map[string][]publicKey, error) {
	var set struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal(body, &set); err != nil {
		return nil, errors.New("the key set is not JSON")
	}
	out := map[string][]publicKey{}
	for _, raw := range set.Keys {
		var k jwk
		if json.Unmarshal(raw, &k) != nil || k.Kid == "" || (k.Use != "" && k.Use != "sig") {
			continue
		}
		pk, ok := k.public()
		if !ok {
			continue
		}
		out[k.Kid] = append(out[k.Kid], pk)
	}
	if len(out) == 0 {
		return nil, errors.New("the key set has no usable key")
	}
	return out, nil
}

func (k jwk) public() (publicKey, bool) {
	b64 := base64.RawURLEncoding.Strict()
	switch k.Kty {
	case "RSA":
		if k.Alg != "" && k.Alg != algRS256 {
			return publicKey{}, false
		}
		n, err1 := b64.DecodeString(k.N)
		e, err2 := b64.DecodeString(k.E)
		if err1 != nil || err2 != nil || len(e) == 0 || len(e) > 4 {
			return publicKey{}, false
		}
		pub := &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}
		if pub.N.BitLen() < 2048 || pub.E < 3 || pub.E%2 == 0 {
			return publicKey{}, false
		}
		return publicKey{alg: algRS256, pub: pub}, true
	case "EC":
		if (k.Alg != "" && k.Alg != algES256) || k.Crv != "P-256" {
			return publicKey{}, false
		}
		x, err1 := b64.DecodeString(k.X)
		y, err2 := b64.DecodeString(k.Y)
		if err1 != nil || err2 != nil || len(x) != 32 || len(y) != 32 {
			return publicKey{}, false
		}
		pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append(append([]byte{4}, x...), y...))
		if err != nil {
			return publicKey{}, false
		}
		return publicKey{alg: algES256, pub: pub}, true
	default:
		return publicKey{}, false
	}
}
