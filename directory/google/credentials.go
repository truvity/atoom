package google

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
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"atoom.id/directory"
)

const (
	defaultTokenURL = "https://oauth2.googleapis.com/token"         // #nosec G101 -- the address of the token endpoint, not a credential
	jwtBearer       = "urn:ietf:params:oauth:grant-type:jwt-bearer" // #nosec G101 -- the name of a grant type (RFC 7523)
	// early is how long before its expiry a cached token is replaced.
	early = time.Minute
)

// TokenOptions configures the token request of [ServiceAccountKey] and [RefreshToken].
type TokenOptions struct {
	// HTTPClient sends the token request (optional).
	HTTPClient *http.Client
	// TokenURL replaces the token endpoint (optional). Without it a service-account key uses the key's own token_uri.
	TokenURL string
	// Scopes are what a service-account key asks for; empty is [Scopes]. A host that calls [Directory.Tenant] adds
	// [ScopeDomains], after granting it. A refresh token carries what was consented to, whatever is named here.
	Scopes []string
}

// ServiceAccountKey returns a token source for a service-account key with domain-wide delegation: each token acts as subject, an
// administrator of the Workspace. The key must be of type service_account.
func ServiceAccountKey(keyJSON []byte, subject string, o TokenOptions) (directory.TokenSource, error) {
	subject = strings.ToLower(strings.TrimSpace(subject))
	if subject == "" {
		return nil, errors.New("directory/google: the administrator to act as is required")
	}
	var k struct {
		Type         string `json:"type"`
		ClientEmail  string `json:"client_email"`
		PrivateKeyID string `json:"private_key_id"`
		PrivateKey   string `json:"private_key"`
		TokenURI     string `json:"token_uri"`
	}
	// The decoder's error is not repeated: it may quote the key.
	if json.Unmarshal(keyJSON, &k) != nil || k.Type != "service_account" || k.ClientEmail == "" {
		return nil, errors.New("directory/google: not a service-account key")
	}
	private, err := parseKey(k.PrivateKey)
	if err != nil {
		return nil, err
	}
	if o.TokenURL == "" {
		o.TokenURL = k.TokenURI
	}
	if o.TokenURL == "" {
		o.TokenURL = defaultTokenURL
	}
	if len(o.Scopes) == 0 {
		o.Scopes = Scopes()
	}
	scopes := strings.Join(o.Scopes, " ")
	return cached(o, func() (url.Values, error) {
		now := time.Now()
		assertion, err := sign(private, k.PrivateKeyID, map[string]any{
			"iss": k.ClientEmail, "sub": subject, "scope": scopes, "aud": o.TokenURL,
			"iat": now.Unix(), "exp": now.Add(time.Hour).Unix(),
		})
		if err != nil {
			return nil, err
		}
		return url.Values{"grant_type": {jwtBearer}, "assertion": {assertion}}, nil
	}), nil
}

// RefreshToken returns a token source for a refresh token that an administrator's consent gave to the OAuth client. The token acts
// as that administrator, with the scopes consented to.
func RefreshToken(clientID, clientSecret, refreshToken string, o TokenOptions) (directory.TokenSource, error) {
	if clientID == "" || clientSecret == "" || refreshToken == "" {
		return nil, errors.New("directory/google: the OAuth client id, the client secret and the refresh token are required")
	}
	if o.TokenURL == "" {
		o.TokenURL = defaultTokenURL
	}
	return cached(o, func() (url.Values, error) {
		return url.Values{
			"grant_type": {"refresh_token"}, "refresh_token": {refreshToken},
			"client_id": {clientID}, "client_secret": {clientSecret},
		}, nil
	}), nil
}

func parseKey(s string) (*rsa.PrivateKey, error) {
	bad := errors.New("directory/google: the private key of the service-account key cannot be read")
	block, _ := pem.Decode([]byte(s))
	if block == nil {
		return nil, bad
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		parsed, err = x509.ParsePKCS1PrivateKey(block.Bytes)
	}
	k, ok := parsed.(*rsa.PrivateKey)
	if err != nil || !ok {
		return nil, bad
	}
	return k, nil
}

// sign makes a compact RS256 JWS of the claims (RFC 7523).
func sign(k *rsa.PrivateKey, kid string, claims map[string]any) (string, error) {
	header, err := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT", "kid": kid})
	if err != nil {
		return "", err
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	enc := base64.RawURLEncoding
	signed := enc.EncodeToString(header) + "." + enc.EncodeToString(payload)
	sum := sha256.Sum256([]byte(signed))
	sig, err := rsa.SignPKCS1v15(rand.Reader, k, crypto.SHA256, sum[:])
	if err != nil {
		return "", errors.New("directory/google: cannot sign with the service-account key")
	}
	return signed + "." + enc.EncodeToString(sig), nil
}

// cached keeps one access token until shortly before it expires. One request for a new one is in flight at a time, and a caller
// that waits for it leaves when its context ends.
func cached(o TokenOptions, form func() (url.Values, error)) directory.TokenSource {
	hc := &http.Client{Timeout: time.Minute}
	if o.HTTPClient != nil {
		c := *o.HTTPClient
		hc = &c
	}
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	lock := make(chan struct{}, 1)
	var token string
	var until time.Time
	return func(ctx context.Context) (string, error) {
		select {
		case lock <- struct{}{}:
		case <-ctx.Done():
			return "", ctx.Err()
		}
		defer func() { <-lock }()
		if token != "" && time.Now().Before(until) {
			return token, nil
		}
		values, err := form()
		if err != nil {
			return "", err
		}
		fresh, life, err := exchange(ctx, hc, o.TokenURL, values)
		if err != nil {
			return "", err
		}
		token, until = fresh, time.Now().Add(life-early)
		return token, nil
	}
}

// exchange sends one token request. Its errors carry the endpoint's error code and nothing else of the answer.
func exchange(ctx context.Context, hc *http.Client, tokenURL string, form url.Values) (string, time.Duration, error) {
	const op = "get an access token"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", 0, &directory.Error{Op: op, Message: "cannot build the request"}
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := hc.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return "", 0, ctx.Err()
		}
		return "", 0, &directory.Error{Op: op, Message: "no answer", Kind: directory.ErrUnavailable, Err: err}
	}
	defer func() { _ = resp.Body.Close() }()
	var v struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int64  `json:"expires_in"`
		Error       string `json:"error"`
	}
	decodeErr := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&v)
	if resp.StatusCode != http.StatusOK {
		e := &directory.Error{Op: op, Status: resp.StatusCode, Code: oauthCode(v.Error)}
		switch {
		case resp.StatusCode == http.StatusTooManyRequests:
			e.Kind = directory.ErrRateLimited
		case resp.StatusCode >= http.StatusInternalServerError:
			e.Kind = directory.ErrUnavailable
		case resp.StatusCode >= http.StatusBadRequest:
			e.Kind = directory.ErrNotAllowed
		default:
			e.Kind = directory.ErrUnavailable
		}
		return "", 0, e
	}
	if decodeErr != nil || v.AccessToken == "" {
		return "", 0, &directory.Error{Op: op, Message: "the answer holds no token", Kind: directory.ErrUnavailable}
	}
	return v.AccessToken, time.Duration(v.ExpiresIn) * time.Second, nil
}

// oauthCode keeps an error code of RFC 6749 and drops anything else.
func oauthCode(s string) string {
	switch s {
	case "invalid_request", "invalid_client", "invalid_grant", "unauthorized_client", "unsupported_grant_type", "invalid_scope",
		"access_denied":
		return s
	}
	return ""
}
