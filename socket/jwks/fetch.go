package jwks

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// errBlocked marks a refusal of the egress policy.
var errBlocked = errors.New("the address is refused")

var (
	cgnat     = netip.MustParsePrefix("100.64.0.0/10") // RFC 6598
	benchmark = netip.MustParsePrefix("198.18.0.0/15") // RFC 2544
	thisNet   = netip.MustParsePrefix("0.0.0.0/8")     // RFC 1122
	reserved  = netip.MustParsePrefix("240.0.0.0/4")   // RFC 1112, with the broadcast address
	nat64     = netip.MustParsePrefix("64:ff9b::/96")  // RFC 6052: embeds any IPv4 address
	sixToFour = netip.MustParsePrefix("2002::/16")     // RFC 3056: embeds any IPv4 address
	teredo    = netip.MustParsePrefix("2001::/32")     // RFC 4380
)

// blockedAddress says whether a resolved address is outside what a key fetch may reach. Unspecified, multicast, link-local (the
// metadata address among them) and the addresses that embed another IPv4 address are refused always. Loopback, private (RFC 1918 and
// unique-local), CGNAT and benchmarking addresses are refused unless the issuer allows private addresses.
func blockedAddress(ip netip.Addr, allowPrivate bool) bool {
	ip = ip.Unmap()
	switch {
	case !ip.IsValid(), ip.IsUnspecified(), ip.IsMulticast(), ip.IsLinkLocalUnicast(), ip.IsLinkLocalMulticast(),
		ip.IsInterfaceLocalMulticast():
		return true
	case thisNet.Contains(ip), reserved.Contains(ip), nat64.Contains(ip), sixToFour.Contains(ip), teredo.Contains(ip):
		return true
	case ip.IsLoopback(), ip.IsPrivate(), cgnat.Contains(ip), benchmark.Contains(ip):
		return !allowPrivate
	}
	return false
}

// transport makes the transport of one fetch: https only (checked by the caller), no proxy variable, and a dialer that checks the
// address after the name is resolved, on every connection attempt.
func transport(roots *x509.CertPool, allowPrivate bool) *http.Transport {
	d := &net.Dialer{
		Timeout: FetchTimeout,
		Control: func(_, address string, _ syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return errBlocked
			}
			ip, err := netip.ParseAddr(host)
			if err != nil || blockedAddress(ip, allowPrivate) {
				return errBlocked
			}
			return nil
		},
	}
	return &http.Transport{
		Proxy:                 nil,
		DialContext:           d.DialContext,
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots},
		TLSHandshakeTimeout:   FetchTimeout,
		ResponseHeaderTimeout: FetchTimeout,
		DisableKeepAlives:     true,
	}
}

// rootsOf reads a PEM file of CA certificates.
func rootsOf(path string) (*x509.CertPool, error) {
	b, err := os.ReadFile(path) //nolint:gosec // the host names the file
	if err != nil {
		return nil, fmt.Errorf("jwks: the key-set CA file: %w", err)
	}
	p := x509.NewCertPool()
	if !p.AppendCertsFromPEM(b) {
		return nil, errors.New("jwks: the key-set CA file holds no certificate")
	}
	return p, nil
}

// readSecretFile reads a small file whose content is a token.
func readSecretFile(path string) (string, error) {
	b, err := os.ReadFile(path) //nolint:gosec // the host names the file
	if err != nil {
		return "", err
	}
	s := strings.TrimSpace(string(b))
	if s == "" {
		return "", errors.New("the bearer token file is empty")
	}
	return s, nil
}

// fetch reads the key set of an issuer: through its discovery document, or at the configured URL. It returns the usable keys by kid and
// the max-age of the key set's answer (0 when it says none).
func (s *source) fetch(ctx context.Context) (map[string][]key, time.Duration, error) {
	ctx, cancel := context.WithTimeout(ctx, FetchTimeout)
	defer cancel()
	var roots *x509.CertPool
	if s.cfg.CAFile != "" {
		var err error
		if roots, err = rootsOf(s.cfg.CAFile); err != nil {
			return nil, 0, err
		}
	}
	tr := transport(roots, s.cfg.AllowPrivate)
	defer tr.CloseIdleConnections()
	client := &http.Client{
		Transport: tr,
		Timeout:   FetchTimeout,
		// No redirect is followed: the answer of a redirect is not a 200 and is refused.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	var bearer string
	if s.cfg.BearerFile != "" {
		b, err := readSecretFile(s.cfg.BearerFile)
		if err != nil {
			return nil, 0, fmt.Errorf("the bearer token file: %w", err)
		}
		bearer = b
	}
	jwksURL := s.cfg.JWKSURI
	if jwksURL == "" {
		var doc struct {
			Issuer  string `json:"issuer"`
			JWKSURI string `json:"jwks_uri"`
		}
		body, _, err := s.get(ctx, client, strings.TrimSuffix(s.cfg.Name, "/")+"/.well-known/openid-configuration", bearer)
		if err != nil {
			return nil, 0, fmt.Errorf("the discovery document: %w", err)
		}
		if err := json.Unmarshal(body, &doc); err != nil {
			return nil, 0, errors.New("the discovery document is not JSON")
		}
		if doc.Issuer != s.cfg.Name {
			return nil, 0, errors.New("the discovery document names another issuer")
		}
		u, err := url.Parse(doc.JWKSURI)
		if err != nil || u.Scheme != "https" || u.Host == "" {
			return nil, 0, errors.New("the discovery document's jwks_uri is not an https URL")
		}
		jwksURL = doc.JWKSURI
	}
	body, maxAge, err := s.get(ctx, client, jwksURL, bearer)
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
func (s *source) get(ctx context.Context, c *http.Client, rawURL, bearer string) ([]byte, time.Duration, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, 0, err
	}
	if req.URL.Scheme != "https" || req.URL.User != nil {
		return nil, 0, errors.New("not an https URL")
	}
	req.Header.Set("Accept", "application/json")
	if bearer != "" && req.URL.Host == s.srcHost {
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
	return body, MaxAge(res.Header.Get("Cache-Control")), nil
}

// MaxAge reads max-age of a Cache-Control header; 0 when there is none, or when it is not a positive number of seconds of at most twice
// MaxMaxAge.
func MaxAge(cacheControl string) time.Duration {
	for _, d := range strings.Split(cacheControl, ",") {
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

// NextRefresh is when a key set is fetched again after a good fetch whose answer had the given max-age: at the max-age when it is within
// [MinMaxAge, MaxMaxAge], else RefreshEvery.
func NextRefresh(maxAge time.Duration) time.Duration {
	if maxAge >= MinMaxAge && maxAge <= MaxMaxAge {
		return maxAge
	}
	return RefreshEvery
}
