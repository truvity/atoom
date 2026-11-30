package socket

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

// DialConfig is the configuration of a client of the network listener ([DialTLS]).
type DialConfig struct {
	// Address is the TCP address dialled, host:port: what the network reaches, such as a Service name inside the cluster
	// ("seal.example.svc:8443").
	Address string
	// ServerName is the name the server's certificate must carry, when it is not the host of Address: a certificate is verified against
	// this name and no other, so a certificate valid only for the dialled host is refused when ServerName is set. Empty means the
	// host of Address (an IP address is then checked against the certificate's IP addresses).
	ServerName string
	// CAFile is the PEM file of the certificates that sign the server's certificate. It is read at the start and again every 30
	// seconds, so that a rotation of the CA needs no restart; a read that fails keeps the old set and is logged. There is no switch
	// that skips the verification.
	CAFile string
	// TokenFile is the file of the token sent as "Authorization: Bearer" (a projected ServiceAccount token, which the kubelet replaces
	// atomically). It is read at each call; a file that is missing or empty fails the call on the client, before anything is sent.
	TokenFile string
}

// DialTLS returns an http.Client of a server on the network listener ([ServeTLS]): TLS 1.3 only, the server's certificate verified
// against cfg.CAFile and the server name, HTTP/2 (or HTTP/1.1 when the server offers only that), and the token of cfg.TokenFile on
// every request. Every request goes to cfg.Address whatever the host of its URL, and only an https URL is sent, so that a token never
// travels in clear: a generated client takes it with a base URL such as "https://seal".
func DialTLS(cfg DialConfig) (*http.Client, error) {
	host, _, err := net.SplitHostPort(cfg.Address)
	switch {
	case err != nil:
		return nil, fmt.Errorf("socket: DialTLS: the address %q is not host:port", cfg.Address)
	case cfg.CAFile == "":
		return nil, errors.New("socket: DialTLS needs a CA file")
	case cfg.TokenFile == "":
		return nil, errors.New("socket: DialTLS needs a token file")
	}
	name := cfg.ServerName
	if name == "" {
		name = host
	}
	roots := &caReloader{file: cfg.CAFile}
	if err := roots.load(); err != nil {
		return nil, fmt.Errorf("socket: DialTLS: the CA file: %w", err)
	}
	dial := func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		raw, err := d.DialContext(ctx, "tcp", cfg.Address)
		if err != nil {
			return nil, err
		}
		c := tls.Client(raw, &tls.Config{
			MinVersion: tls.VersionTLS13,
			RootCAs:    roots.pool(),
			ServerName: name,
			NextProtos: []string{"h2", "http/1.1"},
		})
		if err := c.HandshakeContext(ctx); err != nil {
			_ = raw.Close()
			return nil, err
		}
		return c, nil
	}
	var protocols http.Protocols
	protocols.SetHTTP1(true)
	protocols.SetHTTP2(true)
	tr := &http.Transport{
		DialTLSContext:    dial,
		Protocols:         &protocols,
		ForceAttemptHTTP2: true,
	}
	return &http.Client{Transport: tokenTransport{file: cfg.TokenFile, next: tr}}, nil
}

// tokenTransport reads the token file at each request and sends it as a bearer token, over https only.
type tokenTransport struct {
	file string
	next http.RoundTripper
}

func (t tokenTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	fail := func(err error) (*http.Response, error) {
		if r.Body != nil {
			_ = r.Body.Close()
		}
		return nil, err
	}
	if r.URL.Scheme != "https" {
		return fail(fmt.Errorf("socket: a client of DialTLS sends https URLs only, not %q", r.URL.Scheme))
	}
	raw, err := os.ReadFile(t.file)
	if err != nil {
		return fail(fmt.Errorf("socket: the token file: %w", err))
	}
	token := strings.TrimSpace(string(raw))
	if token == "" {
		return fail(errors.New("socket: the token file is empty"))
	}
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+token)
	return t.next.RoundTrip(r)
}

// caReloader holds the client's CA certificates and reads their file again every reloadEvery, at the next dial.
type caReloader struct {
	file string

	mu   sync.Mutex
	cur  *x509.CertPool
	read time.Time
}

func (c *caReloader) load() error {
	raw, err := os.ReadFile(c.file)
	if err != nil {
		return err
	}
	p := x509.NewCertPool()
	if !p.AppendCertsFromPEM(raw) {
		return errors.New("no certificate in the file")
	}
	c.mu.Lock()
	c.cur, c.read = p, time.Now()
	c.mu.Unlock()
	return nil
}

func (c *caReloader) pool() *x509.CertPool {
	c.mu.Lock()
	stale := time.Since(c.read) >= reloadEvery
	if stale {
		c.read = time.Now() // one reader per interval
	}
	c.mu.Unlock()
	if stale {
		if err := c.load(); err != nil {
			slog.Warn("CA file not reloaded; the old certificates are kept", "error", err)
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.cur
}
