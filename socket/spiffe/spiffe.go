// Package spiffe verifies a SPIFFE workload certificate (an X.509-SVID, as csi-driver-spiffe issues it) presented by a client in the
// TLS handshake, against a trust bundle file (record 0027, Q8 B): the second authenticator of the network listener of
// github.com/truvity/atoom/socket, which hands it to the listener through socket.SPIFFEAuthenticator. It uses the standard library
// only, and fetches nothing.
//
// A client is accepted when it presented a certificate that is valid now, chains to the trust bundle (the certificates after the first
// one it sent are the intermediates) for client authentication, and then, read only once it verified, is not a CA and has exactly one
// URI name, a SPIFFE ID of the
// configured trust domain and cluster of the canonical workload name form
// spiffe://<trust-domain>/k8s/<cluster>/ns/<namespace>/sa/<sa> (record 0047), and of that form only: the form with no cluster,
// spiffe://<trust-domain>/ns/<namespace>/sa/<sa>, is "malformed". Every refusal is an [Error], a fixed word for the log: "missing" (no
// certificate), "malformed" (not one SPIFFE ID of that form), "signature" (it does not chain to the bundle, or is not for client
// authentication), "expired" (not valid now), "issuer" (another trust domain, or another cluster of this one).
//
// The bundle file is read at the start and again every 30 seconds; a read that fails keeps the bundle it had and is logged.
package spiffe

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

// Error is the refusal of a client certificate: a fixed word for the log.
type Error string

func (e Error) Error() string { return string(e) }

// The refusals.
const (
	ErrMissing   Error = "missing"
	ErrMalformed Error = "malformed"
	ErrSignature Error = "signature"
	ErrExpired   Error = "expired"
	ErrIssuer    Error = "issuer"
)

// reloadEvery is how often the bundle file is read again: 30 seconds. A variable for the tests.
var reloadEvery = 30 * time.Second

// Options configure a Verifier.
type Options struct {
	// TrustDomain is the trust domain whose workloads are accepted, such as "cluster.example". Required.
	TrustDomain string
	// Cluster is the name of the cluster whose workloads are accepted, such as "prod-1": the <cluster> element of the ID's path. A peer
	// that names another cluster is refused as "issuer", as one of another trust domain is. Required: an empty name is an error at New,
	// not a pass. A host that serves workloads of several clusters makes one Verifier for each.
	Cluster string
	// BundleFile is the PEM file of the trust domain's CA certificates (the ca.crt that csi-driver-spiffe writes beside the workload's
	// certificate, or a bundle a host distributes). Required.
	BundleFile string
	// Now is the clock the certificates are checked at; nil means time.Now.
	Now func() time.Time
	// Logger receives the failures to read the bundle again; nil means slog.Default().
	Logger *slog.Logger
}

// ID is what a verified certificate says.
type ID struct {
	URI            string // spiffe://<trust-domain>/k8s/<cluster>/ns/<namespace>/sa/<sa>
	TrustDomain    string
	Cluster        string
	Namespace      string
	ServiceAccount string
	Expiry         time.Time
}

// Verifier verifies client certificates of one trust domain and one cluster. It is safe for use from several goroutines.
type Verifier struct {
	o Options

	mu     sync.RWMutex
	bundle *x509.CertPool
}

// New reads the bundle and reads it again every 30 seconds until ctx ends.
func New(ctx context.Context, o Options) (*Verifier, error) {
	switch {
	case o.TrustDomain == "" || strings.ContainsAny(o.TrustDomain, "/:@") || strings.ToLower(o.TrustDomain) != o.TrustDomain:
		return nil, errors.New("spiffe: a trust domain is required, a lower-case name with no scheme or path")
	case !segment(o.Cluster):
		return nil, errors.New("spiffe: a cluster name is required, one path segment of letters, digits, '.', '-' and '_'")
	case o.BundleFile == "":
		return nil, errors.New("spiffe: a trust bundle file is required")
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	v := &Verifier{o: o}
	if err := v.load(); err != nil {
		return nil, err
	}
	go v.reload(ctx, reloadEvery)
	return v, nil
}

func (v *Verifier) load() error {
	b, err := os.ReadFile(v.o.BundleFile)
	if err != nil {
		return fmt.Errorf("spiffe: the trust bundle: %w", err)
	}
	p := x509.NewCertPool()
	if !p.AppendCertsFromPEM(b) {
		return errors.New("spiffe: the trust bundle holds no certificate")
	}
	v.mu.Lock()
	v.bundle = p
	v.mu.Unlock()
	return nil
}

func (v *Verifier) reload(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if err := v.load(); err != nil {
			v.o.Logger.Warn("spiffe: the trust bundle was not read again; the old one is kept", "error", err)
		}
	}
}

// Verify checks the certificate the client presented in the handshake.
func (v *Verifier) Verify(state *tls.ConnectionState) (ID, error) {
	if state == nil || len(state.PeerCertificates) == 0 {
		return ID{}, ErrMissing
	}
	leaf := state.PeerCertificates[0]
	now := v.o.Now()
	if now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
		return ID{}, ErrExpired
	}
	inter := x509.NewCertPool()
	for _, c := range state.PeerCertificates[1:] {
		inter.AddCert(c)
	}
	v.mu.RLock()
	roots := v.bundle
	v.mu.RUnlock()
	_, err := leaf.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: inter,
		CurrentTime:   now,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	})
	if err != nil {
		var invalid x509.CertificateInvalidError
		if errors.As(err, &invalid) && invalid.Reason == x509.Expired {
			return ID{}, ErrExpired
		}
		return ID{}, ErrSignature
	}
	id, err := v.idOf(leaf)
	if err != nil {
		return ID{}, err
	}
	id.Expiry = leaf.NotAfter
	return id, nil
}

// idOf reads the one SPIFFE ID of a leaf certificate.
func (v *Verifier) idOf(leaf *x509.Certificate) (ID, error) {
	if leaf.IsCA || len(leaf.URIs) != 1 {
		return ID{}, ErrMalformed
	}
	u := leaf.URIs[0]
	if u.Scheme != "spiffe" || u.Host == "" || u.User != nil || u.Port() != "" || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" {
		return ID{}, ErrMalformed
	}
	if u.Host != v.o.TrustDomain {
		return ID{}, ErrIssuer
	}
	parts := strings.Split(u.EscapedPath(), "/")
	// "", "k8s", <cluster>, "ns", <namespace>, "sa", <sa>
	if len(parts) != 7 || parts[0] != "" || parts[1] != "k8s" || parts[3] != "ns" || parts[5] != "sa" ||
		!segment(parts[2]) || !segment(parts[4]) || !segment(parts[6]) {
		return ID{}, ErrMalformed
	}
	if parts[2] != v.o.Cluster {
		return ID{}, ErrIssuer
	}
	return ID{
		URI:            (&url.URL{Scheme: "spiffe", Host: u.Host, Path: u.Path}).String(),
		TrustDomain:    u.Host,
		Cluster:        parts[2],
		Namespace:      parts[4],
		ServiceAccount: parts[6],
	}, nil
}

// segment reports whether s is a path segment of a SPIFFE ID as a Kubernetes name may be: letters, digits, ".", "-" and "_", not "."
// or "..".
func segment(s string) bool {
	if s == "" || s == "." || s == ".." {
		return false
	}
	for _, r := range s {
		ok := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '-' || r == '_'
		if !ok {
			return false
		}
	}
	return true
}
