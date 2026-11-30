package postgres_test

// The client certificate reaches the handshake. pgx 5.13.0 keeps a certificate that a connection string names by file outside TLSConfig,
// so a caller that replaces TLSConfig drops it with no error; the driver pins pgx below 5.13.0 and builds its own TLSConfig with the
// certificate in it. These tests need no PostgreSQL: a listener that speaks the start of PostgreSQL's TLS negotiation (the SSLRequest and
// its answer 'S') and then TLS, and records the certificate the client presented.

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/truvity/atoom/store/postgres"
)

// pki is a TEST ONLY certificate authority with a server certificate for 127.0.0.1, written to files.
type pki struct {
	dir    string
	ca     *x509.Certificate
	caKey  *ecdsa.PrivateKey
	caFile string
	server tls.Certificate
}

func newPKI(t *testing.T) *pki {
	t.Helper()
	p := &pki{dir: t.TempDir()}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test only ca"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	p.ca, _ = x509.ParseCertificate(der)
	p.caKey = key
	p.caFile = filepath.Join(p.dir, "ca.crt")
	writePEM(t, p.caFile, "CERTIFICATE", der)
	certFile, keyFile := p.issue(t, "server", 2, func(c *x509.Certificate) {
		c.IPAddresses = []net.IP{net.IPv4(127, 0, 0, 1)}
		c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	})
	p.server, err = tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// issue writes a certificate and its key, signed by the CA, as name.crt and name.key.
func (p *pki) issue(t *testing.T, name string, serial int64, shape func(*x509.Certificate)) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature,
	}
	shape(tmpl)
	der, err := x509.CreateCertificate(rand.Reader, tmpl, p.ca, &key.PublicKey, p.caKey)
	if err != nil {
		t.Fatal(err)
	}
	kder, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certFile, keyFile := filepath.Join(p.dir, name+".crt"), filepath.Join(p.dir, name+".key")
	writePEM(t, certFile, "CERTIFICATE", der)
	writePEM(t, keyFile, "PRIVATE KEY", kder)
	return certFile, keyFile
}

func (p *pki) client(t *testing.T, serial int64) (string, string) {
	t.Helper()
	return p.issue(t, "client", serial, func(c *x509.Certificate) {
		c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	})
}

func writePEM(t *testing.T, file, typ string, der []byte) {
	t.Helper()
	if err := os.WriteFile(file, pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
}

// tlsServer accepts connections, answers PostgreSQL's SSLRequest, makes the TLS handshake with a client certificate asked for, and sends
// the serial of each certificate it received (0 for none) on the channel. A client that does not ask for TLS is counted as -1.
func tlsServer(t *testing.T, p *pki) (port uint16, seen chan int64) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	seen = make(chan int64, 16)
	cfg := &tls.Config{Certificates: []tls.Certificate{p.server}, ClientAuth: tls.RequestClientCert, MinVersion: tls.VersionTLS12}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				_ = c.SetDeadline(time.Now().Add(10 * time.Second))
				var hdr [8]byte
				if _, err := io.ReadFull(c, hdr[:]); err != nil {
					return
				}
				if binary.BigEndian.Uint32(hdr[4:]) != 80877103 { // SSLRequest
					seen <- -1
					return
				}
				if _, err := c.Write([]byte{'S'}); err != nil {
					return
				}
				tc := tls.Server(c, cfg)
				if err := tc.Handshake(); err != nil {
					return
				}
				var serial int64
				if pc := tc.ConnectionState().PeerCertificates; len(pc) > 0 {
					serial = pc[0].SerialNumber.Int64()
				}
				seen <- serial
			}(c)
		}
	}()
	return uint16(ln.Addr().(*net.TCPAddr).Port), seen //nolint:gosec // a port
}

// connectOnce makes the pool of the settings and tries one connection; the fake server ends it after the handshake, so it fails, and
// what matters is what the server saw.
func connectOnce(t *testing.T, s postgres.Settings) {
	t.Helper()
	cfg, err := s.PoolConfig()
	if err != nil {
		t.Fatal(err)
	}
	pool, err := pgxpool.NewWithConfig(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = pool.Ping(ctx)
}

func next(t *testing.T, seen chan int64) int64 {
	t.Helper()
	select {
	case s := <-seen:
		return s
	case <-time.After(10 * time.Second):
		t.Fatal("the server saw no connection")
		return 0
	}
}

func TestTheExplicitClientCertificateReachesTheHandshake(t *testing.T) {
	p := newPKI(t)
	port, seen := tlsServer(t, p)
	cert, key := p.client(t, 41)
	connectOnce(t, postgres.Settings{
		DSN: "user=atoom dbname=atoom", Host: "127.0.0.1", Port: port, TLSCA: p.caFile, TLSCert: cert, TLSKey: key,
	})
	if got := next(t, seen); got != 41 {
		t.Fatalf("the server saw the client certificate %d, want 41", got)
	}
}

func TestTheCertificateOfTheConnectionStringReachesTheHandshake(t *testing.T) {
	p := newPKI(t)
	port, seen := tlsServer(t, p)
	cert, key := p.client(t, 42)
	dsn := fmt.Sprintf("host=127.0.0.1 port=%d user=atoom dbname=atoom sslmode=verify-full sslrootcert=%s sslcert=%s sslkey=%s", port, p.caFile, cert, key)
	connectOnce(t, postgres.Settings{DSN: dsn})
	if got := next(t, seen); got != 42 {
		t.Fatalf("the server saw the client certificate %d, want 42", got)
	}
}

// The trap of pgx 5.13.0: the connection string names the certificate and the host replaces the TLS configuration (here with the same
// CA). The driver's configuration carries the certificate, so it is not dropped.
func TestReplacingTheTLSConfigurationKeepsTheCertificate(t *testing.T) {
	p := newPKI(t)
	port, seen := tlsServer(t, p)
	cert, key := p.client(t, 43)
	dsn := fmt.Sprintf("host=127.0.0.1 port=%d user=atoom dbname=atoom sslmode=verify-full sslrootcert=%s sslcert=%s sslkey=%s", port, p.caFile, cert, key)
	connectOnce(t, postgres.Settings{DSN: dsn, TLSCA: p.caFile, TLSCert: cert, TLSKey: key})
	if got := next(t, seen); got != 43 {
		t.Fatalf("the server saw the client certificate %d, want 43", got)
	}
}

func TestARotatedCertificateIsReadAtTheNextConnection(t *testing.T) {
	p := newPKI(t)
	port, seen := tlsServer(t, p)
	cert, key := p.client(t, 44)
	s := postgres.Settings{DSN: "user=atoom dbname=atoom", Host: "127.0.0.1", Port: port, TLSCA: p.caFile, TLSCert: cert, TLSKey: key}
	cfg, err := s.PoolConfig()
	if err != nil {
		t.Fatal(err)
	}
	pool, err := pgxpool.NewWithConfig(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	ping := func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = pool.Ping(ctx)
	}
	ping()
	if got := next(t, seen); got != 44 {
		t.Fatalf("first: the server saw %d, want 44", got)
	}
	p.client(t, 45) // the same files, a new certificate
	ping()
	if got := next(t, seen); got != 45 {
		t.Fatalf("after the rotation: the server saw %d, want 45", got)
	}
}

// With a CA named, the driver never falls back to a connection in the clear, whatever sslmode the connection string says.
func TestACertificateAuthorityLeavesNoPlainFallback(t *testing.T) {
	p := newPKI(t)
	port, seen := tlsServer(t, p)
	dsn := fmt.Sprintf("host=127.0.0.1 port=%d user=atoom dbname=atoom sslmode=prefer", port)
	cfg, err := postgres.Settings{DSN: dsn, TLSCA: p.caFile}.PoolConfig()
	if err != nil {
		t.Fatal(err)
	}
	cc := cfg.ConnConfig
	if cc.TLSConfig == nil || cc.TLSConfig.InsecureSkipVerify || cc.TLSConfig.ServerName != "127.0.0.1" {
		t.Fatalf("the TLS configuration does not verify the server: %+v", cc.TLSConfig)
	}
	for _, fb := range cc.Fallbacks {
		if fb.TLSConfig == nil {
			t.Fatal("a fallback in the clear is left")
		}
	}
	connectOnce(t, postgres.Settings{DSN: dsn, TLSCA: p.caFile})
	if got := next(t, seen); got != 0 {
		t.Fatalf("the server saw %d, want a TLS connection with no client certificate", got)
	}
}

func TestTLSSettingsThatCannotWorkAreRefused(t *testing.T) {
	p := newPKI(t)
	cert, key := p.client(t, 46)
	for name, s := range map[string]postgres.Settings{
		"a certificate with no CA":  {TLSCert: cert, TLSKey: key},
		"a certificate with no key": {TLSCA: p.caFile, TLSCert: cert},
		"a CA that is not PEM":      {TLSCA: key + ".missing"},
		"a key that does not match": {TLSCA: p.caFile, TLSCert: cert, TLSKey: p.caFile},
	} {
		if _, err := s.PoolConfig(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// The connection string's text never reaches an error: it may hold a password.
	_, err := postgres.Settings{DSN: "host=x password=s3cret port=notaport"}.PoolConfig()
	if err == nil || strings.Contains(err.Error(), "s3cret") {
		t.Fatalf("a bad connection string: %v", err)
	}
}

func TestEverySessionCommitsSynchronously(t *testing.T) {
	cfg, err := postgres.Settings{DSN: "host=127.0.0.1 user=atoom"}.PoolConfig()
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.ConnConfig.RuntimeParams["synchronous_commit"]; got != "on" {
		t.Fatalf("synchronous_commit = %q, want on", got)
	}
}
