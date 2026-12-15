package socket_test

import (
	"context"
	"flag"
	"io"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"connectrpc.com/connect"

	"github.com/truvity/atoom/socket"
	"github.com/truvity/atoom/socket/sockettest"
	"github.com/truvity/atoom/socket/spiffe"
)

// The network listener with the SPIFFE authenticator (record 0027, Q8 B): the client presents a workload certificate, the server
// verifies it against the trust bundle and reads the Workload from its URI name.

const (
	trustDomain = "cluster.example"
	cluster     = "prod-1"
	baseID      = "spiffe://" + trustDomain + "/k8s/" + cluster
)

type spiffeNet struct {
	network
	td *sockettest.CA
}

func serveSPIFFE(t *testing.T, allow socket.Allow) spiffeNet {
	t.Helper()
	td := sockettest.NewCA(t, "trust domain CA")
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	v, err := spiffe.New(ctx, spiffe.Options{TrustDomain: trustDomain, Cluster: cluster, BundleFile: td.File()})
	if err != nil {
		t.Fatal(err)
	}
	return spiffeNet{network: serveTLS(t, socket.TLSConfig{Authenticator: socket.SPIFFEAuthenticator(v), Allow: allow}), td: td}
}

// clientFiles issues a client certificate of the trust domain CA for the SPIFFE ID and writes it to a fresh directory.
func clientFiles(t *testing.T, ca *sockettest.CA, uri string) (certFile, keyFile string) {
	t.Helper()
	dir := t.TempDir()
	certFile, keyFile = filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	ca.Issue(t, sockettest.Leaf{URIs: []string{uri}, Client: true}).Write(t, certFile, keyFile)
	return certFile, keyFile
}

func (n spiffeNet) dialCert(t *testing.T, certFile, keyFile string) *http.Client {
	t.Helper()
	hc, err := socket.DialTLS(socket.DialConfig{Address: n.addr, CAFile: n.ca.File(), CertFile: certFile, KeyFile: keyFile})
	if err != nil {
		t.Fatal(err)
	}
	return hc
}

func (n spiffeNet) dialID(t *testing.T, ca *sockettest.CA, uri string) *http.Client {
	t.Helper()
	cert, key := clientFiles(t, ca, uri)
	return n.dialCert(t, cert, key)
}

func TestAWorkloadCertificateReachesTheHandlerAsItsWorkload(t *testing.T) {
	n := serveSPIFFE(t, socket.Allow{})
	got, err := askWith(n.dialID(t, n.td, baseID+"/ns/ns1/sa/writer"))
	if err != nil {
		t.Fatal(err)
	}
	if got.GetReason() != "sa:ns1/writer" || got.GetFieldPath() != "workload" {
		t.Fatalf("the handler saw %q %q", got.GetReason(), got.GetFieldPath())
	}
}

func TestAClientWithoutAGoodCertificateIsRefusedBeforeTheHandlerInEveryShape(t *testing.T) {
	n := serveSPIFFE(t, socket.Allow{})
	other := sockettest.NewCA(t, "another CA")
	rows := []struct {
		what   string
		client *http.Client
		detail string
	}{
		{"no certificate (a token only)", n.dial(t, "ns1/writer"), "missing"},
		{"a certificate of another CA", n.dialID(t, other, baseID+"/ns/ns1/sa/writer"), "signature"},
		{"another trust domain", n.dialID(t, n.td, "spiffe://other.example/k8s/"+cluster+"/ns/ns1/sa/writer"), "issuer"},
		{"another cluster", n.dialID(t, n.td, "spiffe://"+trustDomain+"/k8s/prod-2/ns/ns1/sa/writer"), "issuer"},
		{"the form with no cluster", n.dialID(t, n.td, "spiffe://"+trustDomain+"/ns/ns1/sa/writer"), "malformed"},
		{"not a workload's ID", n.dialID(t, n.td, "spiffe://"+trustDomain+"/node/n1"), "malformed"},
	}
	heard := 0
	for _, r := range rows {
		for shape, err := range shapes(r.client) {
			wantRefusal(t, r.what+", "+shape, err, connect.CodeUnauthenticated, socket.ReasonToken)
		}
		h := n.refusals()[heard:]
		heard += len(h)
		if len(h) != 3 || h[0].Detail != r.detail || h[0].Known {
			t.Fatalf("%s: the observer heard %+v; want the detail %q", r.what, h, r.detail)
		}
	}
	if n.calls.Load() != 0 {
		t.Fatal("a refused call reached the handler")
	}
}

func TestTheHostsRuleDecidesOnTheCertificatesWorkload(t *testing.T) {
	n := serveSPIFFE(t, socket.AllowCaller(func(c socket.Caller, _ string) string {
		if c.Workload.String() == "sa:ns1/writer" && c.Workload.Issuer == "spiffe://"+trustDomain && c.Workload.Cluster == cluster {
			return ""
		}
		return "role"
	}))
	if _, err := askWith(n.dialID(t, n.td, baseID+"/ns/ns1/sa/writer")); err != nil {
		t.Fatal(err)
	}
	_, err := askWith(n.dialID(t, n.td, baseID+"/ns/ns1/sa/reader"))
	wantRefusal(t, "another account", err, connect.CodePermissionDenied, "role")
}

func TestARotatedClientCertificateIsPresentedAtTheNextConnection(t *testing.T) {
	t.Cleanup(socket.SetReloadEvery(50 * time.Millisecond))
	n := serveSPIFFE(t, socket.Allow{})
	cert, key := clientFiles(t, n.td, baseID+"/ns/ns1/sa/first")
	hc := n.dialCert(t, cert, key)
	if got, err := askWith(hc); err != nil || got.GetReason() != "sa:ns1/first" {
		t.Fatalf("first: %v %v", got, err)
	}
	n.td.Issue(t, sockettest.Leaf{URIs: []string{baseID + "/ns/ns1/sa/second"}, Client: true}).Write(t, cert, key)
	time.Sleep(100 * time.Millisecond)
	hc.CloseIdleConnections()
	if got, err := askWith(hc); err != nil || got.GetReason() != "sa:ns1/second" {
		t.Fatalf("after the rotation: %v %v", got, err)
	}
}

func TestDialTLSTakesACertificatePairTogether(t *testing.T) {
	ca := sockettest.NewCA(t, "ca")
	cert, key := clientFiles(t, ca, baseID+"/ns/a/sa/b")
	for what, cfg := range map[string]socket.DialConfig{
		"a certificate without its key": {Address: "seal.example:8443", CAFile: ca.File(), CertFile: cert},
		"a key without its certificate": {Address: "seal.example:8443", CAFile: ca.File(), KeyFile: key},
		"a pair that does not match":    {Address: "seal.example:8443", CAFile: ca.File(), CertFile: cert, KeyFile: ca.File()},
	} {
		if _, err := socket.DialTLS(cfg); err == nil {
			t.Errorf("%s: taken", what)
		}
	}
	if _, err := socket.DialTLS(socket.DialConfig{Address: "seal.example:8443", CAFile: ca.File(), CertFile: cert, KeyFile: key}); err != nil {
		t.Fatalf("a certificate and no token: %v", err)
	}
}

func TestTheFlagsSelectTokensOrSPIFFE(t *testing.T) {
	ca := sockettest.NewCA(t, "ca")
	cert, key := ca.ServerFiles(t, "127.0.0.1")
	parse := func(args ...string) (socket.TLSConfig, error) {
		var f socket.TLSFlags
		fs := flag.NewFlagSet("t", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		f.Register(fs)
		if err := fs.Parse(args); err != nil {
			return socket.TLSConfig{}, err
		}
		ctx, cancel := context.WithCancel(context.Background())
		t.Cleanup(cancel)
		return f.Config(ctx)
	}
	base := []string{"--listen", "127.0.0.1:0", "--tls-cert", cert, "--tls-key", key}
	cfg, err := parse(append(base, "--spiffe-trust-domain", trustDomain, "--spiffe-cluster", cluster, "--spiffe-bundle", ca.File())...)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Ready() {
		t.Fatal("a SPIFFE authenticator with its bundle is not ready")
	}
	for what, args := range map[string][]string{
		"both kinds":                   append(base, "--spiffe-trust-domain", trustDomain, "--spiffe-cluster", cluster, "--spiffe-bundle", ca.File(), "--token-issuer", "https://issuer.example"),
		"a token flag with SPIFFE":     append(base, "--spiffe-trust-domain", trustDomain, "--spiffe-cluster", cluster, "--spiffe-bundle", ca.File(), "--token-max-lifetime", "1h"),
		"a trust domain and no bundle": append(base, "--spiffe-trust-domain", trustDomain, "--spiffe-cluster", cluster),
		"a bundle and no trust domain": append(base, "--spiffe-cluster", cluster, "--spiffe-bundle", ca.File()),
		"no cluster":                   append(base, "--spiffe-trust-domain", trustDomain, "--spiffe-bundle", ca.File()),
		"neither":                      base,
	} {
		if _, err := parse(args...); err == nil {
			t.Errorf("%s: taken", what)
		}
	}
}
