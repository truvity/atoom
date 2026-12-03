package socket_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"

	"github.com/truvity/atoom/common/call"
	commonv1alpha1 "github.com/truvity/atoom/common/gen/atoom/common/v1alpha1"
	"github.com/truvity/atoom/common/refusal"
	"github.com/truvity/atoom/socket"
	"github.com/truvity/atoom/socket/sockettest"
)

// The network listener (record 0027) with a fake authenticator: the token is "<namespace>/<name>", "keys" is an authenticator with no
// keys, and anything else is refused with the detail "signature". The token checks of a real verifier are socket/satoken's.

type fakeAuth struct{}

func (fakeAuth) Authenticate(_ context.Context, h http.Header, st *tls.ConnectionState) (socket.Workload, error) {
	if st == nil || st.Version != tls.VersionTLS13 {
		return socket.Workload{}, errors.New("tls")
	}
	v := h.Get("Authorization")
	if v == "" {
		return socket.Workload{}, errors.New("missing")
	}
	tok, ok := strings.CutPrefix(v, "Bearer ")
	if !ok {
		return socket.Workload{}, errors.New("malformed")
	}
	if tok == socket.DetailKeys {
		return socket.Workload{}, errors.New(socket.DetailKeys)
	}
	ns, name, ok := strings.Cut(tok, "/")
	if !ok || ns == "" || name == "" {
		return socket.Workload{}, errors.New("signature")
	}
	return socket.Workload{Issuer: "https://issuer.example", Namespace: ns, ServiceAccount: name, Pod: "p", PodUID: "u"}, nil
}

// admitAll is the host's rule that admits every verified caller.
func admitAll(socket.Caller, string) string { return "" }

type network struct {
	addr     string
	ca       *sockettest.CA
	certFile string
	keyFile  string
	calls    *atomic.Int32
	mu       *sync.Mutex
	heard    *[]socket.Refused
}

func (n network) refusals() []socket.Refused {
	n.mu.Lock()
	defer n.mu.Unlock()
	return append([]socket.Refused(nil), (*n.heard)...)
}

// freeAddr is a loopback address with a port nobody listens on, as far as one can tell.
func freeAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

// serveTLS serves the test service on the network listener with a certificate for 127.0.0.1 and localhost. The handler answers the
// caller it saw: Reason is its name, FieldPath its kind, and "peer" when PeerFromContext said anything.
func serveTLS(t *testing.T, cfg socket.TLSConfig) network {
	t.Helper()
	ca := sockettest.NewCA(t, "atoom test CA")
	n := network{ca: ca, calls: new(atomic.Int32), mu: new(sync.Mutex), heard: new([]socket.Refused)}
	if cfg.CertFile == "" {
		n.certFile, n.keyFile = ca.ServerFiles(t, "127.0.0.1", "localhost")
		cfg.CertFile, cfg.KeyFile = n.certFile, n.keyFile
	}
	if cfg.Authenticator == nil {
		cfg.Authenticator = fakeAuth{}
	}
	if reflect.ValueOf(cfg.Allow).IsZero() {
		cfg.Allow = socket.AllowCaller(admitAll)
	}
	observe := cfg.OnRefused
	cfg.OnRefused = func(f socket.Refused) {
		n.mu.Lock()
		*n.heard = append(*n.heard, f)
		n.mu.Unlock()
		if observe != nil {
			observe(f)
		}
	}
	cfg.Listen = freeAddr(t)
	n.addr = cfg.Listen
	h := connect.NewUnaryHandler(procedure, func(ctx context.Context, _ *connect.Request[commonv1alpha1.Refusal]) (*connect.Response[commonv1alpha1.Refusal], error) {
		n.calls.Add(1)
		out := &commonv1alpha1.Refusal{Reason: "none"}
		if c, ok := socket.CallerFromContext(ctx); ok {
			out.Reason = c.Workload.String()
			out.FieldPath = c.Kind.String()
			if c.Remote == "" {
				out.FieldPath += " no-remote"
			}
		}
		if _, ok := socket.PeerFromContext(ctx); ok {
			out.FieldPath += " peer"
		}
		return connect.NewResponse(out), nil
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- socket.ServeTLS(ctx, cfg, procedure, h) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("serve: %v", err)
		}
	})
	deadline := time.Now().Add(5 * time.Second)
	for {
		if c, err := net.Dial("tcp", n.addr); err == nil {
			_ = c.Close()
			return n
		}
		select {
		case err := <-done:
			t.Fatalf("the server ended before it served: %v", err)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatal("no listener in 5 seconds")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// tokenFile writes a token file in a fresh directory.
func tokenFile(t *testing.T, token string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "token")
	sockettest.WriteFile(t, p, []byte(token+"\n"))
	return p
}

func (n network) dial(t *testing.T, token string) *http.Client {
	t.Helper()
	hc, err := socket.DialTLS(socket.DialConfig{Address: n.addr, CAFile: n.ca.File(), TokenFile: tokenFile(t, token)})
	if err != nil {
		t.Fatal(err)
	}
	return hc
}

func askWith(hc *http.Client, opts ...connect.ClientOption) (*commonv1alpha1.Refusal, error) {
	c := connect.NewClient[commonv1alpha1.Refusal, commonv1alpha1.Refusal](hc, "https://seal.example"+procedure, opts...)
	res, err := c.CallUnary(context.Background(), connect.NewRequest(&commonv1alpha1.Refusal{}))
	if err != nil {
		return nil, err
	}
	return res.Msg, nil
}

// shapes calls in the three shapes of the protocols: Connect unary, Connect stream and gRPC.
func shapes(hc *http.Client) map[string]error {
	out := map[string]error{}
	_, out["connect unary"] = askWith(hc)
	_, out["grpc"] = askWith(hc, connect.WithGRPC())
	c := connect.NewClient[commonv1alpha1.Refusal, commonv1alpha1.Refusal](hc, "https://seal.example"+procedure)
	s := c.CallClientStream(context.Background())
	_ = s.Send(&commonv1alpha1.Refusal{Reason: "a message"})
	_, out["connect stream"] = s.CloseAndReceive()
	return out
}

func wantRefusal(t *testing.T, what string, err error, code connect.Code, reason string) {
	t.Helper()
	if connect.CodeOf(err) != code {
		t.Fatalf("%s: code %v; want %v (%v)", what, connect.CodeOf(err), code, err)
	}
	// Every shape carries the Refusal as an error detail, the gRPC shape too (in grpc-status-details-bin, #117): the reason is read
	// from the detail, never from the message.
	got, ok := refusal.Reason(err)
	if !ok {
		t.Fatalf("%s: the refusal carries no Refusal detail (%v)", what, err)
	}
	if got != reason {
		t.Fatalf("%s: reason %q; want %q (%v)", what, got, reason, err)
	}
}

func TestAVerifiedCallerReachesTheHandlerWithItsCallerAndNoPeer(t *testing.T) {
	n := serveTLS(t, socket.TLSConfig{})
	hc := n.dial(t, "ns1/writer")
	for _, opt := range [][]connect.ClientOption{nil, {connect.WithGRPC()}, {connect.WithGRPCWeb()}} {
		got, err := askWith(hc, opt...)
		if err != nil {
			t.Fatal(err)
		}
		if got.GetReason() != "sa:ns1/writer" || got.GetFieldPath() != "workload" {
			t.Fatalf("the handler saw %q %q; want sa:ns1/writer, a workload with a remote address and no peer", got.GetReason(), got.GetFieldPath())
		}
	}
	if len(n.refusals()) != 0 {
		t.Fatalf("refusals heard: %+v", n.refusals())
	}
}

func TestTheConnectionIsHTTP2OverTLS13(t *testing.T) {
	n := serveTLS(t, socket.TLSConfig{})
	hc := n.dial(t, "ns/a")
	req, _ := http.NewRequest(http.MethodPost, "https://seal.example"+procedure, strings.NewReader("{}"))
	req.Header.Set("Content-Type", "application/json")
	res, err := hc.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	if res.ProtoMajor != 2 || res.TLS == nil || res.TLS.Version != tls.VersionTLS13 {
		t.Fatalf("proto %s, tls %+v; want HTTP/2 over TLS 1.3", res.Proto, res.TLS)
	}
}

func TestAnUnverifiedCallerIsUnauthenticatedInEveryShapeBeforeTheHandler(t *testing.T) {
	n := serveTLS(t, socket.TLSConfig{})
	for what, err := range shapes(n.dial(t, "not-a-token")) {
		wantRefusal(t, what, err, connect.CodeUnauthenticated, socket.ReasonToken)
	}
	if n.calls.Load() != 0 {
		t.Fatal("a refused call reached the handler")
	}
	heard := n.refusals()
	if len(heard) != 3 {
		t.Fatalf("the observer heard %d refusals; want 3: %+v", len(heard), heard)
	}
	for _, f := range heard {
		if f.Reason != socket.ReasonToken || f.Detail != "signature" || f.Known || f.Caller.Kind != socket.CallerWorkload ||
			f.Caller.Remote == "" || f.Caller.Workload != (socket.Workload{}) || f.Procedure != procedure {
			t.Fatalf("the observer heard %+v", f)
		}
	}
}

func TestABodyThatIsNoMessageIsStillRefusedAndNotRead(t *testing.T) {
	n := serveTLS(t, socket.TLSConfig{})
	req, _ := http.NewRequest(http.MethodPost, "https://seal.example"+procedure, strings.NewReader("\xff\xff not a message"))
	req.Header.Set("Content-Type", "application/proto")
	req.Header.Set("Connect-Protocol-Version", "1")
	res, err := n.dial(t, "bad").Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status %d; want 401", res.StatusCode)
	}
}

func TestAnAuthenticatorWithNoKeysIsUnavailable(t *testing.T) {
	n := serveTLS(t, socket.TLSConfig{})
	for what, err := range shapes(n.dial(t, "keys")) {
		wantRefusal(t, what, err, connect.CodeUnavailable, socket.ReasonKeys)
	}
	if h := n.refusals(); len(h) != 3 || h[0].Detail != "keys" || h[0].Reason != socket.ReasonKeys {
		t.Fatalf("the observer heard %+v", h)
	}
}

func TestTheHostsRuleDecidesOnTheVerifiedCaller(t *testing.T) {
	var asked []string
	var mu sync.Mutex
	n := serveTLS(t, socket.TLSConfig{Allow: socket.AllowCaller(func(c socket.Caller, p string) string {
		mu.Lock()
		asked = append(asked, c.Kind.String()+" "+c.Workload.String()+" "+p)
		mu.Unlock()
		if c.Kind == socket.CallerWorkload && c.Workload.String() == "sa:ns/writer" {
			return ""
		}
		return "role"
	})})
	if _, err := askWith(n.dial(t, "ns/writer")); err != nil {
		t.Fatal(err)
	}
	for what, err := range shapes(n.dial(t, "ns/reader")) {
		wantRefusal(t, what, err, connect.CodePermissionDenied, "role")
	}
	if n.calls.Load() != 1 {
		t.Fatalf("the handler ran %d times; want 1", n.calls.Load())
	}
	h := n.refusals()
	if len(h) != 3 || h[0].Reason != "role" || !h[0].Known || h[0].Detail != "" || h[0].Caller.Workload.String() != "sa:ns/reader" {
		t.Fatalf("the observer heard %+v", h)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(asked) != 4 || asked[0] != "workload sa:ns/writer "+procedure {
		t.Fatalf("the rule was asked %q", asked)
	}
}

func TestTheUIDKindsAndAnIncompleteConfigurationAreRefusedAtTheStart(t *testing.T) {
	ca := sockettest.NewCA(t, "ca")
	cert, key := ca.ServerFiles(t, "127.0.0.1")
	good := socket.TLSConfig{Listen: "127.0.0.1:0", CertFile: cert, KeyFile: key, Authenticator: fakeAuth{}, Allow: socket.AllowCaller(admitAll)}
	for what, change := range map[string]func(*socket.TLSConfig){
		"the zero Allow":        func(c *socket.TLSConfig) { c.Allow = socket.Allow{} },
		"AllowSameUID":          func(c *socket.TLSConfig) { c.Allow = socket.AllowSameUID() },
		"AllowUIDs":             func(c *socket.TLSConfig) { c.Allow = socket.AllowUIDs(me()) },
		"AllowAnyUID":           func(c *socket.TLSConfig) { c.Allow = socket.AllowAnyUID() },
		"AllowFunc":             func(c *socket.TLSConfig) { c.Allow = socket.AllowFunc(func(socket.Peer, string) string { return "" }) },
		"AllowCaller(nil)":      func(c *socket.TLSConfig) { c.Allow = socket.AllowCaller(nil) },
		"no authenticator":      func(c *socket.TLSConfig) { c.Authenticator = nil },
		"no address":            func(c *socket.TLSConfig) { c.Listen = "" },
		"no key":                func(c *socket.TLSConfig) { c.KeyFile = "" },
		"a missing certificate": func(c *socket.TLSConfig) { c.CertFile = filepath.Join(t.TempDir(), "none") },
		"a pair that does not match": func(c *socket.TLSConfig) {
			_, other := ca.ServerFiles(t, "127.0.0.1")
			c.KeyFile = other
		},
		"an expired certificate": func(c *socket.TLSConfig) {
			dir := t.TempDir()
			c.CertFile, c.KeyFile = filepath.Join(dir, "c"), filepath.Join(dir, "k")
			ca.Issue(t, sockettest.Leaf{Names: []string{"127.0.0.1"}, NotBefore: time.Now().Add(-2 * time.Hour), NotAfter: time.Now().Add(-time.Hour)}).Write(t, c.CertFile, c.KeyFile)
		},
	} {
		cfg := good
		change(&cfg)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		err := socket.ServeTLS(ctx, cfg, procedure, http.NotFoundHandler())
		cancel()
		if err == nil {
			t.Errorf("%s: ServeTLS served", what)
		}
	}
}

func TestAnOldTLSVersionIsRefusedAtTheHandshake(t *testing.T) {
	n := serveTLS(t, socket.TLSConfig{})
	c, err := tls.Dial("tcp", n.addr, &tls.Config{MaxVersion: tls.VersionTLS12, RootCAs: poolOf(t, n.ca), ServerName: "127.0.0.1"}) //nolint:gosec // the old version is what is tested
	if err == nil {
		_ = c.Close()
		t.Fatal("a TLS 1.2 client was served")
	}
}

func poolOf(t *testing.T, ca *sockettest.CA) *x509.CertPool {
	t.Helper()
	p := x509.NewCertPool()
	p.AddCert(ca.Cert)
	return p
}

func TestTheClientSendsTheTokenFileAsItIsAtEachCall(t *testing.T) {
	n := serveTLS(t, socket.TLSConfig{})
	file := tokenFile(t, "ns/first")
	hc, err := socket.DialTLS(socket.DialConfig{Address: n.addr, CAFile: n.ca.File(), TokenFile: file})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := askWith(hc); err != nil || got.GetReason() != "sa:ns/first" {
		t.Fatalf("first: %v %v", got, err)
	}
	sockettest.WriteFile(t, file, []byte("ns/second"))
	if got, err := askWith(hc); err != nil || got.GetReason() != "sa:ns/second" {
		t.Fatalf("after the rotation: %v %v", got, err)
	}
	// A token file that is empty or missing fails the call on the client: nothing reaches the server.
	sockettest.WriteFile(t, file, []byte(" \n"))
	if _, err := askWith(hc); err == nil || !strings.Contains(err.Error(), "token file is empty") {
		t.Fatalf("an empty token file: %v", err)
	}
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	if _, err := askWith(hc); err == nil || !strings.Contains(err.Error(), "token file") {
		t.Fatalf("a missing token file: %v", err)
	}
	if n.calls.Load() != 2 || len(n.refusals()) != 0 {
		t.Fatalf("the server saw %d calls and %d refusals; want 2 and 0", n.calls.Load(), len(n.refusals()))
	}
}

func TestTheClientSendsHTTPSOnly(t *testing.T) {
	n := serveTLS(t, socket.TLSConfig{})
	c := connect.NewClient[commonv1alpha1.Refusal, commonv1alpha1.Refusal](n.dial(t, "ns/a"), "http://seal.example"+procedure)
	if _, err := c.CallUnary(context.Background(), connect.NewRequest(&commonv1alpha1.Refusal{})); err == nil || !strings.Contains(err.Error(), "https URLs only") {
		t.Fatalf("an http URL: %v", err)
	}
	if n.calls.Load() != 0 || len(n.refusals()) != 0 {
		t.Fatal("an http URL reached the server")
	}
}

func TestDialTLSRefusesAnIncompleteConfiguration(t *testing.T) {
	ca := sockettest.NewCA(t, "ca")
	tok := tokenFile(t, "ns/a")
	for what, cfg := range map[string]socket.DialConfig{
		"no port":         {Address: "seal.example", CAFile: ca.File(), TokenFile: tok},
		"no CA file":      {Address: "seal.example:8443", TokenFile: tok},
		"no token file":   {Address: "seal.example:8443", CAFile: ca.File()},
		"a missing CA":    {Address: "seal.example:8443", CAFile: filepath.Join(t.TempDir(), "none"), TokenFile: tok},
		"a CA that is no": {Address: "seal.example:8443", CAFile: tok, TokenFile: tok},
	} {
		if _, err := socket.DialTLS(cfg); err == nil {
			t.Errorf("%s: DialTLS took it", what)
		}
	}
}

// The client verifies the server's certificate against the CA and against the server name: the configured one when it is set, and the
// host of the dialled address otherwise.
func TestTheClientVerifiesTheServerAgainstTheCAAndTheServerName(t *testing.T) {
	ca := sockettest.NewCA(t, "ca")
	other := sockettest.NewCA(t, "other")
	cases := []struct {
		what       string
		names      []string // of the server certificate
		signer     *sockettest.CA
		serverName string
		ok         bool
	}{
		{"the dialled host, no server name", []string{"127.0.0.1"}, ca, "", true},
		{"the configured server name", []string{"seal.ns.cluster.example"}, ca, "seal.ns.cluster.example", true},
		{"a certificate valid only for the dialled host, with a server name set", []string{"127.0.0.1", "localhost"}, ca, "seal.ns.cluster.example", false},
		{"a certificate that does not match the configured server name", []string{"other.ns.cluster.example"}, ca, "seal.ns.cluster.example", false},
		{"a certificate for the server name, with no server name set", []string{"seal.ns.cluster.example"}, ca, "", false},
		{"a certificate another CA signed", []string{"127.0.0.1"}, other, "", false},
	}
	for _, c := range cases {
		cert, key := c.signer.ServerFiles(t, c.names...)
		n := serveTLS(t, socket.TLSConfig{CertFile: cert, KeyFile: key})
		hc, err := socket.DialTLS(socket.DialConfig{Address: n.addr, ServerName: c.serverName, CAFile: ca.File(), TokenFile: tokenFile(t, "ns/a")})
		if err != nil {
			t.Fatal(err)
		}
		_, err = askWith(hc)
		if c.ok && err != nil {
			t.Errorf("%s: refused: %v", c.what, err)
		}
		if !c.ok && err == nil {
			t.Errorf("%s: served", c.what)
		}
		if !c.ok && n.calls.Load() != 0 {
			t.Errorf("%s: the handler ran", c.what)
		}
	}
}

func TestARotatedServerCertificateIsServedWithoutARestart(t *testing.T) {
	t.Cleanup(socket.SetReloadEvery(100 * time.Millisecond))
	ca := sockettest.NewCA(t, "ca")
	cert, key := ca.ServerFiles(t, "127.0.0.1")
	n := serveTLS(t, socket.TLSConfig{CertFile: cert, KeyFile: key})
	serial := func(hc *http.Client) string {
		req, _ := http.NewRequest(http.MethodPost, "https://seal.example"+procedure, strings.NewReader("{}"))
		req.Header.Set("Content-Type", "application/json")
		res, err := hc.Do(req)
		if err != nil {
			return "error: " + err.Error()
		}
		_ = res.Body.Close()
		return res.TLS.PeerCertificates[0].SerialNumber.String()
	}
	first := serial(n.dialCA(t, ca))
	// A pair that does not match, or a certificate that is not valid yet, is not taken: the old one is kept.
	bad := ca.Issue(t, sockettest.Leaf{Names: []string{"127.0.0.1"}})
	sockettest.WriteFile(t, cert, bad.CertPEM)
	future := ca.Issue(t, sockettest.Leaf{Names: []string{"127.0.0.1"}, NotBefore: time.Now().Add(time.Hour)})
	time.Sleep(300 * time.Millisecond)
	if got := serial(n.dialCA(t, ca)); got != first {
		t.Fatalf("a pair that does not match was taken: %s, was %s", got, first)
	}
	future.Write(t, cert, key)
	time.Sleep(300 * time.Millisecond)
	if got := serial(n.dialCA(t, ca)); got != first {
		t.Fatalf("a certificate not valid yet was taken: %s, was %s", got, first)
	}
	next := ca.Issue(t, sockettest.Leaf{Names: []string{"127.0.0.1"}})
	next.Write(t, cert, key)
	deadline := time.Now().Add(5 * time.Second)
	for serial(n.dialCA(t, ca)) != next.Cert.SerialNumber.String() {
		if time.Now().After(deadline) {
			t.Fatal("the rotated certificate was not served in 5 seconds")
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// A client that refuses the old certificate makes the server read its files again at once, without waiting for the interval.
func TestAFailedHandshakeMakesTheServerReadItsCertificateAgain(t *testing.T) {
	old := sockettest.NewCA(t, "old")
	cert, key := old.ServerFiles(t, "127.0.0.1")
	n := serveTLS(t, socket.TLSConfig{CertFile: cert, KeyFile: key})
	next := sockettest.NewCA(t, "next")
	next.Issue(t, sockettest.Leaf{Names: []string{"127.0.0.1"}}).Write(t, cert, key)
	hc := n.dialCA(t, next)
	deadline := time.Now().Add(10 * time.Second)
	for {
		if _, err := askWith(hc); err == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("the new certificate was not served after failed handshakes")
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func TestARotatedCAFileIsReadByTheClient(t *testing.T) {
	t.Cleanup(socket.SetReloadEvery(100 * time.Millisecond))
	server := sockettest.NewCA(t, "server")
	cert, key := server.ServerFiles(t, "127.0.0.1")
	n := serveTLS(t, socket.TLSConfig{CertFile: cert, KeyFile: key})
	wrong := sockettest.NewCA(t, "wrong")
	caFile := filepath.Join(t.TempDir(), "ca.pem")
	sockettest.WriteFile(t, caFile, wrong.PEM)
	hc, err := socket.DialTLS(socket.DialConfig{Address: n.addr, CAFile: caFile, TokenFile: tokenFile(t, "ns/a")})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := askWith(hc); err == nil {
		t.Fatal("a server the CA did not sign was served")
	}
	sockettest.WriteFile(t, caFile, server.PEM)
	time.Sleep(200 * time.Millisecond)
	if _, err := askWith(hc); err != nil {
		t.Fatalf("after the CA file was rotated: %v", err)
	}
}

func (n network) dialCA(t *testing.T, ca *sockettest.CA) *http.Client {
	t.Helper()
	hc, err := socket.DialTLS(socket.DialConfig{Address: n.addr, CAFile: ca.File(), TokenFile: tokenFile(t, "ns/a")})
	if err != nil {
		t.Fatal(err)
	}
	return hc
}

func TestTheNetworkListenerHandsDownTheCorrelationIDAndGivesTheDefaultDeadline(t *testing.T) {
	ca := sockettest.NewCA(t, "ca")
	cert, key := ca.ServerFiles(t, "127.0.0.1")
	addr := freeAddr(t)
	h := connect.NewUnaryHandler(seeProcedure, func(ctx context.Context, _ *connect.Request[commonv1alpha1.Refusal]) (*connect.Response[commonv1alpha1.Refusal], error) {
		out := &commonv1alpha1.Refusal{Reason: call.CorrelationID(ctx), FieldPath: "none"}
		if d, ok := ctx.Deadline(); ok {
			out.FieldPath = time.Until(d).Round(time.Second).String()
		}
		return connect.NewResponse(out), nil
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- socket.ServeTLS(ctx, socket.TLSConfig{Listen: addr, CertFile: cert, KeyFile: key, Authenticator: fakeAuth{},
			Allow: socket.AllowCaller(admitAll), DefaultDeadline: 30 * time.Second}, seeProcedure, h)
	}()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("serve: %v", err)
		}
	})
	hc, err := socket.DialTLS(socket.DialConfig{Address: addr, CAFile: ca.File(), TokenFile: tokenFile(t, "ns/a")})
	if err != nil {
		t.Fatal(err)
	}
	c := connect.NewClient[commonv1alpha1.Refusal, commonv1alpha1.Refusal](hc, "https://seal.example"+seeProcedure, call.ClientOptions()...)
	cctx := call.WithCorrelationID(context.Background(), "corr-1")
	var res *connect.Response[commonv1alpha1.Refusal]
	deadline := time.Now().Add(5 * time.Second)
	for {
		res, err = c.CallUnary(cctx, connect.NewRequest(&commonv1alpha1.Refusal{}))
		if err == nil || time.Now().After(deadline) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	if res.Msg.GetReason() != "corr-1" || res.Msg.GetFieldPath() != "30s" {
		t.Fatalf("the handler saw %q and %q; want corr-1 and 30s", res.Msg.GetReason(), res.Msg.GetFieldPath())
	}
}

func TestAllowCallerServesTheUNIXSocketWithACallerOfKindUnix(t *testing.T) {
	var got []socket.Caller
	var mu sync.Mutex
	r := start(t, socket.Config{Allow: socket.AllowCaller(func(c socket.Caller, _ string) string {
		mu.Lock()
		got = append(got, c)
		mu.Unlock()
		if c.Kind == socket.CallerUnix && c.Peer.UID == me() {
			return ""
		}
		return "role"
	})})
	if _, err := r.ask(t); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(got) != 1 || got[0].Kind != socket.CallerUnix || got[0].Peer.UID != me() || got[0].Remote != "" {
		t.Fatalf("the rule was asked %+v", got)
	}
	a := socket.AllowCaller(func(c socket.Caller, _ string) string {
		if c.Kind == socket.CallerUnix && c.Peer.UID == 7 {
			return ""
		}
		return "x"
	})
	if !a.Admits(7, 5) || a.Admits(5, 5) || socket.AllowCaller(nil).Admits(5, 5) {
		t.Fatal("Admits does not ask the rule with a Caller of kind unix")
	}
}

func TestAUNIXRefusalCarriesTheCallerAndCallerFromContextReadsThePeer(t *testing.T) {
	var mu sync.Mutex
	var heard []socket.Refused
	r := start(t, socket.Config{Allow: socket.AllowUIDs(me() + 1), OnRefused: func(f socket.Refused) { mu.Lock(); heard = append(heard, f); mu.Unlock() }})
	_, err := r.ask(t)
	wantCallerRefusal(t, err)
	mu.Lock()
	defer mu.Unlock()
	if len(heard) != 1 || heard[0].Caller.Kind != socket.CallerUnix || heard[0].Caller.Peer.UID != me() || heard[0].Detail != "" {
		t.Fatalf("the observer heard %+v", heard)
	}
	if _, ok := socket.CallerFromContext(context.Background()); ok {
		t.Fatal("a caller outside a handler")
	}
}
