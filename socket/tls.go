package socket

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"log/slog"
	"net"
	"net/http"
	"os"
	"sync"
	"time"

	"connectrpc.com/connect"

	"github.com/truvity/atoom/common/call"
	"github.com/truvity/atoom/common/refusal"
)

// maxHeaderBytes bounds the header of a request on the network listener: a token of at most 16 KiB, with room.
const maxHeaderBytes = 32 << 10

// reloadEvery is how often the server reads its certificate and key again, and a client its CA file. A variable for the tests.
var reloadEvery = 30 * time.Second

// idleTimeout is how long the network listener keeps a connection with no request in flight (HTTP/1.1 between requests, HTTP/2 with no
// open stream): a peer that completes the handshake and goes silent, or stays after a refusal, holds no connection longer. The Rust
// listener closes one after the same time. A variable for the tests.
var idleTimeout = 2 * time.Minute

// TLSConfig is the configuration of one server on the network listener ([ServeTLS]).
type TLSConfig struct {
	// Listen is the TCP address to listen on, host:port (":8443" listens on every address).
	Listen string
	// CertFile and KeyFile are the PEM files of the server certificate (with its chain) and its key, typically a Secret volume that
	// cert-manager writes. They are read at the start and again every 30 seconds and after a failed handshake; a new pair is taken only
	// when the two match and the certificate is valid now, otherwise the old one is kept and the failure logged.
	CertFile, KeyFile string
	// Authenticator says who the caller of each request is, before its message is decoded: [TokenAuthenticator] (projected
	// ServiceAccount tokens), [SPIFFEAuthenticator] (workload certificates), or a host's own. Required. An authenticator with a method
	// RequestsClientCertificate() bool that answers true makes the handshake ask the client for a certificate (not require one: the
	// authenticator refuses a call without one).
	Authenticator Authenticator
	// Allow decides who may call. Only [AllowCaller] serves here: the kinds that decide by uid ([AllowSameUID], the zero value,
	// [AllowUIDs], [AllowAnyUID], [AllowFunc]) are refused at the start, so that a rule written for uids never meets a workload.
	Allow Allow
	// OnRefused, when set, is told of every call the guard refuses, before the refusal is answered, as Config.OnRefused is. It must not
	// block.
	OnRefused func(Refused)
	// DefaultDeadline, when not 0, is the deadline of a call that carries none, as Config.DefaultDeadline is.
	DefaultDeadline time.Duration
	// ReadMaxBytes is the most bytes the server reads of one request message, on the wire and once it is decompressed, as
	// Config.ReadMaxBytes is: 0 means [DefaultReadMaxBytes] (4 MiB).
	ReadMaxBytes int64
}

// ServeTLS listens on cfg.Listen with TLS 1.3 only, serves h at path (HTTP/2 and HTTP/1.1 by ALPN: Connect unary, Connect streaming
// and gRPC, as on the UNIX socket) and returns when ctx ends, after a graceful shutdown bounded by 5 seconds. It is the network
// listener of record 0027, beside [Serve], behind the same guard: for every request, after the TLS handshake and before the message is
// decoded, cfg.Authenticator says who the caller is (a refusal is unauthenticated with the reason "token", or unavailable with the
// reason "keys" while it has no keys), then cfg.Allow, the host's rule of [AllowCaller], decides (permission_denied with the rule's
// reason), and cfg.OnRefused is told of each refusal. A refusal is answered in the shape of the protocol the caller spoke, and no byte
// of the message is read. An admitted call reads at most cfg.ReadMaxBytes (4 MiB by default) of a message, compressed or not, and
// reaches h with its [Caller] in the context ([CallerFromContext]; [PeerFromContext] is false here), the correlation id of the request
// and the caller's deadline, or cfg.DefaultDeadline. A connection with no request in flight for 2 minutes is closed.
//
// It returns an error at once when the configuration is incomplete, when cfg.Allow decides by uid, when cfg.ReadMaxBytes is negative,
// or when the certificate cannot be read.
func ServeTLS(ctx context.Context, cfg TLSConfig, path string, h http.Handler) error {
	switch {
	case cfg.Listen == "":
		return errors.New("socket: ServeTLS needs an address to listen on")
	case cfg.CertFile == "" || cfg.KeyFile == "":
		return errors.New("socket: ServeTLS needs a certificate file and a key file")
	case cfg.Authenticator == nil:
		return errors.New("socket: ServeTLS needs an authenticator")
	case cfg.Allow.kind != callerRule:
		return errors.New("socket: ServeTLS takes only AllowCaller: a rule that decides by uid does not serve the network listener")
	}
	limit, err := readMaxBytes(cfg.ReadMaxBytes)
	if err != nil {
		return err
	}
	certs := &certReloader{certFile: cfg.CertFile, keyFile: cfg.KeyFile, kick: make(chan struct{}, 1)}
	if err := certs.load(); err != nil {
		return fmt.Errorf("socket: the server certificate: %w", err)
	}
	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return err
	}
	tc := &tls.Config{
		MinVersion:     tls.VersionTLS13,
		GetCertificate: certs.get,
		NextProtos:     []string{"h2", "http/1.1"},
	}
	if c, ok := cfg.Authenticator.(interface{ RequestsClientCertificate() bool }); ok && c.RequestsClientCertificate() {
		// The authenticator verifies the certificate, so that a missing or wrong one is refused in the shape of the protocol and
		// told to the observer, as a missing token is: the handshake asks for one and does not require it.
		tc.ClientAuth = tls.RequestClientCert
	}
	mux := http.NewServeMux()
	mux.Handle(path, h)
	var protocols http.Protocols
	protocols.SetHTTP1(true)
	protocols.SetHTTP2(true)
	g := netGuard{auth: cfg.Authenticator, admit: cfg.Allow.admitCaller, onRefused: cfg.OnRefused}
	srv := &http.Server{
		Handler:           g.middleware(newDenyHandlers(), limitBody(limit, defaultDeadline(cfg.DefaultDeadline, call.Inherit(mux)))),
		Protocols:         &protocols,
		TLSConfig:         tc,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       idleTimeout,
		MaxHeaderBytes:    maxHeaderBytes,
		ErrorLog:          log.New(handshakeWatch{kick: certs.kick}, "", log.LstdFlags),
	}
	rctx, stopReload := context.WithCancel(ctx)
	defer stopReload()
	go certs.run(rctx, reloadEvery)
	errc := make(chan error, 1)
	go func() { errc <- srv.ServeTLS(ln, "", "") }()
	select {
	case err := <-errc:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return fmt.Errorf("serve: %w", err)
	case <-ctx.Done():
	}
	sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), shutdownGrace)
	defer cancel()
	if err := srv.Shutdown(sctx); err != nil {
		_ = srv.Close()
	}
	return nil
}

// netGuard is the check of the network listener: who is the caller (the authenticator), and is it admitted (the host's rule).
type netGuard struct {
	auth      Authenticator
	admit     func(Caller, string) string
	onRefused func(Refused)
}

func (g netGuard) middleware(d denyHandlers, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c := Caller{Kind: CallerWorkload, Remote: r.RemoteAddr}
		wl, err := g.auth.Authenticate(r.Context(), r.Header, r.TLS)
		if err != nil {
			code, reason, detail := connect.CodeUnauthenticated, ReasonToken, err.Error()
			if detail == DetailKeys {
				code, reason = connect.CodeUnavailable, ReasonKeys
			}
			g.refuse(Refused{Reason: reason, Procedure: r.URL.Path, Caller: c, Detail: detail})
			d.serve(w, r, refusal.New(code, reason, ""))
			return
		}
		c.Workload = wl
		if reason := g.admit(c, r.URL.Path); reason != "" {
			g.refuse(Refused{Reason: reason, Known: true, Procedure: r.URL.Path, Caller: c})
			d.serve(w, r, refusal.New(connect.CodePermissionDenied, reason, ""))
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), callerKey{}, c)))
	})
}

// refuse logs a refusal and tells the observer. The path is what the caller sent, so it is not logged, and neither is a claim that did
// not verify.
func (g netGuard) refuse(f Refused) {
	attrs := []any{"reason", f.Reason, "remote", f.Caller.Remote}
	if f.Detail != "" {
		attrs = append(attrs, "detail", f.Detail)
	}
	if f.Known {
		attrs = append(attrs, "caller", f.Caller.Workload.String())
	}
	slog.Info("call refused", attrs...)
	if g.onRefused != nil {
		g.onRefused(f)
	}
}

// certReloader holds the server's certificate and reads its files again.
type certReloader struct {
	certFile, keyFile string
	kick              chan struct{}

	mu       sync.RWMutex
	cur      *tls.Certificate
	certPEM  []byte
	keyPEM   []byte
	lastKick time.Time
}

// load reads the pair, and takes it when the two match and the certificate is valid now.
func (c *certReloader) load() error {
	certPEM, err := os.ReadFile(c.certFile)
	if err != nil {
		return err
	}
	keyPEM, err := os.ReadFile(c.keyFile)
	if err != nil {
		return err
	}
	c.mu.RLock()
	same := c.cur != nil && bytes.Equal(certPEM, c.certPEM) && bytes.Equal(keyPEM, c.keyPEM)
	c.mu.RUnlock()
	if same {
		return nil
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return err
	}
	now := time.Now()
	if pair.Leaf == nil || now.Before(pair.Leaf.NotBefore) || now.After(pair.Leaf.NotAfter) {
		return errors.New("the certificate is not valid now")
	}
	c.mu.Lock()
	first := c.cur == nil
	c.cur, c.certPEM, c.keyPEM = &pair, certPEM, keyPEM
	c.mu.Unlock()
	if !first {
		slog.Info("server certificate reloaded", "not_after", pair.Leaf.NotAfter)
	}
	return nil
}

func (c *certReloader) get(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.cur, nil
}

// run reads the files every interval and after a failed handshake (at most once a second), until ctx ends.
func (c *certReloader) run(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-c.kick:
			if time.Since(c.lastKick) < time.Second {
				continue
			}
			c.lastKick = time.Now()
		}
		if err := c.load(); err != nil {
			slog.Warn("server certificate not reloaded; the old one is kept", "error", err)
		}
	}
}

// handshakeWatch is the error log of the server: a failed handshake asks the reloader to read the certificate again (a client may
// have refused one that was replaced on disk), and every line goes on to the standard logger, as without it.
type handshakeWatch struct{ kick chan struct{} }

func (h handshakeWatch) Write(p []byte) (int, error) {
	if bytes.Contains(p, []byte("TLS handshake error")) {
		select {
		case h.kick <- struct{}{}:
		default:
		}
	}
	return log.Writer().Write(p)
}
