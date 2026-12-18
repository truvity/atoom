package socket_test

import (
	"bufio"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/truvity/atoom/socket"
)

// tlsTo opens a TLS 1.3 connection to the network listener that offers only the protocol alpn.
func tlsTo(t *testing.T, n network, alpn string) *tls.Conn {
	t.Helper()
	c, err := tls.Dial("tcp", n.addr, &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: poolOf(t, n.ca), NextProtos: []string{alpn}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	if got := c.ConnectionState().NegotiatedProtocol; got != alpn {
		t.Fatalf("ALPN %q; want %q", got, alpn)
	}
	return c
}

// closedWithin reads and drops what the server sends until it closes the connection, and says whether it did within d.
func closedWithin(c net.Conn, d time.Duration) bool {
	_ = c.SetReadDeadline(time.Now().Add(d))
	_, err := io.Copy(io.Discard, c)
	var ne net.Error
	return !errors.As(err, &ne) || !ne.Timeout()
}

// The idle limit is 300 ms here; a connection the server keeps is given 10 seconds to be closed.
func TestAnIdleConnectionIsClosed(t *testing.T) {
	t.Cleanup(socket.SetIdleTimeout(300 * time.Millisecond))
	n := serveTLS(t, socket.TLSConfig{})

	// HTTP/2: the client preface and an empty SETTINGS frame, then nothing.
	h2 := tlsTo(t, n, "h2")
	if _, err := h2.Write([]byte("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00")); err != nil {
		t.Fatal(err)
	}
	if !closedWithin(h2, 10*time.Second) {
		t.Error("a silent HTTP/2 connection was kept")
	}

	// HTTP/1.1: one refused request (no token), answered, then nothing.
	h1 := tlsTo(t, n, "http/1.1")
	if _, err := io.WriteString(h1, "POST "+procedure+" HTTP/1.1\r\nHost: seal.example\r\nContent-Type: application/proto\r\nContent-Length: 0\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(h1)
	res, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, res.Body)
	_ = res.Body.Close()
	if res.StatusCode != http.StatusUnauthorized {
		t.Errorf("the refused request: %d; want 401", res.StatusCode)
	}
	if !closedWithin(h1, 10*time.Second) {
		t.Error("an idle HTTP/1.1 connection was kept after its answer")
	}

	// A client still calls after its idle connection was closed.
	hc := n.dial(t, "ns/a")
	if _, err := askWith(hc); err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Second)
	if _, err := askWith(hc); err != nil {
		t.Errorf("a call after the idle close: %v", err)
	}
}
