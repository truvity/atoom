package socket_test

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"

	commonv1alpha1 "github.com/truvity/atoom/common/gen/atoom/common/v1alpha1"
	"github.com/truvity/atoom/socket"
)

// mib is a mebibyte.
const mib = 1 << 20

// askBig calls the test service with a message of about size bytes, in the protocol and the compression of opts.
func askBig(hc *http.Client, url string, size int, opts ...connect.ClientOption) error {
	c := connect.NewClient[commonv1alpha1.Refusal, commonv1alpha1.Refusal](hc, url, opts...)
	_, err := c.CallUnary(context.Background(), connect.NewRequest(&commonv1alpha1.Refusal{Reason: strings.Repeat("a", size)}))
	return err
}

// readLimitShapes are the shapes of a call that a limit must hold: Connect unary (the whole body is the message) and gRPC (enveloped
// messages), each plain and compressed with gzip, the compressed one small on the wire.
var readLimitShapes = map[string][]connect.ClientOption{
	"connect unary":      nil,
	"connect unary gzip": {connect.WithSendGzip()},
	"grpc":               {connect.WithGRPC()},
	"grpc gzip":          {connect.WithGRPC(), connect.WithSendGzip()},
	"grpc-web gzip":      {connect.WithGRPCWeb(), connect.WithSendGzip()},
}

func checkReadLimit(t *testing.T, hc *http.Client, url string, under, over int) {
	t.Helper()
	for what, opts := range readLimitShapes {
		if err := askBig(hc, url, under, opts...); err != nil {
			t.Errorf("%s: a message of %d bytes: %v", what, under, err)
		}
		err := askBig(hc, url, over, opts...)
		if connect.CodeOf(err) != connect.CodeResourceExhausted {
			t.Errorf("%s: a message of %d bytes: %v; want resource_exhausted", what, over, err)
		}
	}
}

func TestTheUnixServerReadsAtMost4MiBOfAMessageCompressedOrNot(t *testing.T) {
	r := start(t, socket.Config{Allow: socket.AllowSameUID()})
	checkReadLimit(t, r.client(), "http://unix"+procedure, 3*mib, 5*mib)
}

func TestTheNetworkListenerReadsAtMost4MiBOfAMessageCompressedOrNot(t *testing.T) {
	n := serveTLS(t, socket.TLSConfig{})
	checkReadLimit(t, n.dial(t, "ns/a"), "https://seal.example"+procedure, 3*mib, 5*mib)
}

func TestReadMaxBytesRaisesTheLimit(t *testing.T) {
	r := start(t, socket.Config{Allow: socket.AllowSameUID(), ReadMaxBytes: 8 * mib})
	checkReadLimit(t, r.client(), "http://unix"+procedure, 5*mib, 9*mib)
	n := serveTLS(t, socket.TLSConfig{ReadMaxBytes: 8 * mib})
	checkReadLimit(t, n.dial(t, "ns/a"), "https://seal.example"+procedure, 5*mib, 9*mib)
}

func TestANegativeReadMaxBytesIsRefusedAtTheStart(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	h := http.NotFoundHandler()
	err := socket.Serve(ctx, socket.Config{Socket: filepath.Join(shortDir(t), "s"), Allow: socket.AllowSameUID(), ReadMaxBytes: -1}, procedure, h)
	if err == nil || ctx.Err() != nil {
		t.Errorf("Serve with ReadMaxBytes -1: %v; want an error at once", err)
	}
	err = socket.ServeTLS(ctx, socket.TLSConfig{
		Listen: freeAddr(t), CertFile: "cert", KeyFile: "key", Authenticator: fakeAuth{}, Allow: socket.AllowCaller(admitAll), ReadMaxBytes: -1,
	}, procedure, h)
	if err == nil || ctx.Err() != nil {
		t.Errorf("ServeTLS with ReadMaxBytes -1: %v; want an error at once", err)
	}
}

// getURL is a Connect GET of the test procedure whose message, JSON of about size bytes, is compressed with gzip: a few kilobytes in
// the query.
func getURL(t *testing.T, base string, size int) string {
	t.Helper()
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	if _, err := zw.Write([]byte(`{"reason":"` + strings.Repeat("a", size) + `"}`)); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	q := url.Values{}
	q.Set("connect", "v1")
	q.Set("encoding", "json")
	q.Set("compression", "gzip")
	q.Set("base64", "1")
	q.Set("message", base64.RawURLEncoding.EncodeToString(b.Bytes()))
	return base + procedure + "?" + q.Encode()
}

// gzipped is b compressed with gzip.
func gzipped(t *testing.T, b []byte) []byte {
	t.Helper()
	var out bytes.Buffer
	zw := gzip.NewWriter(&out)
	if _, err := zw.Write(b); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

// connectCode is the code of a Connect unary answer (status and JSON body), or "ok".
func connectCode(t *testing.T, res *http.Response) string {
	t.Helper()
	body, _ := io.ReadAll(res.Body)
	_ = res.Body.Close()
	if res.StatusCode == http.StatusOK {
		return "ok"
	}
	for _, code := range []string{"invalid_argument", "resource_exhausted", "unimplemented", "unknown", "internal"} {
		if strings.Contains(string(body), `"code":"`+code+`"`) {
			return code
		}
	}
	return fmt.Sprintf("%d %s", res.StatusCode, body)
}

// A gzip Connect GET whose message does not decode is refused invalid_argument, never handed on compressed.
func TestAConnectGETThatDoesNotDecodeIsRefused(t *testing.T) {
	r := start(t, socket.Config{Allow: socket.AllowSameUID()})
	hc := r.client()
	for what, msg := range map[string]string{
		"not base64":        "!!!!",
		"a padded chunk":    "AA==AAAA",
		"base64 of no gzip": base64.RawURLEncoding.EncodeToString([]byte("not gzip at all")),
	} {
		q := url.Values{"connect": {"v1"}, "encoding": {"json"}, "compression": {"gzip"}, "base64": {"1"}, "message": {msg}}
		res, err := hc.Get("http://unix" + procedure + "?" + q.Encode())
		if err != nil {
			t.Fatal(err)
		}
		if got := connectCode(t, res); got != "invalid_argument" {
			t.Errorf("%s: %s; want invalid_argument", what, got)
		}
	}
}

// A unary body announced as gzip that is not valid gzip is invalid_argument, as connect-go answers it; an encoding name that
// connect-go does not know is handed on for it to refuse.
func TestACompressedBodyThatDoesNotInflateIsInvalidArgument(t *testing.T) {
	r := start(t, socket.Config{Allow: socket.AllowSameUID()})
	hc := r.client()
	good := gzipped(t, []byte{})
	badSum := append([]byte(nil), good...)
	badSum[len(badSum)-8] ^= 0xff // the CRC-32 of the trailer
	for what, c := range map[string]struct {
		encoding string
		body     []byte
		want     string
	}{
		"not gzip":             {"gzip", []byte("not gzip at all"), "invalid_argument"},
		"a bad checksum":       {"gzip", badSum, "invalid_argument"},
		"cut short":            {"gzip", good[:len(good)-4], "invalid_argument"},
		"valid gzip":           {"gzip", good, "ok"},
		"an empty body":        {"gzip", nil, "ok"},
		"one byte of gzip":     {"gzip", good[:1], "invalid_argument"},
		"another name of gzip": {"GZIP", good, "unimplemented"},
	} {
		req, err := http.NewRequest(http.MethodPost, "http://unix"+procedure, bytes.NewReader(c.body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/proto")
		req.Header.Set("Content-Encoding", c.encoding)
		res, err := hc.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		if got := connectCode(t, res); got != c.want {
			t.Errorf("%s: %s; want %s", what, got, c.want)
		}
	}
}

func TestAConnectGETMessageIsHeldToTheLimitOnceInflated(t *testing.T) {
	r := start(t, socket.Config{Allow: socket.AllowSameUID()})
	n := serveTLS(t, socket.TLSConfig{})
	for what, c := range map[string]struct {
		hc   *http.Client
		base string
	}{
		"unix":    {r.client(), "http://unix"},
		"network": {n.dial(t, "ns/a"), "https://seal.example"},
	} {
		for size, tooLarge := range map[int]bool{3 * mib: false, 5 * mib: true} {
			res, err := c.hc.Get(getURL(t, c.base, size))
			if err != nil {
				t.Fatalf("%s: %v", what, err)
			}
			body, _ := io.ReadAll(res.Body)
			_ = res.Body.Close()
			got := res.StatusCode == http.StatusTooManyRequests && strings.Contains(string(body), `"resource_exhausted"`)
			if got != tooLarge {
				t.Errorf("%s: a GET message of %d bytes: %d %s; want resource_exhausted %v", what, size, res.StatusCode, body, tooLarge)
			}
		}
	}
}
