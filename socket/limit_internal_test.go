package socket

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"runtime"
	"testing"
)

// A prefix that announces a message of almost 4 MiB and is followed by nothing is an unexpected end, and does not make the reader
// allocate the announced size.
func TestAPrefixAloneHoldsNoMemory(t *testing.T) {
	body := []byte{0, 0x00, 0x3f, 0xff, 0xff, 'x'}
	e := &envelopes{src: io.NopCloser(bytes.NewReader(body)), max: DefaultReadMaxBytes}
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	_, err := e.Read(make([]byte, 16))
	runtime.ReadMemStats(&after)
	if !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("a short envelope: %v; want an unexpected end", err)
	}
	if got := after.TotalAlloc - before.TotalAlloc; got > 1<<20 {
		t.Errorf("a prefix with no message allocated %d bytes", got)
	}
}

// An envelope flagged compressed with no bytes is an empty message, and the envelopes after it are read.
func TestAnEmptyCompressedEnvelopeIsAnEmptyMessage(t *testing.T) {
	body := []byte{1, 0, 0, 0, 0, 0, 0, 0, 0, 3, 'a', 'b', 'c'}
	e := &envelopes{src: io.NopCloser(bytes.NewReader(body)), max: DefaultReadMaxBytes, gzip: true}
	got, err := io.ReadAll(e)
	want := []byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 3, 'a', 'b', 'c'}
	if err != nil || !bytes.Equal(got, want) {
		t.Errorf("%v %v; want %v", got, err, want)
	}
}

// A gzip Connect GET whose message is empty is an empty message, as connect-go reads it: it is handed on, uncompressed.
func TestAnEmptyGzipGETMessageIsAnEmptyMessage(t *testing.T) {
	var seen *http.Request
	h := limitBody(DefaultReadMaxBytes, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { seen = r }))
	for _, b64 := range []string{"1", ""} {
		r := httptest.NewRequest(http.MethodGet, "/p?connect=v1&encoding=proto&compression=gzip&message=&base64="+b64, nil)
		w := httptest.NewRecorder()
		seen = nil
		h.ServeHTTP(w, r)
		if seen == nil {
			t.Errorf("base64=%q: %d %s; want it handed on", b64, w.Code, w.Body)
			continue
		}
		q := seen.URL.Query()
		if q.Has("compression") || q.Get("message") != "" {
			t.Errorf("base64=%q: handed on as %q; want an empty uncompressed message", b64, seen.URL.RawQuery)
		}
	}
}

// A unary body that the limiter inflates is handed on with no Content-Encoding and no Content-Length: its length is not the one sent.
func TestAnInflatedBodyHasNoLengthHeader(t *testing.T) {
	var seen http.Header
	h := limitBody(DefaultReadMaxBytes, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { seen = r.Header.Clone() }))
	r := httptest.NewRequest(http.MethodPost, "/p", bytes.NewReader([]byte("x")))
	r.Header.Set("Content-Type", "application/proto")
	r.Header.Set("Content-Encoding", "gzip")
	r.Header.Set("Content-Length", "1")
	h.ServeHTTP(httptest.NewRecorder(), r)
	for _, name := range []string{"Content-Encoding", "Content-Length"} {
		if v := seen.Get(name); v != "" {
			t.Errorf("%s: %q; want none", name, v)
		}
	}
}
