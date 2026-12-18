package socket

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"strconv"
	"strings"

	"connectrpc.com/connect"
)

// DefaultReadMaxBytes is the most bytes a server of [Serve] or [ServeTLS] reads of one request message, before and after
// decompression, unless Config.ReadMaxBytes (TLSConfig.ReadMaxBytes) says otherwise: 4 MiB, the limit of the Rust server.
const DefaultReadMaxBytes = 4 << 20

// compressionGzip is the name of gzip in the Connect and gRPC protocols. It is matched exactly, as connect-go matches it: a name that
// connect-go would refuse is handed on for it to refuse.
const compressionGzip = "gzip"

// readMaxBytes is the limit of a configuration: n, or DefaultReadMaxBytes when n is 0. A negative n is refused.
func readMaxBytes(n int64) (int64, error) {
	switch {
	case n < 0:
		return 0, fmt.Errorf("socket: a read limit of %d bytes", n)
	case n == 0:
		return DefaultReadMaxBytes, nil
	}
	return n, nil
}

// limitBody bounds what the handler reads of a request: each message at most limit bytes on the wire and at most limit bytes once it
// is decompressed, so that a small compressed body cannot make the server inflate a large one. Over the limit, the read fails with an
// *http.MaxBytesError, which a Connect handler answers resource_exhausted in the shape of the protocol; a message that is not valid
// gzip is invalid_argument, as connect-go answers it.
//
// A Connect unary body is one message: its wire bytes are bounded, and a body compressed with gzip is inflated here, under the limit,
// and handed on uncompressed (a Connect GET carries its message in the query: one compressed with gzip is inflated here the same way,
// and one that cannot be decoded is refused here, never handed on compressed). The enveloped shapes (Connect streaming, gRPC,
// gRPC-Web) are read one envelope at a time, as the bytes arrive: an envelope whose length is over the limit is refused before it is
// read, and one compressed with gzip is inflated here and handed on as an uncompressed envelope. A message compressed with another
// encoding is handed on as it is: the handler refuses an encoding it does not know, and one that a handler registered itself is
// bounded by that handler's own options.
func limitBody(limit int64, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ct := strings.ToLower(r.Header.Get("Content-Type"))
		switch {
		case r.Method == http.MethodGet:
			if err := inflateQuery(r, limit); err != nil {
				refuseQuery(w, err)
				return
			}
		case strings.HasPrefix(ct, "application/connect+") || strings.HasPrefix(ct, "application/grpc"):
			enc := r.Header.Get("Connect-Content-Encoding")
			if strings.HasPrefix(ct, "application/grpc") {
				enc = r.Header.Get("Grpc-Encoding")
			}
			r.Body = &envelopes{src: r.Body, max: limit, gzip: enc == compressionGzip}
		default:
			body := http.MaxBytesReader(w, r.Body, limit)
			if r.Header.Get("Content-Encoding") == compressionGzip {
				r.Header.Del("Content-Encoding")
				r.Header.Del("Content-Length")
				r.ContentLength = -1
				body = &inflated{src: body, max: limit}
			}
			r.Body = body
		}
		next.ServeHTTP(w, r)
	})
}

// inflateQuery inflates the message of a Connect GET compressed with gzip into the query, uncompressed. It fails closed: a message it
// cannot decode is an invalid_argument error, and one over the limit an *http.MaxBytesError, so that a compressed message never
// reaches the handler. The base64 is read as connect-go reads it.
func inflateQuery(r *http.Request, limit int64) error {
	q := r.URL.Query()
	if q.Get("compression") != compressionGzip {
		return nil
	}
	msg := q.Get("message")
	var src io.Reader = strings.NewReader(msg)
	if q.Get("base64") == "1" {
		enc := base64.URLEncoding // padded, or no padding was needed
		if len(msg)%4 != 0 {
			enc = base64.RawURLEncoding
		}
		src = base64.NewDecoder(enc, src)
	}
	data, err := io.ReadAll(src)
	if err != nil {
		return connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("decode the message: %w", err))
	}
	// An empty message is not decompressed, as connect-go does not decompress it: it is an empty message.
	plain := data
	if len(data) > 0 {
		if plain, err = inflate(data, limit); err != nil {
			return err
		}
	}
	q.Set("message", base64.RawURLEncoding.EncodeToString(plain))
	q.Set("base64", "1")
	q.Del("compression")
	r.URL.RawQuery = q.Encode()
	return nil
}

// refuseQuery answers a Connect GET whose message is not handed on, in the shape of a Connect unary error: resource_exhausted over the
// limit, invalid_argument otherwise. The message is fixed: nothing of the request is echoed.
func refuseQuery(w http.ResponseWriter, err error) {
	body := `{"code":"invalid_argument","message":"the message does not decode"}`
	status := http.StatusBadRequest
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		body = `{"code":"resource_exhausted","message":"the message is larger than ` + strconv.FormatInt(tooLarge.Limit, 10) + ` bytes"}`
		status = http.StatusTooManyRequests // the Connect protocol's status of resource_exhausted
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, body)
}

// inflate inflates data compressed with gzip, refusing with an *http.MaxBytesError an output of more than limit bytes, and with an
// invalid_argument error data that is not valid gzip.
func inflate(data []byte, limit int64) ([]byte, error) {
	zr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, notGzip(err)
	}
	var out bytes.Buffer
	n, err := out.ReadFrom(io.LimitReader(zr, limit+1))
	if err != nil {
		return nil, notGzip(err)
	}
	if n > limit {
		return nil, &http.MaxBytesError{Limit: limit}
	}
	return out.Bytes(), nil
}

// notGzip is the error of data that does not inflate: invalid_argument, as connect-go answers a message it cannot decompress. An end
// within the compressed data is an unexpected end, never a clean one. An error of the body under it (over the limit on the wire, a
// broken connection) is returned as it is.
func notGzip(err error) error {
	var corrupt flate.CorruptInputError
	switch {
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("decompress: %w", io.ErrUnexpectedEOF))
	case errors.Is(err, gzip.ErrHeader), errors.Is(err, gzip.ErrChecksum), errors.As(err, &corrupt):
		return connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("decompress: %w", err))
	}
	return err
}

// inflated is a body compressed with gzip, read inflated and at most max bytes of it.
type inflated struct {
	src  io.ReadCloser
	max  int64
	zr   *gzip.Reader
	read int64
	err  error
}

func (b *inflated) Read(p []byte) (int, error) {
	if b.err != nil {
		return 0, b.err
	}
	if b.zr == nil {
		zr, err := gzip.NewReader(b.src)
		if errors.Is(err, io.EOF) {
			// An end before any byte (io.ErrUnexpectedEOF is an end within the header): an empty body is an empty message, as
			// connect-go reads it; it decompresses only a body that has bytes.
			b.err = io.EOF
			return 0, b.err
		}
		if err != nil {
			b.err = notGzip(err)
			return 0, b.err
		}
		b.zr = zr
	}
	if int64(len(p)) > b.max-b.read+1 {
		p = p[:b.max-b.read+1]
	}
	n, err := b.zr.Read(p)
	b.read += int64(n)
	if b.read > b.max {
		b.err = &http.MaxBytesError{Limit: b.max}
		return 0, b.err
	}
	switch {
	case err == nil:
	case errors.Is(err, io.EOF):
		b.err = io.EOF // the end of the compressed data, its checksum verified
	default:
		b.err = notGzip(err)
	}
	return n, b.err
}

func (b *inflated) Close() error { return b.src.Close() }

// envelopes reads the envelopes of a body one at a time, each at most max bytes on the wire and once inflated, and hands on the ones
// compressed with gzip inflated, with the flag of compression cleared.
type envelopes struct {
	src  io.ReadCloser
	max  int64
	gzip bool
	buf  []byte
	err  error
}

func (e *envelopes) Read(p []byte) (int, error) {
	for len(e.buf) == 0 {
		if e.err != nil {
			return 0, e.err
		}
		e.err = e.next()
	}
	n := copy(p, e.buf)
	e.buf = e.buf[n:]
	return n, nil
}

// next reads one envelope into e.buf, or returns why there is none: io.EOF at the end of the body. The message is read as its bytes
// arrive, not into a buffer of the size its prefix announces, so that a prefix alone holds no memory.
func (e *envelopes) next() error {
	var prefix [5]byte
	if _, err := io.ReadFull(e.src, prefix[:]); err != nil {
		return err // io.EOF at a clean end, io.ErrUnexpectedEOF within a prefix
	}
	size := int64(binary.BigEndian.Uint32(prefix[1:]))
	if size > e.max {
		return &http.MaxBytesError{Limit: e.max}
	}
	var data bytes.Buffer
	n, err := io.CopyN(&data, e.src, size)
	if n < size {
		if err == nil || errors.Is(err, io.EOF) {
			return io.ErrUnexpectedEOF
		}
		return err
	}
	msg := data.Bytes()
	if prefix[0]&1 != 0 && e.gzip {
		// An empty compressed message is an empty message, as connect-go reads it.
		if size > 0 {
			plain, err := inflate(msg, min(e.max, math.MaxUint32))
			if err != nil {
				return err
			}
			msg = plain
		}
		prefix[0] &^= 1
		binary.BigEndian.PutUint32(prefix[1:], uint32(len(msg))) //nolint:gosec // at most math.MaxUint32, bounded by inflate
	}
	e.buf = append(prefix[:], msg...)
	return nil
}

func (e *envelopes) Close() error { return e.src.Close() }
