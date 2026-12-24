package directory

// What a host is told of a driver's failure ([HandlerOptions.OnError]): enough to act on, and nothing that is somebody's. No
// provider's message and no text of a cause is passed on: either can name a person or quote a request. Code and Class of an
// [*Error] are passed on as its author wrote them, and the author may be the host's own token source.

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"regexp"
	"slices"
	"strings"
	"syscall"
)

// PanicError is a panic of the driver, as [HandlerOptions.OnError] is told of it. The value of the panic is not in it: it may
// hold anything.
type PanicError struct{ stack []byte }

// Error implements error.
func (e *PanicError) Error() string { return "directory: the driver panicked" }

// Stack is the stack of the goroutine that panicked, for the host's log: functions, files and lines.
func (e *PanicError) Stack() []byte { return slices.Clone(e.stack) }

var (
	errDriver = errors.New("directory: the driver failed")

	// A provider's error code is a short word; anything else is not passed on.
	safeCode = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,80}$`)
	// The code of Microsoft's sign-in service, which a token source puts into the text of its error.
	signInCode = regexp.MustCompile(`AADSTS[0-9]{4,9}`)
)

// about says which object a failed read was of. It changes nothing else of the error.
type about struct {
	id  string
	err error
}

func (a *about) Error() string { return a.err.Error() }

func (a *about) Unwrap() error { return a.err }

// scrub rebuilds a driver's error from the parts that are safe.
func scrub(err error) error {
	out := safeParts(err)
	var a *about
	// An id holds no "@": what looks like an address, or like no id at all, is not passed on.
	object := ""
	if errors.As(err, &a) && safeCode.MatchString(a.id) {
		object = a.id
	}
	var e *Error
	if errors.As(out, &e) {
		if object == "" && safeCode.MatchString(e.ObjectID) {
			object = e.ObjectID
		}
		e.ObjectID = object
		return e
	}
	if object == "" {
		return out
	}
	words := strings.TrimPrefix(out.Error(), "directory: ")
	return &Error{Op: "list the members of a group", ObjectID: object, Class: words, Message: words, Err: out}
}

// safeParts is scrub without the object; an [*Error] it returns is a new one, with the driver's ObjectID as it was.
func safeParts(err error) error {
	var panicked *PanicError
	if errors.As(err, &panicked) {
		return panicked
	}
	cause := causeClass(err)
	code := signInCode.FindString(err.Error())
	var e *Error
	if errors.As(err, &e) {
		out := &Error{Op: e.Op, Status: e.Status, Kind: e.Kind, ObjectID: e.ObjectID}
		if safeCode.MatchString(e.Code) {
			out.Code = e.Code
		}
		// The driver's own words, the outer ones first, then what the cause below them says of the connection.
		var words []string
		for inner := e; inner != nil; {
			words = appendNew(words, inner.Class)
			if code == "" && inner.Err != nil {
				code = signInCode.FindString(inner.Err.Error())
			}
			var next *Error
			if !errors.As(inner.Err, &next) {
				break
			}
			inner = next
		}
		if out.Code == "" {
			out.Code = code
		}
		out.Class = strings.Join(appendNew(words, cause), ": ")
		out.Message = out.Class
		return out
	}
	out := errDriver
	for _, known := range []error{
		ErrNoSuchPerson, ErrNoSuchGroup, ErrNotAllowed, ErrRateLimited, ErrUnavailable, ErrInvalid, context.Canceled, context.DeadlineExceeded,
	} {
		if errors.Is(err, known) {
			out = known
			break
		}
	}
	for _, extra := range []string{code, cause} {
		// A context's error already is its own class.
		if extra != "" && !errors.Is(out, context.DeadlineExceeded) && !errors.Is(out, context.Canceled) {
			out = fmt.Errorf("%w: %s", out, extra)
		}
	}
	return out
}

func appendNew(words []string, word string) []string {
	if word == "" || slices.Contains(words, word) {
		return words
	}
	return append(words, word)
}

// causeClass names what went wrong with a connection; "" for anything else.
func causeClass(err error) string {
	var (
		dns        *net.DNSError
		verify     *tls.CertificateVerificationError
		unknown    x509.UnknownAuthorityError
		hostname   x509.HostnameError
		invalid    x509.CertificateInvalidError
		record     tls.RecordHeaderError
		alert      tls.AlertError
		timeout    net.Error
		connection *net.OpError
	)
	switch {
	case errors.As(err, &dns):
		return "DNS"
	case errors.As(err, &verify), errors.As(err, &unknown), errors.As(err, &hostname), errors.As(err, &invalid),
		errors.As(err, &record), errors.As(err, &alert):
		return "TLS"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "connection refused"
	case errors.Is(err, syscall.ECONNRESET):
		return "connection reset"
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &timeout) && timeout.Timeout():
		return "timeout"
	case errors.As(err, &connection):
		return "no connection"
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return "connection closed"
	}
	return ""
}
