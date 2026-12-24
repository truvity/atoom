package directory

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"atoom.id/directory/internal/rejected"
)

// The kinds of failure a caller can tell apart with errors.Is. An error matches at most one of them. A failure that is none of them
// (a request the provider calls wrong, a key that is no key) says nothing about whether a person or a group exists.
var (
	// ErrNoSuchPerson is the authoritative answer that the directory has no such person. A suspended person is not absent.
	ErrNoSuchPerson = errors.New("directory: no such person")
	// ErrNoSuchGroup is the authoritative answer that the directory has no such group.
	ErrNoSuchGroup = errors.New("directory: no such group")
	// ErrNotAllowed: the directory refused the credential or what it may read, or the driver can see that the credential may not
	// read all of the answer. Trying again does not help; a grant does.
	ErrNotAllowed = errors.New("directory: not allowed")
	// ErrRateLimited: the directory's throttling outlasted the retries, or it asked for a longer wait than the limit. Ask later.
	ErrRateLimited = errors.New("directory: rate limited")
	// ErrUnavailable: the directory was not reached, failed, or did not give a full answer. Ask later.
	ErrUnavailable = errors.New("directory: the directory is not reachable")
	// ErrInvalid: the request is wrong: an empty reference, or one the directory cannot hold.
	ErrInvalid = errors.New("directory: not a key")
)

// Error is a failed request to a provider. It holds no credential and no token.
type Error struct {
	// Op is what was being done: "list the people".
	Op string
	// Status is the HTTP status of the provider's answer, 0 when there was none.
	Status int
	// Code and Message are the provider's own, when it gave them, or the driver's message.
	Code    string
	Message string
	// Class is fixed words for what failed, written by whoever built the Error: a driver, or a host's own [TokenSource]. Never
	// a provider's text, a cause's text or anything from a request, and never a token: with Op, Status, Code, ObjectID and Kind
	// it is what [HandlerOptions.OnError] passes on.
	Class string
	// ObjectID is the provider's own opaque id of the object the failure is about, when it is known: the group whose members
	// were being read. Never an address.
	ObjectID string
	// Kind is ErrNotAllowed, ErrRateLimited, ErrUnavailable, ErrInvalid or nil; errors.Is matches it.
	Kind error
	// Err is the cause, when there is one. Its text is not part of Error().
	Err error
}

// Error implements error.
func (e *Error) Error() string {
	var b strings.Builder
	b.WriteString("directory: ")
	b.WriteString(e.Op)
	if e.ObjectID != "" {
		b.WriteString(": object " + e.ObjectID)
	}
	if e.Status != 0 {
		fmt.Fprintf(&b, ": %d", e.Status)
	}
	if e.Code != "" {
		b.WriteString(": " + e.Code)
	}
	if e.Message != "" {
		b.WriteString(": " + e.Message)
	}
	return b.String()
}

// Is makes the error match its Kind.
func (e *Error) Is(target error) bool { return e.Kind != nil && target == e.Kind }

// Unwrap returns the cause.
func (e *Error) Unwrap() error { return e.Err }

// TokenRejected reports whether the API refused this token in the call that ctx belongs to. A [TokenSource] that caches its
// tokens asks it, and fetches a new one when it says yes: the driver asks for a token once more after the API's 401, and a
// source that answers with the same one keeps that answer. A token revoked before its expiry is replaced this way.
func TokenRejected(ctx context.Context, token string) bool { return rejected.Is(ctx, token) }

// Limits bounds what a driver over HTTP does. The zero value takes the defaults.
type Limits struct {
	// Concurrency is the number of requests in flight at once, over all calls of one driver. Default 8.
	Concurrency int
	// Attempts is the number of times one request is tried when it is throttled or the provider fails. Default 5.
	Attempts int
	// BaseDelay is the first wait of the exponential backoff, used when the provider names no wait. Default 1 s.
	BaseDelay time.Duration
	// MaxDelay is the longest single wait. A provider that asks for a longer one fails the request at once. Default 60 s.
	MaxDelay time.Duration
}
