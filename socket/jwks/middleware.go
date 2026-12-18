package jwks

import (
	"context"
	"errors"
	"net/http"
	"strings"
)

// VerifyRequest reads the token from the named request header and verifies it. The header holds the bare token; a value that starts with
// "Bearer " (the scheme in any case) is also taken, and the token is what follows: a token holds no space, so the two cannot be confused.
// Exactly one value is read: a header that is absent or empty is [ErrNoToken], a header sent twice is [ErrMalformed].
func (v *Verifier) VerifyRequest(r *http.Request, header string, opts ...VerifyOption) (Result, error) {
	vals := r.Header.Values(header)
	if len(vals) == 0 || (len(vals) == 1 && strings.TrimSpace(vals[0]) == "") {
		return Result{}, ErrNoToken
	}
	if len(vals) != 1 {
		return Result{}, ErrMalformed
	}
	token := strings.TrimSpace(vals[0])
	if strings.EqualFold(token, "Bearer") {
		return Result{}, ErrNoToken
	}
	if scheme, rest, ok := strings.Cut(token, " "); ok && strings.EqualFold(scheme, "Bearer") {
		token = strings.TrimSpace(rest)
	}
	if token == "" {
		return Result{}, ErrNoToken
	}
	return v.Verify(r.Context(), token, opts...)
}

type ctxKey struct{}

// FromContext returns the Result that [Middleware] put in the context of an admitted request.
func FromContext(ctx context.Context) (Result, bool) {
	r, ok := ctx.Value(ctxKey{}).(Result)
	return r, ok
}

// MiddlewareOption configures a [Middleware].
type MiddlewareOption func(*middleware)

// Caller is a caller that a [Middleware] lets in: the subject of a token and the issuer that vouches for it. The sub of a token of a
// cluster (system:serviceaccount:<namespace>:<name>) carries no cluster, so the same sub of two issuers is two callers.
type Caller struct {
	Issuer  string // the configured issuer's Name, as Result.Issuer
	Subject string // sub, exact
}

type middleware struct {
	callers   map[Caller]struct{}
	verify    []VerifyOption
	onRefused func(*http.Request, Error)
}

// WithCallers sets the callers that are let in: an exact set of (issuer, sub) pairs, from the host's configuration. A token that is good
// but whose issuer and sub are not a pair in the set is refused with [ErrCaller] (403). With no pair at all, nobody is let in. The list
// is optional: without this option every good token is let in, and the host may check Result.Issuer and Result.Claims.Subject itself.
func WithCallers(callers ...Caller) MiddlewareOption {
	return func(m *middleware) {
		m.callers = make(map[Caller]struct{}, len(callers))
		for _, c := range callers {
			m.callers[c] = struct{}{}
		}
	}
}

// WithVerifyOptions passes options (such as [WithAudience]) to every verification of the middleware.
func WithVerifyOptions(opts ...VerifyOption) MiddlewareOption {
	return func(m *middleware) { m.verify = append(m.verify, opts...) }
}

// WithOnRefused sets a function told of every refused request with the fixed word of the refusal, for the host's log. It never gets the
// token or a claim: the request it is handed is a copy whose named token header and Authorization header are removed (the method, the
// URL, the remote address and the other headers stay), so that a host that logs the request logs no credential.
func WithOnRefused(f func(r *http.Request, why Error)) MiddlewareOption {
	return func(m *middleware) { m.onRefused = f }
}

// Middleware makes a wrapper of handlers that admits a request only when the token in the named header verifies under v (see
// [Verifier.VerifyRequest] for the header's form), and, with [WithCallers], when its issuer and sub are on the caller list. It is safe for use from many goroutines (it keeps no state per request). An admitted request has
// the [Result] in its context ([FromContext]). A refusal is answered with a fixed body that echoes neither the token nor a claim: 401 for
// a missing or bad token (with WWW-Authenticate: Bearer), 403 for a caller that is not on the list ([ErrCaller]), and 503 while the
// issuer's keys are unavailable ([ErrKeys]), which is not the caller's fault. The issuers and the audience are those of v.
func Middleware(v *Verifier, header string, opts ...MiddlewareOption) func(http.Handler) http.Handler {
	m := &middleware{}
	for _, f := range opts {
		f(m)
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			res, err := v.VerifyRequest(r, header, m.verify...)
			if err == nil && m.callers != nil {
				if _, ok := m.callers[Caller{res.Issuer, res.Claims.Subject}]; !ok {
					err = ErrCaller
				}
			}
			if err != nil {
				var why Error
				if !errors.As(err, &why) {
					why = ErrMalformed
				}
				if m.onRefused != nil {
					m.onRefused(withoutToken(r, header), why)
				}
				refuse(w, why)
				return
			}
			next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, res)))
		})
	}
}

// withoutToken is a copy of r for the refusal hook: its headers are its own, without the named token header and Authorization. The
// body is not the hook's to read and is not copied.
func withoutToken(r *http.Request, header string) *http.Request {
	c := r.Clone(r.Context())
	c.Header.Del(header)
	c.Header.Del("Authorization")
	c.Body = http.NoBody
	return c
}

// refuse answers a refusal with a fixed body.
func refuse(w http.ResponseWriter, why Error) {
	h := w.Header()
	h.Set("Content-Type", "text/plain; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	switch why {
	case ErrCaller:
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte("forbidden\n"))
	case ErrKeys:
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte("unavailable\n"))
	default:
		h.Set("WWW-Authenticate", "Bearer")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte("unauthorized\n"))
	}
}
