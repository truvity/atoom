// Package restapi is what the HTTP drivers of the directory share: authenticated GET requests of JSON, with bounded concurrency,
// bounded retries, and errors that hold no token.
package restapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"atoom.id/directory"
	"atoom.id/directory/internal/rejected"
)

const (
	defaultConcurrency = 8
	defaultAttempts    = 5
	defaultBaseDelay   = time.Second
	defaultMaxDelay    = time.Minute
	defaultTimeout     = time.Minute

	// maxBody is the largest answer read. A page of any of the calls is far below it.
	maxBody = 32 << 20
	// maxMessage cuts a provider's message in an error.
	maxMessage = 300
	// maxPages stops a listing that never ends.
	maxPages = 100_000
)

// Config configures a Client.
type Config struct {
	// Tokens gives the bearer token of each request.
	Tokens directory.TokenSource
	// BaseURL is the root of the API, without a trailing slash.
	BaseURL string
	// HTTPClient sends the requests; nil takes a client with a one-minute timeout.
	HTTPClient *http.Client
	Limits     directory.Limits
	// ProviderError reads the provider's code and message from the body of a refusal.
	ProviderError func(body []byte) (code, message string)
	// Throttled says that a refusal whose status does not say so is throttling, and whether another try can help (may be nil).
	Throttled func(status int, code string) (throttled, retry bool)
	// Absent says whether a 404 with this provider code means "there is no such thing". Nil takes every 404 of the API; a 404 it
	// does not take is ErrUnavailable.
	Absent func(code string) bool
}

// errAnswered marks a refusal that the API itself gave to a request of this package, and errAbsent the one of them that says
// "there is no such thing". Only refusal sets them: an answer from anywhere else, such as the token endpoint, must never read as
// what the API said about a person, a group or the request.
var (
	errAnswered = errors.New("the API refused")
	errAbsent   = fmt.Errorf("%w: not found", errAnswered)
)

// Client sends the requests of one driver.
type Client struct {
	cfg   Config
	base  *url.URL
	http  *http.Client
	slots chan struct{}
}

// New checks the config and returns a Client.
func New(cfg Config) (*Client, error) {
	if cfg.Tokens == nil {
		return nil, errors.New("directory: a token source is required")
	}
	base, err := url.Parse(strings.TrimSuffix(cfg.BaseURL, "/"))
	if err != nil || base.Scheme == "" || base.Host == "" {
		return nil, errors.New("directory: the base URL is not an absolute URL")
	}
	l := &cfg.Limits
	if l.Concurrency <= 0 {
		l.Concurrency = defaultConcurrency
	}
	if l.Attempts <= 0 {
		l.Attempts = defaultAttempts
	}
	if l.BaseDelay <= 0 {
		l.BaseDelay = defaultBaseDelay
	}
	if l.MaxDelay <= 0 {
		l.MaxDelay = defaultMaxDelay
	}
	return &Client{cfg: cfg, base: base, http: Bounded(cfg.HTTPClient), slots: make(chan struct{}, l.Concurrency)}, nil
}

// Bounded is a copy of the host's client, or a new one for nil, as this package uses it. No request waits without end, whatever
// the host's client says, and a redirect is never followed: a token goes to the configured host and nowhere else.
func Bounded(host *http.Client) *http.Client {
	c := &http.Client{}
	if host != nil {
		*c = *host
	}
	if c.Timeout <= 0 {
		c.Timeout = defaultTimeout
	}
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return c
}

// URL is the base URL with the path segments added, each escaped, and the query.
func (c *Client) URL(query url.Values, segments ...string) *url.URL {
	escaped := make([]string, len(segments))
	for i, s := range segments {
		escaped[i] = url.PathEscape(s)
	}
	u := c.base.JoinPath(escaped...)
	u.RawQuery = query.Encode()
	return u
}

// Link parses a link to a next page that the provider gave. A link that leaves the API's root is refused, so that the token never
// goes to another host.
func (c *Client) Link(op, link string) (*url.URL, error) {
	u, err := url.Parse(link)
	if err != nil || u.Scheme != c.base.Scheme || u.Host != c.base.Host || u.User != nil ||
		!strings.HasPrefix(u.Path, c.base.Path+"/") {
		return nil, Broken(op, "the link to the next page leaves the API")
	}
	return u, nil
}

// Pages calls read until it returns no next page. read is given "" first and then what it returned. A token or link seen twice, or
// a listing without end, is an error.
func Pages(op string, read func(next string) (string, error)) error {
	seen := map[string]bool{}
	next := ""
	for range maxPages {
		n, err := read(next)
		// Only the first request holds what the caller asked: a later page that the provider calls wrong is a broken listing.
		if err != nil && next != "" && errors.Is(err, directory.ErrInvalid) {
			return Refused(op, "a later page was refused", err)
		}
		if err != nil {
			return err
		}
		if n == "" {
			return nil
		}
		if seen[n] {
			return Broken(op, "the provider repeated a page")
		}
		seen[n], next = true, n
	}
	return Broken(op, "the listing does not end")
}

// Fail is an error in the driver's own words. The words are fixed text: they are what a host is told.
func Fail(op, message string, kind error) *directory.Error {
	return &directory.Error{Op: op, Message: message, Class: message, Kind: kind}
}

// Broken is the error of an answer that is not whole.
func Broken(op, message string) error {
	return Fail(op, message, directory.ErrUnavailable)
}

// Refused is the error of a listing that the API broke off or called wrong: it keeps the status and the code of the refusal,
// and says nothing of the caller's request or of a person or a group.
func Refused(op, message string, refusal error) error {
	out := Fail(op, message, directory.ErrUnavailable)
	var e *directory.Error
	if errors.As(refusal, &e) {
		out.Status, out.Code = e.Status, e.Code
	}
	return out
}

// Derived turns the refusal of a request that the driver built itself, from an id it was given by the API: a "your request is
// wrong" about one is the directory not answering, not the caller's mistake. Any other error is returned as it is.
func Derived(op string, err error) error {
	if errors.Is(err, directory.ErrInvalid) {
		return Refused(op, "a request the driver built was refused", err)
	}
	return err
}

// Answered reports whether err is a refusal that the API gave, not one of a token source or of the way there.
func Answered(err error) bool {
	return errors.Is(err, errAnswered)
}

// NotFound reports whether err is the API's own answer that there is no such thing.
func NotFound(err error) bool {
	return errors.Is(err, errAbsent)
}

// Get reads one JSON document into out. It retries throttling, server errors and lost connections.
func (c *Client) Get(ctx context.Context, op string, u *url.URL, out any) error {
	refreshed := false
	for attempt := 1; ; attempt++ {
		// A slot is held for one request and not over a wait: a list that is throttled must not hold up a read of one thing.
		select {
		case c.slots <- struct{}{}:
		case <-ctx.Done():
			return canceled(ctx, op)
		}
		token, wait, err := func() (string, time.Duration, error) {
			// Deferred: a panic in the host's token source or transport must not keep the slot.
			defer func() { <-c.slots }()
			return c.once(ctx, op, u, out)
		}()
		var e *directory.Error
		switch {
		case ctx.Err() != nil:
			return canceled(ctx, op)
		case err == nil:
			return nil
		case !refreshed && token != "" && errors.As(err, &e) && e.Status == http.StatusUnauthorized:
			// The token may have been revoked before its time: tell the source, and try once with what it gives then.
			refreshed, ctx = true, rejected.With(ctx, token)
			attempt--
			continue
		case wait < 0 || attempt >= c.cfg.Limits.Attempts:
			return err
		}
		if wait == 0 {
			wait = c.backoff(attempt)
		}
		if wait > c.cfg.Limits.MaxDelay {
			return err
		}
		t := time.NewTimer(wait)
		select {
		case <-t.C:
		case <-ctx.Done():
			t.Stop()
			return canceled(ctx, op)
		}
	}
}

func canceled(ctx context.Context, op string) error {
	return fmt.Errorf("directory: %s: %w", op, ctx.Err())
}

func (c *Client) backoff(attempt int) time.Duration {
	d := c.cfg.Limits.BaseDelay << min(attempt-1, 20)
	d += rand.N(c.cfg.Limits.BaseDelay) // #nosec G404 -- jitter, not a secret
	return min(d, c.cfg.Limits.MaxDelay)
}

// once sends the request one time and gives the token it used. The returned wait is negative for a failure that is not retried, 0
// for one retried after the backoff, and the provider's Retry-After otherwise.
func (c *Client) once(ctx context.Context, op string, u *url.URL, out any) (string, time.Duration, error) {
	token, err := c.cfg.Tokens(ctx)
	if err != nil {
		wait, err := tokenFailure(op, err)
		return "", wait, err
	}
	if token == "" {
		return "", -1, Fail(op, "the token source gave an empty token", nil)
	}
	wait, err := c.send(ctx, op, token, u, out)
	return token, wait, err
}

// tokenFailure is the error of a token source. Throttling and an endpoint that is not reachable are tried again.
func tokenFailure(op string, err error) (time.Duration, error) {
	// A source that itself reads a directory could hand on what says something about a person or a group, or about the request.
	// None of that is so here, so the cause is dropped.
	out := Fail(op, "the token source failed", nil)
	for _, not := range []error{errAnswered, directory.ErrNoSuchPerson, directory.ErrNoSuchGroup, directory.ErrInvalid} {
		if errors.Is(err, not) {
			return -1, out
		}
	}
	wait := time.Duration(-1)
	if errors.Is(err, directory.ErrRateLimited) || errors.Is(err, directory.ErrUnavailable) {
		wait = 0
	}
	out.Err = err
	var de *directory.Error
	if errors.As(err, &de) {
		out.Status, out.Code, out.Kind = de.Status, de.Code, de.Kind
	}
	return wait, out
}

func (c *Client) send(ctx context.Context, op, token string, u *url.URL, out any) (time.Duration, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return -1, Fail(op, "cannot build the request", nil)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")

	resp, err := c.http.Do(req)
	if err != nil {
		return 0, noAnswer(op, err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		cut := Fail(op, "the answer was cut off", directory.ErrUnavailable)
		cut.Err = err
		return 0, cut
	}
	if len(body) > maxBody {
		return -1, Broken(op, "the answer is too large")
	}
	if resp.StatusCode != http.StatusOK {
		return c.refusal(op, token, resp, body)
	}
	if err := json.Unmarshal(body, out); err != nil {
		odd := Fail(op, "the answer is not the expected JSON", directory.ErrUnavailable)
		odd.Status = resp.StatusCode
		return -1, odd
	}
	return 0, nil
}

func noAnswer(op string, err error) error {
	message := "no answer"
	var ue *url.Error
	if errors.As(err, &ue) && ue.Timeout() {
		message = "no answer in time"
	}
	out := Fail(op, message, directory.ErrUnavailable)
	out.Err = err
	return out
}

func (c *Client) refusal(op, token string, resp *http.Response, body []byte) (time.Duration, error) {
	e := &directory.Error{Op: op, Status: resp.StatusCode, Err: errAnswered}
	if c.cfg.ProviderError != nil {
		code, message := c.cfg.ProviderError(body)
		e.Code, e.Message = clean(code, token), clean(message, token)
	}
	retry := false
	var throttled, again bool
	if c.cfg.Throttled != nil {
		throttled, again = c.cfg.Throttled(resp.StatusCode, e.Code)
	}
	switch status := resp.StatusCode; {
	case throttled:
		retry, e.Kind = again, directory.ErrRateLimited
	case status == http.StatusTooManyRequests:
		retry, e.Kind = true, directory.ErrRateLimited
	case status == http.StatusNotFound:
		if c.cfg.Absent == nil || c.cfg.Absent(e.Code) {
			e.Err = errAbsent
		} else {
			e.Kind = directory.ErrUnavailable
		}
	case status == http.StatusBadRequest && e.Code != "":
		// The provider's own error format: it read the request and calls it wrong. A 400 from anything else on the way says nothing.
		e.Kind = directory.ErrInvalid
	case status == http.StatusUnauthorized || status == http.StatusForbidden:
		e.Kind = directory.ErrNotAllowed
	case status >= http.StatusInternalServerError:
		e.Kind = directory.ErrUnavailable
		retry = status == http.StatusInternalServerError || status == http.StatusBadGateway ||
			status == http.StatusServiceUnavailable || status == http.StatusGatewayTimeout
	}
	if !retry {
		return -1, e
	}
	return retryAfter(resp.Header.Get("Retry-After")), e
}

// clean cuts a provider's text and takes the token out of it, in case the provider echoes the request.
func clean(s, token string) string {
	s = strings.ReplaceAll(s, token, "[token]")
	if len(s) > maxMessage {
		s = strings.ToValidUTF8(s[:maxMessage], "") + "..."
	}
	return s
}

// retryAfter reads Retry-After, in seconds or as a date; 0 when there is none.
func retryAfter(v string) time.Duration {
	if n, err := strconv.ParseInt(v, 10, 32); err == nil && n >= 0 {
		return time.Duration(n) * time.Second
	}
	if t, err := http.ParseTime(v); err == nil {
		return max(time.Until(t), 0)
	}
	return 0
}
