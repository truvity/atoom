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

// errAbsent marks a refusal that is the API itself saying "there is no such thing". Only refusal sets it: a 404 from anywhere
// else, such as the token endpoint, must never read as an absence.
var errAbsent = errors.New("the API answered not found")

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
	hc := &http.Client{Timeout: defaultTimeout}
	if cfg.HTTPClient != nil {
		c := *cfg.HTTPClient
		hc = &c
	}
	// A redirect is never followed: the token goes to the configured host and nowhere else.
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &Client{cfg: cfg, base: base, http: hc, slots: make(chan struct{}, l.Concurrency)}, nil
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

// Broken is the error of an answer that is not whole.
func Broken(op, message string) error {
	return &directory.Error{Op: op, Message: message, Kind: directory.ErrUnavailable}
}

// NotFound reports whether err is the API's own answer that there is no such thing.
func NotFound(err error) bool {
	return errors.Is(err, errAbsent)
}

// Get reads one JSON document into out. It retries throttling, server errors and lost connections.
func (c *Client) Get(ctx context.Context, op string, u *url.URL, out any) error {
	select {
	case c.slots <- struct{}{}:
	case <-ctx.Done():
		return canceled(ctx, op)
	}
	// The slot is held over the backoff too: a throttled driver must not start other requests in the gap.
	defer func() { <-c.slots }()

	for attempt := 1; ; attempt++ {
		wait, err := c.once(ctx, op, u, out)
		switch {
		case ctx.Err() != nil:
			return canceled(ctx, op)
		case err == nil:
			return nil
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

// once sends the request one time. The returned wait is negative for a failure that is not retried, 0 for one retried after the
// backoff, and the provider's Retry-After otherwise.
func (c *Client) once(ctx context.Context, op string, u *url.URL, out any) (time.Duration, error) {
	token, err := c.cfg.Tokens(ctx)
	if err != nil {
		// A source that itself reads a directory could hand on an absence; it is not one here.
		if errors.Is(err, errAbsent) {
			return -1, &directory.Error{Op: op, Message: "the token source failed"}
		}
		var de *directory.Error
		if errors.As(err, &de) {
			return -1, fmt.Errorf("directory: %s: %w", op, err)
		}
		return -1, &directory.Error{Op: op, Message: "the token source failed", Err: err}
	}
	if token == "" {
		return -1, &directory.Error{Op: op, Message: "the token source gave an empty token"}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return -1, &directory.Error{Op: op, Message: "cannot build the request"}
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
		return 0, &directory.Error{Op: op, Message: "the answer was cut off", Kind: directory.ErrUnavailable, Err: err}
	}
	if len(body) > maxBody {
		return -1, Broken(op, "the answer is too large")
	}
	if resp.StatusCode != http.StatusOK {
		return c.refusal(op, token, resp, body)
	}
	if err := json.Unmarshal(body, out); err != nil {
		return -1, &directory.Error{Op: op, Status: resp.StatusCode, Message: "the answer is not the expected JSON", Kind: directory.ErrUnavailable}
	}
	return 0, nil
}

func noAnswer(op string, err error) error {
	message := "no answer"
	var ue *url.Error
	if errors.As(err, &ue) && ue.Timeout() {
		message = "no answer in time"
	}
	return &directory.Error{Op: op, Message: message, Kind: directory.ErrUnavailable, Err: err}
}

func (c *Client) refusal(op, token string, resp *http.Response, body []byte) (time.Duration, error) {
	e := &directory.Error{Op: op, Status: resp.StatusCode}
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
