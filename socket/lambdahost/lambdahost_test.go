package lambdahost_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/truvity/atoom/socket/lambdahost"
)

// The method set of aws-lambda-go's lambda.Handler, so that a host starts the handler with lambda.StartHandler.
var _ interface {
	Invoke(ctx context.Context, payload []byte) ([]byte, error)
} = (*lambdahost.Handler)(nil)

// urlEvent is a request to a function URL in payload format 2.0, as Lambda sends it (an API Gateway HTTP API sends the same form).
const urlEvent = `{
  "version": "2.0",
  "routeKey": "$default",
  "rawPath": "/_session/callback",
  "rawQueryString": "code=c1&state=s%201",
  "cookies": ["a=1", "b=2"],
  "headers": {"host": "example.lambda-url.test", "content-type": "application/x-www-form-urlencoded", "x-forwarded-proto": "https", "accept": "text/html,application/json"},
  "queryStringParameters": {"code": "c1", "state": "s 1"},
  "requestContext": {
    "domainName": "example.lambda-url.test",
    "requestId": "r-1",
    "http": {"method": "POST", "path": "/_session/callback", "protocol": "HTTP/1.1", "sourceIp": "192.0.2.7", "userAgent": "test"},
    "time": "17/Dec/2026:12:00:00 +0000",
    "timeEpoch": 1797508800000
  },
  "body": "eD15",
  "isBase64Encoded": true
}`

type seen struct {
	method, uri, path, query, host, cookie, ctype, accept, remote, body string
	length                                                              int64
}

// newHandler makes the Lambda handler of a host's handler h, which answers 404 under /debug/ as a hardened host does (New probes it).
func newHandler(t *testing.T, h http.Handler, jobs map[string]lambdahost.Job) *lambdahost.Handler {
	t.Helper()
	var app http.Handler
	if h != nil {
		app = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasPrefix(r.URL.Path, "/debug/") {
				http.NotFound(w, r)
				return
			}
			h.ServeHTTP(w, r)
		})
	}
	l, err := lambdahost.New(lambdahost.Options{Handler: app, Jobs: jobs})
	if err != nil {
		t.Fatal(err)
	}
	return l
}

type response struct {
	StatusCode      int               `json:"statusCode"`
	Headers         map[string]string `json:"headers"`
	Cookies         []string          `json:"cookies"`
	Body            string            `json:"body"`
	IsBase64Encoded bool              `json:"isBase64Encoded"`
}

func TestAnHTTPEventIsServedByTheHostsHandler(t *testing.T) {
	var got seen
	ran := false
	h := newHandler(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got = seen{method: r.Method, uri: r.RequestURI, path: r.URL.Path, query: r.URL.Query().Get("state"), host: r.Host, cookie: r.Header.Get("Cookie"),
			ctype: r.Header.Get("Content-Type"), accept: r.Header.Get("Accept"), remote: r.RemoteAddr, body: string(b), length: r.ContentLength}
		w.Header().Add("Set-Cookie", "__Host-s=x; Path=/; Secure; HttpOnly")
		w.Header().Add("Set-Cookie", "old=; Max-Age=0")
		w.Header().Add("Vary", "Cookie")
		w.Header().Add("Vary", "Origin")
		w.Header().Set("Location", "/home")
		w.WriteHeader(http.StatusSeeOther)
		w.WriteHeader(http.StatusTeapot) // a second status is ignored, as on a server
		_, _ = w.Write([]byte("see /home"))
	}), map[string]lambdahost.Job{"token.reconcile": func(context.Context) error { ran = true; return nil }})

	out, err := h.Invoke(context.Background(), []byte(urlEvent))
	if err != nil {
		t.Fatal(err)
	}
	if ran {
		t.Fatal("an HTTP event ran a job")
	}
	want := seen{method: http.MethodPost, uri: "/_session/callback?code=c1&state=s%201", path: "/_session/callback", query: "s 1", host: "example.lambda-url.test",
		cookie: "a=1; b=2", ctype: "application/x-www-form-urlencoded", accept: "text/html,application/json", remote: "192.0.2.7:0", body: "x=y", length: 3}
	if got != want {
		t.Fatalf("the request:\n got %+v\nwant %+v", got, want)
	}
	var res response
	if err := json.Unmarshal(out, &res); err != nil {
		t.Fatal(err)
	}
	if res.StatusCode != http.StatusSeeOther || res.Headers["Location"] != "/home" || res.Headers["Vary"] != "Cookie,Origin" ||
		res.Headers["Content-Type"] != "text/plain; charset=utf-8" || res.Body != "see /home" || res.IsBase64Encoded {
		t.Fatalf("the response: %s", out)
	}
	if strings.Join(res.Cookies, "|") != "__Host-s=x; Path=/; Secure; HttpOnly|old=; Max-Age=0" || res.Headers["Set-Cookie"] != "" {
		t.Fatalf("Set-Cookie goes in cookies, one each: %s", out)
	}
}

func TestAnHTTPAnswerThatIsNotUTF8IsBase64(t *testing.T) {
	bin := []byte{0xff, 0x00, 0xfe}
	h := newHandler(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write(bin)
	}), nil)
	ev := `{"version":"2.0","rawPath":"/bin","headers":{},"requestContext":{"domainName":"d.test","http":{"method":"GET"}},"isBase64Encoded":false}`
	out, err := h.Invoke(context.Background(), []byte(ev))
	if err != nil {
		t.Fatal(err)
	}
	var res response
	if err := json.Unmarshal(out, &res); err != nil {
		t.Fatal(err)
	}
	if res.StatusCode != http.StatusOK || !res.IsBase64Encoded || res.Body != base64.StdEncoding.EncodeToString(bin) {
		t.Fatalf("the response: %s", out)
	}
}

func TestAnHTTPEventThatIsNotARequestIsA400(t *testing.T) {
	called := false
	h := newHandler(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true }), nil)
	for name, ev := range map[string]string{
		"a body that is not base64": `{"version":"2.0","rawPath":"/","requestContext":{"http":{"method":"POST"}},"body":"%%%","isBase64Encoded":true}`,
		"a method with a space":     `{"version":"2.0","rawPath":"/","requestContext":{"http":{"method":"GE T"}}}`,
		"a path that is not one":    `{"version":"2.0","rawPath":"no-slash","requestContext":{"http":{"method":"GET"}}}`,
	} {
		out, err := h.Invoke(context.Background(), []byte(ev))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		var res response
		if err := json.Unmarshal(out, &res); err != nil || res.StatusCode != http.StatusBadRequest {
			t.Fatalf("%s: %s", name, out)
		}
	}
	if called {
		t.Fatal("the handler was called for an event that is not a request")
	}
}

func TestAScheduleEventRunsTheNamedJob(t *testing.T) {
	var runs []string
	h := newHandler(t, http.NotFoundHandler(), map[string]lambdahost.Job{
		"token.mint":      func(context.Context) error { runs = append(runs, "mint"); return nil },
		"token.reconcile": func(context.Context) error { runs = append(runs, "reconcile"); return nil },
	})
	out, err := h.Invoke(context.Background(), []byte(`{"type":"atoom.job","job":"token.mint"}`))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(runs, ",") != "mint" || string(out) != `{"job":"token.mint","ok":true}` {
		t.Fatalf("runs %v, answer %s", runs, out)
	}
}

func TestAJobsErrorIsTheInvocationsError(t *testing.T) {
	boom := errors.New("the store is down")
	h := newHandler(t, nil, map[string]lambdahost.Job{"token.mint": func(context.Context) error { return boom }})
	_, err := h.Invoke(context.Background(), []byte(`{"type":"atoom.job","job":"token.mint"}`))
	if !errors.Is(err, boom) {
		t.Fatalf("got %v, want the job's error, so that the scheduler retries", err)
	}
}

func TestAnUnknownJobIsRefusedAndRunsNothing(t *testing.T) {
	ran := false
	h := newHandler(t, http.NotFoundHandler(), map[string]lambdahost.Job{"token.reconcile": func(context.Context) error { ran = true; return nil }})
	for _, ev := range []string{
		`{"type":"atoom.job","job":"token.mint"}`,
		`{"type":"atoom.job","job":""}`,
		`{"type":"atoom.job"}`,
	} {
		_, err := h.Invoke(context.Background(), []byte(ev))
		if !errors.Is(err, lambdahost.ErrUnknownJob) {
			t.Fatalf("%s: got %v, want ErrUnknownJob", ev, err)
		}
	}
	// A job event is that object and nothing else.
	if _, err := h.Invoke(context.Background(), []byte(`{"type":"atoom.job","job":"token.reconcile","at":"now"}`)); err == nil {
		t.Fatal("a job event with another member was taken")
	}
	if ran {
		t.Fatal("a refused event ran a job")
	}
}

func TestAnEventOfAnotherShapeIsRefused(t *testing.T) {
	called, ran := false, false
	h := newHandler(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true }),
		map[string]lambdahost.Job{"token.mint": func(context.Context) error { ran = true; return nil }})
	for name, ev := range map[string]string{
		"not JSON":                         `not json`,
		"a REST API request (payload 1.0)": `{"version":"1.0","resource":"/","path":"/","httpMethod":"GET","requestContext":{"httpMethod":"GET"}}`,
		"an EventBridge rule's event":      `{"version":"0","detail-type":"Scheduled Event","source":"aws.events","detail":{"type":"atoom.job","job":"token.mint"}}`,
		"an authorizer event":              `{"type":"REQUEST","methodArn":"arn","headers":{}}`,
		"an array":                         `[{"type":"atoom.job","job":"token.mint"}]`,
		"two objects":                      `{"type":"atoom.job","job":"token.mint"}{"type":"atoom.job","job":"token.mint"}`,
	} {
		if _, err := h.Invoke(context.Background(), []byte(ev)); !errors.Is(err, lambdahost.ErrUnknownEvent) {
			t.Fatalf("%s: got %v, want ErrUnknownEvent", name, err)
		}
	}
	if called || ran {
		t.Fatal("a refused event reached the handler or a job")
	}
}

func TestAJobEventInAnHTTPBodyIsOnlyABody(t *testing.T) {
	ran := false
	var body string
	h := newHandler(t, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { b, _ := io.ReadAll(r.Body); body = string(b) }),
		map[string]lambdahost.Job{"token.mint": func(context.Context) error { ran = true; return nil }})
	ev := `{"version":"2.0","rawPath":"/","requestContext":{"http":{"method":"POST"}},"body":"{\"type\":\"atoom.job\",\"job\":\"token.mint\"}"}`
	if _, err := h.Invoke(context.Background(), []byte(ev)); err != nil {
		t.Fatal(err)
	}
	if ran || body != `{"type":"atoom.job","job":"token.mint"}` {
		t.Fatalf("a caller of the URL ran a job (%v) or lost its body (%q)", ran, body)
	}
}

func TestAFunctionOfJobsOnlyRefusesHTTP(t *testing.T) {
	h := newHandler(t, nil, map[string]lambdahost.Job{"token.mint": func(context.Context) error { return nil }})
	if _, err := h.Invoke(context.Background(), []byte(urlEvent)); !errors.Is(err, lambdahost.ErrNoHTTP) {
		t.Fatalf("got %v, want ErrNoHTTP", err)
	}
}

func TestNewRefusesWhatWouldServeNothingOrServeDebug(t *testing.T) {
	ok := func(context.Context) error { return nil }
	debug := http.NewServeMux()
	debug.HandleFunc("/debug/pprof/", func(http.ResponseWriter, *http.Request) {})
	for name, o := range map[string]lambdahost.Options{
		"nothing":              {},
		"an empty job name":    {Jobs: map[string]lambdahost.Job{"": ok}},
		"an upper-case name":   {Jobs: map[string]lambdahost.Job{"Token.Mint": ok}},
		"a name with a space":  {Jobs: map[string]lambdahost.Job{"token mint": ok}},
		"a name ending in '.'": {Jobs: map[string]lambdahost.Job{"token.": ok}},
		"a job with no func":   {Jobs: map[string]lambdahost.Job{"token.mint": nil}},
		"a debug endpoint":     {Handler: debug},
	} {
		if _, err := lambdahost.New(o); err == nil {
			t.Fatalf("%s: New took it", name)
		}
	}
}

func TestAJobDeliveredTwiceRunsTwice(t *testing.T) {
	// The handler does not deduplicate: a scheduler's second delivery runs the job again, and the job's own idempotence makes it harmless.
	n := 0
	h := newHandler(t, nil, map[string]lambdahost.Job{"token.mint": func(context.Context) error { n++; return nil }})
	for range 2 {
		if _, err := h.Invoke(context.Background(), []byte(`{"type":"atoom.job","job":"token.mint"}`)); err != nil {
			t.Fatal(err)
		}
	}
	if n != 2 {
		t.Fatalf("%d runs", n)
	}
}

func TestTheInvocationsContextReachesTheHandlerAndTheJob(t *testing.T) {
	type key struct{}
	ctx := context.WithValue(context.Background(), key{}, "inv-1")
	var fromHTTP, fromJob any
	h := newHandler(t, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { fromHTTP = r.Context().Value(key{}) }),
		map[string]lambdahost.Job{"token.mint": func(ctx context.Context) error { fromJob = ctx.Value(key{}); return nil }})
	if _, err := h.Invoke(ctx, []byte(urlEvent)); err != nil {
		t.Fatal(err)
	}
	if _, err := h.Invoke(ctx, []byte(`{"type":"atoom.job","job":"token.mint"}`)); err != nil {
		t.Fatal(err)
	}
	if fromHTTP != "inv-1" || fromJob != "inv-1" {
		t.Fatalf("the context: HTTP %v, job %v", fromHTTP, fromJob)
	}
}
