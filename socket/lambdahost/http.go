package lambdahost

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net"
	"net/http"
	"net/url"
	"strings"
	"unicode/utf8"
)

// httpEvent is the request of payload format 2.0, as a function URL and an API Gateway HTTP API send it: the members this adapter reads.
type httpEvent struct {
	RawPath         string            `json:"rawPath"`
	RawQueryString  string            `json:"rawQueryString"`
	Cookies         []string          `json:"cookies"`
	Headers         map[string]string `json:"headers"`
	Body            string            `json:"body"`
	IsBase64Encoded bool              `json:"isBase64Encoded"`
	RequestContext  struct {
		DomainName string `json:"domainName"`
		HTTP       struct {
			Method   string `json:"method"`
			SourceIP string `json:"sourceIp"`
		} `json:"http"`
	} `json:"requestContext"`
}

// httpResult is the response of payload format 2.0.
type httpResult struct {
	StatusCode      int               `json:"statusCode"`
	Headers         map[string]string `json:"headers,omitempty"`
	Cookies         []string          `json:"cookies,omitempty"`
	Body            string            `json:"body"`
	IsBase64Encoded bool              `json:"isBase64Encoded"`
}

// serveHTTP turns the event into a request, serves it with the host's handler, and turns the answer into the response. An event that
// cannot be made into a request is answered 400, as a server answers a request it cannot read.
func (h *Handler) serveHTTP(ctx context.Context, payload []byte) ([]byte, error) {
	var ev httpEvent
	if err := json.Unmarshal(payload, &ev); err != nil {
		return json.Marshal(plain(http.StatusBadRequest))
	}
	req, ok := request(ctx, &ev)
	if !ok {
		return json.Marshal(plain(http.StatusBadRequest))
	}
	w := &writer{header: http.Header{}}
	h.handler.ServeHTTP(w, req)
	return json.Marshal(w.result())
}

func plain(status int) httpResult {
	return httpResult{StatusCode: status, Headers: map[string]string{"Content-Type": "text/plain; charset=utf-8"}, Body: http.StatusText(status) + "\n"}
}

// request is the http.Request of an event, with the invocation's context.
func request(ctx context.Context, ev *httpEvent) (*http.Request, bool) {
	body := []byte(ev.Body)
	if ev.IsBase64Encoded {
		b, err := base64.StdEncoding.DecodeString(ev.Body)
		if err != nil {
			return nil, false
		}
		body = b
	}
	path := ev.RawPath
	if path == "" {
		path = "/"
	}
	uri := path
	if ev.RawQueryString != "" {
		uri += "?" + ev.RawQueryString
	}
	// As a server reads the target of a request: a path that starts with "//" is a path, not an authority.
	u, err := url.ParseRequestURI(uri)
	if err != nil {
		return nil, false
	}
	req, err := http.NewRequestWithContext(ctx, ev.RequestContext.HTTP.Method, "/", bytes.NewReader(body))
	if err != nil {
		return nil, false
	}
	req.URL = u
	req.RequestURI = uri
	for k, v := range ev.Headers {
		req.Header.Set(k, v)
	}
	if len(ev.Cookies) > 0 {
		req.Header.Set("Cookie", strings.Join(ev.Cookies, "; "))
	}
	req.Header.Del("Content-Length")
	req.ContentLength = int64(len(body))
	req.Host = req.Header.Get("Host")
	if req.Host == "" {
		req.Host = ev.RequestContext.DomainName
	}
	req.Header.Del("Host")
	if ip := ev.RequestContext.HTTP.SourceIP; ip != "" {
		req.RemoteAddr = net.JoinHostPort(ip, "0")
	}
	return req, true
}

// writer keeps the handler's answer in memory: Lambda sends the response whole.
type writer struct {
	header http.Header
	status int
	body   bytes.Buffer
}

func (w *writer) Header() http.Header { return w.header }

func (w *writer) WriteHeader(status int) {
	if w.status != 0 || status < 200 {
		return // the first final status counts, as on a server; an informational one is not sent
	}
	w.status = status
}

func (w *writer) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.WriteHeader(http.StatusOK)
	}
	return w.body.Write(b)
}

// Flush is a no-op: the response is sent whole when the handler returns.
func (w *writer) Flush() {}

func (w *writer) result() httpResult {
	status := w.status
	if status == 0 {
		status = http.StatusOK
	}
	body := w.body.Bytes()
	if len(body) > 0 && w.header.Get("Content-Type") == "" {
		// As net/http's server does for a handler that sets none.
		w.header.Set("Content-Type", http.DetectContentType(body))
	}
	r := httpResult{StatusCode: status}
	for k, vs := range w.header {
		if k == "Set-Cookie" {
			r.Cookies = append(r.Cookies, vs...)
			continue
		}
		if len(vs) == 0 {
			continue
		}
		if r.Headers == nil {
			r.Headers = map[string]string{}
		}
		r.Headers[k] = strings.Join(vs, ",")
	}
	if utf8.Valid(body) {
		r.Body = string(body)
	} else {
		r.Body = base64.StdEncoding.EncodeToString(body)
		r.IsBase64Encoded = true
	}
	return r
}
