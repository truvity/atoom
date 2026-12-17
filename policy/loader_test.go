package policy

import (
	"context"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/cedar-policy/cedar-go/types"
	"google.golang.org/protobuf/types/known/durationpb"

	"github.com/truvity/atoom/socket"
	sourcev1alpha1 "github.com/truvity/atoom/source/gen/atoom/source/v1alpha1"
	"github.com/truvity/atoom/source/gen/atoom/source/v1alpha1/sourcev1alpha1connect"
)

// fakeSource is a source with one name, served in-process: a document that the test replaces, a version label per document, and a
// watch that says when it changed.
type fakeSource struct {
	sourcev1alpha1connect.UnimplementedSourceServiceHandler
	watch     sourcev1alpha1.Watch
	pollAfter time.Duration

	mu      sync.Mutex
	doc     []byte
	version int
	down    bool
	reads   int
	changed chan struct{}
}

func newFakeSource(watch sourcev1alpha1.Watch) *fakeSource {
	return &fakeSource{watch: watch, changed: make(chan struct{}, 16)}
}

func (f *fakeSource) set(doc []byte) {
	f.mu.Lock()
	f.doc, f.version = doc, f.version+1
	f.mu.Unlock()
	select {
	case f.changed <- struct{}{}:
	default:
	}
}

func (f *fakeSource) setDown(down bool) {
	f.mu.Lock()
	f.down = down
	f.mu.Unlock()
}

func (f *fakeSource) Capabilities(context.Context, *connect.Request[sourcev1alpha1.CapabilitiesRequest]) (*connect.Response[sourcev1alpha1.CapabilitiesResponse], error) {
	return connect.NewResponse(&sourcev1alpha1.CapabilitiesResponse{Watch: f.watch}), nil
}

func (f *fakeSource) Read(_ context.Context, req *connect.Request[sourcev1alpha1.ReadRequest]) (*connect.Response[sourcev1alpha1.ReadResponse], error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reads++
	if f.down {
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("down"))
	}
	if req.Msg.GetName() != DefaultName || f.doc == nil {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("no such name"))
	}
	label := fmt.Sprintf("v%d", f.version)
	resp := &sourcev1alpha1.ReadResponse{Version: label}
	if f.pollAfter > 0 {
		resp.PollAfter = durationpb.New(f.pollAfter)
	}
	if req.Msg.GetIfNoneMatch() == label {
		resp.Unchanged = true
	} else {
		resp.Data = f.doc
	}
	return connect.NewResponse(resp), nil
}

func (f *fakeSource) Watch(ctx context.Context, req *connect.Request[sourcev1alpha1.SourceWatchRequest], s *connect.ServerStream[sourcev1alpha1.SourceWatchResponse]) error {
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-f.changed:
			if err := s.Send(&sourcev1alpha1.SourceWatchResponse{Name: req.Msg.GetName()}); err != nil {
				return err
			}
		}
	}
}

func (f *fakeSource) readCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.reads
}

func (f *fakeSource) client(t *testing.T) sourcev1alpha1connect.SourceServiceClient {
	t.Helper()
	hc, stop := socket.InProcess(sourcev1alpha1connect.NewSourceServiceHandler(f))
	t.Cleanup(stop)
	return sourcev1alpha1connect.NewSourceServiceClient(hc, "http://source")
}

// jws wraps a payload in the shape of a JWS in the general serialisation, as a source that still serves a signed document would. The
// signature is not one: the loader refuses the shape before anything else.
func jws(t *testing.T, payload []byte) []byte {
	t.Helper()
	p64 := base64.RawURLEncoding.EncodeToString(payload)
	doc, err := json.Marshal(map[string]any{
		"payload":    p64,
		"signatures": []map[string]string{{"protected": "eyJhbGciOiJFUzM4NCJ9", "signature": "AAAA"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return doc
}

const testSchema = `entity User; entity Route; action "GET" appliesTo { principal: [User], resource: [Route] };`

func bundleOf(t *testing.T, policies map[string]string) []byte {
	t.Helper()
	b, err := json.Marshal(map[string]any{"schema": testSchema, "policies": policies})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

var (
	permitAll  = map[string]string{"all": `permit (principal, action, resource);`}
	permitNone = map[string]string{"none": `forbid (principal, action, resource);`}
)

func sha384hex(b []byte) string {
	d := sha512.Sum384(b)
	return hex.EncodeToString(d[:])
}

func allowed(t *testing.T, l *Loader) bool {
	t.Helper()
	d, err := l.Decide(Request{
		Principal: types.NewEntityUID("User", "alice"),
		Action:    types.NewEntityUID("Action", "GET"),
		Resource:  types.NewEntityUID("Route", "home"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if d.Digest != l.Current().Digest() {
		t.Fatal("the decision does not carry the digest of the set in force")
	}
	return d.Allow
}

type outcomes struct {
	mu  sync.Mutex
	all []Outcome
}

func (o *outcomes) add(x Outcome) {
	o.mu.Lock()
	o.all = append(o.all, x)
	o.mu.Unlock()
}

func (o *outcomes) list() []Outcome {
	o.mu.Lock()
	defer o.mu.Unlock()
	return append([]Outcome(nil), o.all...)
}

func TestLoadsAPlainDocument(t *testing.T) {
	src := newFakeSource(sourcev1alpha1.Watch_NONE)
	doc := bundleOf(t, permitAll)
	src.set(doc)
	l, err := New(t.Context(), Options{Source: src.client(t)})
	if err != nil {
		t.Fatal(err)
	}
	if !allowed(t, l) {
		t.Fatal("the plain bundle does not permit")
	}
	if got, want := l.Current().Digest(), sha384hex(doc); got != want {
		t.Fatalf("digest %s, want the SHA-384 of the bytes %s", got, want)
	}
	if got, want := l.Current().String(), "policy set sha384 "+sha384hex(doc); got != want {
		t.Fatalf("the set is named %q, want %q", got, want)
	}
}

func TestColdStartRefusesWithoutAValidSet(t *testing.T) {
	cases := []struct {
		name string
		doc  []byte
	}{
		{"no document", nil},
		{"a signed document", jws(t, bundleOf(t, permitAll))},
		{"a bundle that does not compile", bundleOf(t, map[string]string{"bad": "permit ("})},
		{"not an object", []byte(`["a"]`)},
		{"not JSON", []byte(`not json`)},
		{"an unknown member", []byte(`{"schema":"x","policies":{},"extra":1}`)},
		{"a duplicate member", []byte(`{"schema":"x","policies":{},"policies":{}}`)},
		{"too large", make([]byte, MaxDocument+1)},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			src := newFakeSource(sourcev1alpha1.Watch_NONE)
			if c.doc != nil {
				src.set(c.doc)
			}
			l, err := New(t.Context(), Options{Source: src.client(t)})
			if err == nil || l != nil {
				t.Fatalf("started with %v", l.Current())
			}
		})
	}
}

func TestASignedDocumentIsNotPlain(t *testing.T) {
	src := newFakeSource(sourcev1alpha1.Watch_NONE)
	src.set(jws(t, bundleOf(t, permitAll)))
	_, err := New(t.Context(), Options{Source: src.client(t)})
	if !errors.Is(err, ErrNotPlain) {
		t.Fatalf("a JWS: %v", err)
	}
	if !strings.Contains(err.Error(), "not a plain document") {
		t.Fatalf("the refusal does not say so: %v", err)
	}
	src.set(make([]byte, MaxDocument+1))
	if _, err := New(t.Context(), Options{Source: src.client(t)}); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("a document over the bound: %v", err)
	}
}

func TestReloadRules(t *testing.T) {
	src := newFakeSource(sourcev1alpha1.Watch_NONE)
	first := bundleOf(t, permitAll)
	src.set(first)
	var seen outcomes
	l, err := New(t.Context(), Options{Source: src.client(t), OnReload: seen.add})
	if err != nil {
		t.Fatal(err)
	}
	if l.Current().Digest() != sha384hex(first) || !allowed(t, l) {
		t.Fatalf("the start: %v", l.Current())
	}
	ctx := t.Context()

	if out := l.Reload(ctx); out.Result != Unchanged {
		t.Fatalf("the same version: %v", out.Result)
	}

	second := bundleOf(t, permitNone)
	src.set(second)
	if out := l.Reload(ctx); out.Result != Applied || out.Digest != sha384hex(second) || allowed(t, l) {
		t.Fatalf("a new document: %+v", out)
	}

	// A refused document leaves the set in force, whatever the reason.
	refused := []struct {
		name string
		doc  []byte
		want func(error) bool
	}{
		{"a signed document", jws(t, first), func(err error) bool { return errors.Is(err, ErrNotPlain) }},
		{"not JSON", []byte(`not json`), func(err error) bool {
			var f *Fault
			return errors.As(err, &f) && f.Class == ClassPayload
		}},
		{"a bundle that fails validation", bundleOf(t, map[string]string{"x": `permit (principal, action, resource) when { principal.nope };`}), func(err error) bool {
			var f *Fault
			return errors.As(err, &f) && f.Class == ClassValidation && f.ID == "x"
		}},
		{"too large", make([]byte, MaxDocument+1), func(err error) bool { return errors.Is(err, ErrTooLarge) }},
	}
	for _, r := range refused {
		src.set(r.doc)
		out := l.Reload(ctx)
		if out.Result != Rejected || !r.want(out.Err) {
			t.Fatalf("%s: %+v", r.name, out)
		}
		if out.Digest != sha384hex(second) || allowed(t, l) {
			t.Fatalf("%s: the set in force changed: %+v", r.name, out)
		}
	}

	// The same bytes under a new version label are the set in force.
	src.set(second)
	if out := l.Reload(ctx); out.Result != Unchanged {
		t.Fatalf("the same document again: %+v", out)
	}

	src.setDown(true)
	if out := l.Reload(ctx); out.Result != Unavailable || out.Digest != sha384hex(second) {
		t.Fatalf("a source that is down: %+v", out)
	}
	src.setDown(false)

	// No seq floor: the document before replaces the set again.
	src.set(first)
	if out := l.Reload(ctx); out.Result != Applied || out.Digest != sha384hex(first) || !allowed(t, l) {
		t.Fatalf("the document before: %+v", out)
	}

	got := seen.list()
	want := []Result{Applied, Applied, Rejected, Rejected, Rejected, Rejected, Unavailable, Applied}
	if len(got) != len(want) {
		t.Fatalf("OnReload saw %d outcomes, want %d: %+v", len(got), len(want), got)
	}
	for i := range want {
		if got[i].Result != want[i] {
			t.Fatalf("OnReload %d: %v, want %v", i, got[i].Result, want[i])
		}
	}
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestRunFollowsTheSource(t *testing.T) {
	for _, w := range []sourcev1alpha1.Watch{sourcev1alpha1.Watch_NOTIFY, sourcev1alpha1.Watch_POLL} {
		t.Run(w.String(), func(t *testing.T) {
			src := newFakeSource(w)
			src.pollAfter = 10 * time.Millisecond
			src.set(bundleOf(t, permitAll))
			l, err := New(t.Context(), Options{Source: src.client(t), MinInterval: 10 * time.Millisecond})
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			done := make(chan error, 1)
			go func() { done <- l.Run(ctx) }()

			// Decisions go on while the set is swapped under them.
			stop := make(chan struct{})
			var wg sync.WaitGroup
			wg.Go(func() {
				for {
					select {
					case <-stop:
						return
					default:
						if _, err := l.Decide(Request{
							Principal: types.NewEntityUID("User", "alice"),
							Action:    types.NewEntityUID("Action", "GET"),
							Resource:  types.NewEntityUID("Route", "home"),
						}); err != nil {
							t.Error(err)
							return
						}
					}
				}
			})
			second := bundleOf(t, permitNone)
			src.set(second)
			waitFor(t, "the new set", func() bool { return l.Current().Digest() == sha384hex(second) })
			src.set(bundleOf(t, map[string]string{"bad": "permit ("}))
			fourth := bundleOf(t, map[string]string{"again": `permit (principal, action, resource);`})
			src.set(fourth)
			waitFor(t, "the set after a refused one", func() bool { return l.Current().Digest() == sha384hex(fourth) })
			close(stop)
			wg.Wait()
			cancel()
			if err := <-done; err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestRunRespectsTheMinimumInterval(t *testing.T) {
	src := newFakeSource(sourcev1alpha1.Watch_NOTIFY)
	src.set(bundleOf(t, permitAll))
	l, err := New(t.Context(), Options{Source: src.client(t), MinInterval: 200 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go func() { _ = l.Run(ctx) }()
	before := src.readCount()
	for i := range 10 {
		src.set(bundleOf(t, map[string]string{fmt.Sprintf("p%d", i): `permit (principal, action, resource);`}))
	}
	time.Sleep(500 * time.Millisecond)
	// Eleven changes in half a second at a minimum interval of 200 ms: a few reads, not one for each change.
	if n := src.readCount() - before; n > 5 {
		t.Fatalf("%d reads in 500 ms at a minimum interval of 200 ms", n)
	}
}

func TestRunReturnsForASourceThatNeverChanges(t *testing.T) {
	src := newFakeSource(sourcev1alpha1.Watch_NONE)
	src.set(bundleOf(t, permitAll))
	l, err := New(t.Context(), Options{Source: src.client(t)})
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Run(t.Context()); err != nil {
		t.Fatal(err)
	}
}

func TestOptionsAreChecked(t *testing.T) {
	if _, err := New(t.Context(), Options{}); err == nil {
		t.Fatal("no source")
	}
}
