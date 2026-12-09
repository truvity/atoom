package driver_test

// The tests of the registry (record 0037, rule 8): selection by name for an in-process driver and for a socket, an unknown name refused
// with the list, settings with an unknown key refused, a binding weaker than required refused at start, a socket that does not answer
// refused at start, and a third party's entry (this package sees only the exported API, as a third party does).

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"

	"github.com/truvity/atoom/common/call"
	"github.com/truvity/atoom/driver"
	keyv1alpha1 "github.com/truvity/atoom/key/gen/atoom/key/v1alpha1"
	"github.com/truvity/atoom/key/gen/atoom/key/v1alpha1/keyv1alpha1connect"
	atoomsocket "github.com/truvity/atoom/socket"
	sourcev1alpha1 "github.com/truvity/atoom/source/gen/atoom/source/v1alpha1"
	"github.com/truvity/atoom/source/gen/atoom/source/v1alpha1/sourcev1alpha1connect"
	storev1alpha1 "github.com/truvity/atoom/store/gen/atoom/store/v1alpha1"
	"github.com/truvity/atoom/store/gen/atoom/store/v1alpha1/storev1alpha1connect"
)

// fakeStore is a store driver that declares what a test says and serves nothing else.
type fakeStore struct {
	storev1alpha1connect.UnimplementedItemServiceHandler
	caps *storev1alpha1.CapabilitiesResponse // nil: Capabilities answers unimplemented
	fail error                               // not nil: Capabilities fails with it
}

func (f *fakeStore) Capabilities(context.Context, *connect.Request[storev1alpha1.CapabilitiesRequest]) (*connect.Response[storev1alpha1.CapabilitiesResponse], error) {
	if f.fail != nil {
		return nil, f.fail
	}
	if f.caps == nil {
		return nil, connect.NewError(connect.CodeUnimplemented, errors.New("no Capabilities"))
	}
	return connect.NewResponse(f.caps), nil
}

func strict() *storev1alpha1.CapabilitiesResponse {
	return &storev1alpha1.CapabilitiesResponse{Store: "fake-strict", TailLog: true, Counter: true, Durability: storev1alpha1.Durability_DURABILITY_STRICT}
}

func lossy() *storev1alpha1.CapabilitiesResponse {
	return &storev1alpha1.CapabilitiesResponse{Store: "fake-lossy", Durability: storev1alpha1.Durability_DURABILITY_LOSSY}
}

type storeClient = storev1alpha1connect.ItemServiceClient

// inProcess is the entry of a driver that is linked: a handler on an in-memory transport, as a driver module's Entry makes one.
// opened and closed count what the registry did with it.
func inProcess(name string, f *fakeStore, opened, closed *atomic.Int32) driver.Entry[storeClient] {
	type settings struct {
		Table string `json:"table"`
	}
	return driver.Entry[storeClient]{
		Name: name,
		Port: "store",
		Open: func(_ context.Context, s driver.Settings) (storeClient, func(), error) {
			if _, err := driver.Decode[settings](s); err != nil {
				return nil, nil, err
			}
			path, h := storev1alpha1connect.NewItemServiceHandler(f)
			hc, stop := atoomsocket.InProcess(path, h)
			opened.Add(1)
			return storev1alpha1connect.NewItemServiceClient(hc, "http://store", call.ClientOptions()...), func() { closed.Add(1); stop() }, nil
		},
	}
}

// serveStore serves f on a UNIX socket in a short temporary directory and returns its path.
func serveStore(t *testing.T, f *fakeStore) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "atoom-driver-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "s")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	path, h := storev1alpha1connect.NewItemServiceHandler(f)
	go func() {
		defer close(done)
		_ = atoomsocket.Serve(ctx, atoomsocket.Config{Socket: sock}, path, h)
	}()
	t.Cleanup(func() { cancel(); <-done })
	for range 200 {
		if _, err := os.Stat(sock); err == nil {
			return sock
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("the fake did not serve")
	return ""
}

func engine(t *testing.T, c storeClient) string {
	t.Helper()
	res, err := c.Capabilities(context.Background(), connect.NewRequest(&storev1alpha1.CapabilitiesRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	return res.Msg.GetStore()
}

func TestSelectsAnInProcessDriverByName(t *testing.T) {
	var opened, closed atomic.Int32
	reg := driver.NewRegistry[storeClient]()
	for _, e := range []driver.Entry[storeClient]{
		inProcess("store-a", &fakeStore{caps: strict()}, &opened, &closed),
		inProcess("store-b", &fakeStore{caps: lossy()}, &opened, &closed),
	} {
		if err := reg.Add(e); err != nil {
			t.Fatal(err)
		}
	}
	if got := strings.Join(reg.Names(), ","); got != "store-a,store-b" {
		t.Fatalf("Names = %q", got)
	}
	ctx := context.Background()
	a, closeA, err := reg.Open(ctx, "store-a", nil, driver.Require{Durability: driver.DurabilityStrict, TailLog: true, Counter: true})
	if err != nil {
		t.Fatal(err)
	}
	if got := engine(t, a); got != "fake-strict" {
		t.Fatalf("store-a is the driver %q", got)
	}
	b, closeB, err := reg.Open(ctx, "store-b", driver.Settings{"table": "x"}, driver.Require{Durability: driver.DurabilityLossy})
	if err != nil {
		t.Fatal(err)
	}
	if got := engine(t, b); got != "fake-lossy" {
		t.Fatalf("store-b is the driver %q", got)
	}
	if opened.Load() != 2 || closed.Load() != 0 {
		t.Fatalf("opened %d and closed %d, want 2 and 0", opened.Load(), closed.Load())
	}
	closeA()
	closeB()
	if closed.Load() != 2 {
		t.Fatalf("closed %d, want 2", closed.Load())
	}
}

func TestSelectsASocketByNameAndByShorthand(t *testing.T) {
	sock := serveStore(t, &fakeStore{caps: strict()})
	reg := driver.NewRegistry[storeClient]()
	if err := reg.Add(driver.Socket("socket", "store", storev1alpha1connect.NewItemServiceClient)); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	c, closeFn, err := reg.Open(ctx, "socket", driver.Settings{"path": sock}, driver.Require{Durability: driver.DurabilityStrict})
	if err != nil {
		t.Fatal(err)
	}
	defer closeFn()
	if got := engine(t, c); got != "fake-strict" {
		t.Fatalf("the socket reached %q", got)
	}
	c2, close2, err := reg.OpenSpec(ctx, "socket:"+sock, nil, driver.Require{TailLog: true, Counter: true})
	if err != nil {
		t.Fatal(err)
	}
	defer close2()
	if got := engine(t, c2); got != "fake-strict" {
		t.Fatalf("the shorthand reached %q", got)
	}
}

func TestAWeakerBindingIsRefusedAtStart(t *testing.T) {
	var opened, closed atomic.Int32
	reg := driver.NewRegistry[storeClient]()
	for _, f := range []struct {
		name string
		f    *fakeStore
	}{
		{"lossy", &fakeStore{caps: lossy()}},
		{"none", &fakeStore{caps: &storev1alpha1.CapabilitiesResponse{Store: "old"}}},
		{"nolog", &fakeStore{caps: &storev1alpha1.CapabilitiesResponse{Store: "nolog", Durability: storev1alpha1.Durability_DURABILITY_STRICT}}},
		{"silent", &fakeStore{}},
		{"plain", &fakeStore{caps: strict()}},
	} {
		if err := reg.Add(inProcess(f.name, f.f, &opened, &closed)); err != nil {
			t.Fatal(err)
		}
	}
	ctx := context.Background()
	for _, tc := range []struct {
		name, binding string
		req           driver.Require
		want          []string // in the message: the binding, the claim and what the driver declared
	}{
		{"lossy", "durable", driver.Require{Binding: "durable", Durability: driver.DurabilityStrict}, []string{`store "lossy"`, `binding "durable"`, `durability "strict"`, `declared "lossy"`}},
		{"none", "", driver.Require{Durability: driver.DurabilityLossy}, []string{`store "none"`, `durability "lossy"`, "declared none"}},
		{"nolog", "", driver.Require{TailLog: true}, []string{"tail_log", "declared tail_log false"}},
		{"nolog", "", driver.Require{Counter: true}, []string{"counter", "declared counter false"}},
		// A store that serves counters and not the key of an add is refused by a host that sends keys (record 0044).
		{"plain", "", driver.Require{CounterIdempotent: true}, []string{"counter_idempotent", "declared counter_idempotent false"}},
		{"silent", "", driver.Require{CounterIdempotent: true}, []string{"counter_idempotent", "declared counter_idempotent false"}},
		// A driver with no Capabilities offers every optional call and declares no durability.
		{"silent", "", driver.Require{Durability: driver.DurabilityLossy}, []string{`store "silent"`, "declared none"}},
	} {
		before := closed.Load()
		_, closeFn, err := reg.Open(ctx, tc.name, nil, tc.req)
		if !errors.Is(err, driver.ErrRefused) {
			t.Fatalf("%s %+v: err = %v, want ErrRefused", tc.name, tc.req, err)
		}
		if closeFn != nil {
			t.Fatalf("%s: a close came back with the refusal", tc.name)
		}
		for _, w := range tc.want {
			if !strings.Contains(err.Error(), w) {
				t.Errorf("%s: %q lacks %q", tc.name, err, w)
			}
		}
		if closed.Load() != before+1 {
			t.Errorf("%s: the refused driver was not closed", tc.name)
		}
	}
	// A driver that does not serve Capabilities passes what it is taken to offer.
	if _, closeFn, err := reg.Open(ctx, "silent", nil, driver.Require{TailLog: true, Counter: true}); err != nil {
		t.Fatalf("silent: %v", err)
	} else {
		closeFn()
	}
}

func TestAnUnknownNameIsRefusedWithTheList(t *testing.T) {
	reg := driver.NewRegistry[storeClient]()
	_, _, err := reg.Open(context.Background(), "store-x", nil, driver.Require{})
	if !errors.Is(err, driver.ErrUnknown) || !strings.Contains(err.Error(), "none is added") {
		t.Fatalf("an empty registry: %v", err)
	}
	var opened, closed atomic.Int32
	_ = reg.Add(inProcess("store-a", &fakeStore{caps: strict()}, &opened, &closed))
	_ = reg.Add(driver.Socket("socket", "store", storev1alpha1connect.NewItemServiceClient))
	_, _, err = reg.Open(context.Background(), "store-x", nil, driver.Require{})
	if !errors.Is(err, driver.ErrUnknown) {
		t.Fatalf("err = %v, want ErrUnknown", err)
	}
	for _, w := range []string{`store driver named "store-x"`, "store-a, socket"} {
		if !strings.Contains(err.Error(), w) {
			t.Errorf("%q lacks %q", err, w)
		}
	}
	if _, _, err := reg.OpenSpec(context.Background(), "store-x:arg", nil, driver.Require{}); !errors.Is(err, driver.ErrUnknown) {
		t.Fatalf("a shorthand of an unknown name: %v", err)
	}
	if opened.Load() != 0 {
		t.Fatal("an unknown name opened a driver")
	}
}

func TestSettingsWithAnUnknownKeyAreRefused(t *testing.T) {
	var opened, closed atomic.Int32
	reg := driver.NewRegistry[storeClient]()
	_ = reg.Add(inProcess("store-a", &fakeStore{caps: strict()}, &opened, &closed))
	_ = reg.Add(driver.Socket("socket", "store", storev1alpha1connect.NewItemServiceClient))
	ctx := context.Background()
	_, _, err := reg.Open(ctx, "store-a", driver.Settings{"table": "ok", "tabel": "typo"}, driver.Require{})
	if !errors.Is(err, driver.ErrSettings) || !strings.Contains(err.Error(), `"tabel"`) {
		t.Fatalf("err = %v, want ErrSettings naming tabel", err)
	}
	if _, _, err = reg.Open(ctx, "store-a", driver.Settings{"table": 7}, driver.Require{}); !errors.Is(err, driver.ErrSettings) {
		t.Fatalf("a value of the wrong type: %v", err)
	}
	if _, _, err = reg.Open(ctx, "socket", driver.Settings{"pth": "/x"}, driver.Require{}); !errors.Is(err, driver.ErrSettings) || !strings.Contains(err.Error(), `"pth"`) {
		t.Fatalf("socket, unknown key: %v", err)
	}
	if _, _, err = reg.Open(ctx, "socket", nil, driver.Require{}); !errors.Is(err, driver.ErrSettings) {
		t.Fatalf("socket, no path: %v", err)
	}
	if _, _, err = reg.OpenSpec(ctx, "socket:/x", driver.Settings{"path": "/y"}, driver.Require{}); !errors.Is(err, driver.ErrSettings) {
		t.Fatalf("path given twice: %v", err)
	}
	if _, _, err = reg.OpenSpec(ctx, "store-a:arg", nil, driver.Require{}); !errors.Is(err, driver.ErrSettings) {
		t.Fatalf("an entry with no shorthand: %v", err)
	}
	if _, _, err = reg.OpenSpec(ctx, "socket:", nil, driver.Require{}); !errors.Is(err, driver.ErrSettings) {
		t.Fatalf("an empty shorthand: %v", err)
	}
	if opened.Load() != 0 {
		t.Fatal("refused settings opened a driver")
	}
}

func TestASocketThatDoesNotAnswerIsRefusedAtStart(t *testing.T) {
	reg := driver.NewRegistry[storeClient]()
	_ = reg.Add(driver.Socket("socket", "store", storev1alpha1connect.NewItemServiceClient))
	gone := filepath.Join(t.TempDir(), "nobody")
	_, _, err := reg.Open(context.Background(), "socket", driver.Settings{"path": gone}, driver.Require{Binding: "durable"})
	if !errors.Is(err, driver.ErrUnreachable) {
		t.Fatalf("a missing socket: %v", err)
	}
	for _, w := range []string{`store "socket"`, `binding "durable"`, "does not answer"} {
		if !strings.Contains(err.Error(), w) {
			t.Errorf("%q lacks %q", err, w)
		}
	}
	// A socket that is there and whose driver fails Capabilities is refused the same way, at start.
	sock := serveStore(t, &fakeStore{fail: connect.NewError(connect.CodeUnavailable, errors.New("backend down"))})
	_, _, err = reg.Open(context.Background(), "socket", driver.Settings{"path": sock}, driver.Require{})
	if !errors.Is(err, driver.ErrUnreachable) || !strings.Contains(err.Error(), "does not answer Capabilities") {
		t.Fatalf("a driver whose Capabilities fails: %v", err)
	}
}

func TestAnEntryThatFailsToOpenIsUnreachable(t *testing.T) {
	reg := driver.NewRegistry[storeClient]()
	_ = reg.Add(driver.Entry[storeClient]{Name: "broken", Port: "store", Open: func(context.Context, driver.Settings) (storeClient, func(), error) {
		return nil, nil, errors.New("no such database")
	}})
	_, _, err := reg.Open(context.Background(), "broken", nil, driver.Require{})
	if !errors.Is(err, driver.ErrUnreachable) || !strings.Contains(err.Error(), "no such database") {
		t.Fatalf("err = %v", err)
	}
}

func TestARequirementOfAnotherPortIsAMistake(t *testing.T) {
	var opened, closed atomic.Int32
	reg := driver.NewRegistry[storeClient]()
	_ = reg.Add(inProcess("store-a", &fakeStore{caps: strict()}, &opened, &closed))
	_, _, err := reg.Open(context.Background(), "store-a", nil, driver.Require{Purposes: []string{"signing"}})
	if !errors.Is(err, driver.ErrSettings) || opened.Load() != 0 {
		t.Fatalf("err = %v, opened %d", err, opened.Load())
	}
	// A port with no Capabilities cannot be held to a requirement, so one is refused and none is checked.
	type blobClient interface{ Nothing() }
	blobs := driver.NewRegistry[blobClient]()
	_ = blobs.Add(driver.Entry[blobClient]{Name: "blob-x", Port: "blob", Open: func(context.Context, driver.Settings) (blobClient, func(), error) { return nil, nil, nil }})
	if _, _, err = blobs.Open(context.Background(), "blob-x", nil, driver.Require{Counter: true}); !errors.Is(err, driver.ErrSettings) {
		t.Fatalf("blob with a requirement: %v", err)
	}
	if _, _, err = blobs.Open(context.Background(), "blob-x", nil, driver.Require{}); err != nil {
		t.Fatalf("blob with none: %v", err)
	}
}

func TestAddRefusesWhatCannotBeBound(t *testing.T) {
	open := func(context.Context, driver.Settings) (storeClient, func(), error) { return nil, nil, nil }
	reg := driver.NewRegistry[storeClient]()
	for _, e := range []driver.Entry[storeClient]{
		{Port: "store", Open: open},
		{Name: "a:b", Port: "store", Open: open},
		{Name: "a", Open: open},
		{Name: "a", Port: "store"},
	} {
		if err := reg.Add(e); !errors.Is(err, driver.ErrSettings) {
			t.Errorf("Add(%+v) = %v", e.Name, err)
		}
	}
	if err := reg.Add(driver.Entry[storeClient]{Name: "a", Port: "store", Open: open}); err != nil {
		t.Fatal(err)
	}
	if err := reg.Add(driver.Entry[storeClient]{Name: "a", Port: "store", Open: open}); !errors.Is(err, driver.ErrSettings) {
		t.Errorf("a name twice: %v", err)
	}
	if err := reg.Add(driver.Entry[storeClient]{Name: "b", Port: "key", Open: open}); !errors.Is(err, driver.ErrSettings) {
		t.Errorf("another port: %v", err)
	}
}

// fakeKey declares purposes, and a source its watch.
type fakeKey struct {
	keyv1alpha1connect.UnimplementedKeyStoreServiceHandler
	purposes []string
	attests  bool
}

func (f *fakeKey) Capabilities(context.Context, *connect.Request[keyv1alpha1.CapabilitiesRequest]) (*connect.Response[keyv1alpha1.CapabilitiesResponse], error) {
	res := &keyv1alpha1.CapabilitiesResponse{Store: "fake-key", Attests: f.attests}
	for _, p := range f.purposes {
		res.Purposes = append(res.Purposes, &keyv1alpha1.PurposeInfo{Name: p})
	}
	return connect.NewResponse(res), nil
}

type fakeSource struct {
	sourcev1alpha1connect.UnimplementedSourceServiceHandler
	watch sourcev1alpha1.Watch
}

func (f *fakeSource) Capabilities(context.Context, *connect.Request[sourcev1alpha1.CapabilitiesRequest]) (*connect.Response[sourcev1alpha1.CapabilitiesResponse], error) {
	return connect.NewResponse(&sourcev1alpha1.CapabilitiesResponse{Watch: f.watch}), nil
}

// thirdParty is an entry as a module outside atoom would export it: the registry gives it no privilege that atoom's own entries lack.
func thirdParty[C any](name, port string, newClient func(connect.HTTPClient, string, ...connect.ClientOption) C, mount func() (string, http.Handler)) driver.Entry[C] {
	return driver.Entry[C]{Name: name, Port: port, Open: func(context.Context, driver.Settings) (C, func(), error) {
		path, h := mount()
		hc, stop := atoomsocket.InProcess(path, h)
		return newClient(hc, "http://"+port, call.ClientOptions()...), stop, nil
	}}
}

func TestAKeyBindingIsHeldToItsPurposes(t *testing.T) {
	f := &fakeKey{purposes: []string{"signing", "sealing"}}
	reg := driver.NewRegistry[keyv1alpha1connect.KeyStoreServiceClient]()
	if err := reg.Add(thirdParty("key-fake", "key", keyv1alpha1connect.NewKeyStoreServiceClient, func() (string, http.Handler) {
		return keyv1alpha1connect.NewKeyStoreServiceHandler(f)
	})); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, closeFn, err := reg.Open(ctx, "key-fake", nil, driver.Require{Purposes: []string{"signing"}}); err != nil {
		t.Fatal(err)
	} else {
		closeFn()
	}
	_, _, err := reg.Open(ctx, "key-fake", nil, driver.Require{Binding: "sessions", Purposes: []string{"signing", "wrapping"}})
	if !errors.Is(err, driver.ErrRefused) {
		t.Fatalf("err = %v, want ErrRefused", err)
	}
	for _, w := range []string{`key "key-fake"`, `binding "sessions"`, "[signing, wrapping]", "[signing, sealing]"} {
		if !strings.Contains(err.Error(), w) {
			t.Errorf("%q lacks %q", err, w)
		}
	}
	if _, _, err = reg.Open(ctx, "key-fake", nil, driver.Require{Attests: true}); !errors.Is(err, driver.ErrRefused) {
		t.Fatalf("attestation: %v", err)
	}
}

func TestASourceBindingIsHeldToItsWatch(t *testing.T) {
	f := &fakeSource{watch: sourcev1alpha1.Watch_POLL}
	reg := driver.NewRegistry[sourcev1alpha1connect.SourceServiceClient]()
	if err := reg.Add(thirdParty("source-fake", "source", sourcev1alpha1connect.NewSourceServiceClient, func() (string, http.Handler) {
		return sourcev1alpha1connect.NewSourceServiceHandler(f)
	})); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, closeFn, err := reg.Open(ctx, "source-fake", nil, driver.Require{Watch: []string{"POLL", "NOTIFY"}}); err != nil {
		t.Fatal(err)
	} else {
		closeFn()
	}
	if _, _, err := reg.Open(ctx, "source-fake", nil, driver.Require{Watch: []string{"NOTIFY"}}); !errors.Is(err, driver.ErrRefused) || !strings.Contains(err.Error(), `declared "POLL"`) {
		t.Fatalf("err = %v", err)
	}
}

func TestDecodeIsStrict(t *testing.T) {
	type s struct {
		A string `json:"a"`
	}
	if got, err := driver.Decode[s](nil); err != nil || got.A != "" {
		t.Fatalf("nil settings: %v %v", got, err)
	}
	if got, err := driver.Decode[s](driver.Settings{"a": "x"}); err != nil || got.A != "x" {
		t.Fatalf("a: %v %v", got, err)
	}
	if _, err := driver.Decode[s](driver.Settings{"a": "x", "b": 1}); !errors.Is(err, driver.ErrSettings) || !strings.Contains(err.Error(), `"b"`) {
		t.Fatalf("unknown key: %v", err)
	}
}
