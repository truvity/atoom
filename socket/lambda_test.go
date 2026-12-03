package socket_test

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/truvity/atoom/socket"
)

func TestLambdaArgsEnv(t *testing.T) {
	if got := socket.LambdaArgsEnv("key-awskms"); got != "ATOOM_KEY_AWSKMS_ARGS" {
		t.Fatalf("LambdaArgsEnv = %q", got)
	}
}

func TestLambdaExtensionArgs(t *testing.T) {
	env := func(v string) func(string) string {
		return func(k string) string {
			if k == "ATOOM_STORE_MEMORY_ARGS" {
				return v
			}
			return ""
		}
	}
	for _, tc := range []struct {
		name, value string
		args        []string
		path        string
	}{
		{"unset: the default socket", "", []string{"--socket", "/tmp/atoom/store-memory.sock"}, "/tmp/atoom/store-memory.sock"},
		{"flags and the default socket", `["--allow-uid","1001"]`, []string{"--allow-uid", "1001", "--socket", "/tmp/atoom/store-memory.sock"}, "/tmp/atoom/store-memory.sock"},
		{"a socket of the array", `["--socket","/tmp/s.sock"]`, []string{"--socket", "/tmp/s.sock"}, "/tmp/s.sock"},
		{"a socket with =", `["--socket=/tmp/s.sock"]`, []string{"--socket=/tmp/s.sock"}, "/tmp/s.sock"},
		{"a Go single dash", `["-socket","/tmp/s.sock"]`, []string{"-socket", "/tmp/s.sock"}, "/tmp/s.sock"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args, path, err := socket.LambdaExtensionArgs("store-memory", env(tc.value))
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(args, tc.args) || path != tc.path {
				t.Fatalf("got %q on %q, want %q on %q", args, path, tc.args, tc.path)
			}
		})
	}
	for _, bad := range []string{`--socket /x`, `{"socket":"/x"}`, `[1]`, `["--socket"]`} {
		if _, _, err := socket.LambdaExtensionArgs("store-memory", env(bad)); err == nil {
			t.Errorf("%s: accepted", bad)
		}
	}
}

// fakeAPI is a stand-in for Lambda's Extensions API: it records the registration and answers the first next with SHUTDOWN.
type fakeAPI struct {
	registered atomic.Bool
	name       atomic.Value
	refuse     bool
}

func (f *fakeAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.Method == http.MethodPost && r.URL.Path == "/2020-01-01/extension/register":
		body, _ := io.ReadAll(r.Body)
		if f.refuse || string(body) != `{"events":["SHUTDOWN"]}` {
			http.Error(w, "no", http.StatusForbidden)
			return
		}
		f.name.Store(r.Header.Get("Lambda-Extension-Name"))
		f.registered.Store(true)
		w.Header().Set("Lambda-Extension-Identifier", "ext-1")
		_, _ = io.WriteString(w, `{"functionName":"f","functionVersion":"$LATEST","handler":"h"}`)
	case r.Method == http.MethodGet && r.URL.Path == "/2020-01-01/extension/event/next":
		if r.Header.Get("Lambda-Extension-Identifier") != "ext-1" {
			http.Error(w, "who", http.StatusForbidden)
			return
		}
		_, _ = io.WriteString(w, `{"eventType":"SHUTDOWN","shutdownReason":"SPINDOWN","deadlineMs":1}`)
	default:
		http.NotFound(w, r)
	}
}

func TestRunLambdaExtensionRegistersOnceTheSocketAnswers(t *testing.T) {
	api := &fakeAPI{}
	srv := httptest.NewServer(api)
	defer srv.Close()
	path := filepath.Join(shortDir(t), "d.sock")
	stopped := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- socket.RunLambdaExtension(t.Context(), strings.TrimPrefix(srv.URL, "http://"), "atoom-store-memory", path, func() { close(stopped) })
	}()
	time.Sleep(150 * time.Millisecond)
	if api.registered.Load() {
		t.Fatal("registered before the socket answered")
	}
	l, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	select {
	case <-stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("no stop on SHUTDOWN")
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if got := api.name.Load(); got != "atoom-store-memory" {
		t.Fatalf("Lambda-Extension-Name = %v", got)
	}
}

func TestRunLambdaExtensionRefused(t *testing.T) {
	srv := httptest.NewServer(&fakeAPI{refuse: true})
	defer srv.Close()
	path := filepath.Join(shortDir(t), "d.sock")
	l, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	err = socket.RunLambdaExtension(t.Context(), strings.TrimPrefix(srv.URL, "http://"), "atoom-x", path, func() { t.Error("stopped") })
	if err == nil || !strings.Contains(err.Error(), "register") {
		t.Fatalf("err = %v", err)
	}
}

func TestRunLambdaExtensionEndsWithItsContext(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	err := socket.RunLambdaExtension(ctx, "127.0.0.1:1", "atoom-x", filepath.Join(shortDir(t), "none.sock"), func() {})
	if err == nil {
		t.Fatal("no error without a socket")
	}
}

func TestLambdaMainWithoutTheAPIRunsAsAProgram(t *testing.T) {
	t.Setenv(socket.LambdaRuntimeAPIEnv, "")
	var got []string
	code := socket.LambdaMain([]string{"atoom-x", "version"}, []string{"serve"}, io.Discard, func(a []string) int { got = a; return 7 })
	if code != 7 || !slices.Equal(got, []string{"version"}) {
		t.Fatalf("code %d, args %q", code, got)
	}
	// Arguments mean a program even where the API is set: Lambda starts an extension with none.
	t.Setenv(socket.LambdaRuntimeAPIEnv, "127.0.0.1:1")
	code = socket.LambdaMain([]string{"atoom-x", "serve", "--socket", "/x"}, []string{"serve"}, io.Discard, func(a []string) int { got = a; return 0 })
	if code != 0 || !slices.Equal(got, []string{"serve", "--socket", "/x"}) {
		t.Fatalf("code %d, args %q", code, got)
	}
}

// The whole mode, as Lambda drives it: no argument, the API in the environment, the flags in ATOOM_<ID>_ARGS, and the program stopped by
// SIGTERM on SHUTDOWN as a thin main is.
func TestLambdaMainAsAnExtension(t *testing.T) {
	api := &fakeAPI{}
	srv := httptest.NewServer(api)
	defer srv.Close()
	path := filepath.Join(shortDir(t), "e.sock")
	t.Setenv(socket.LambdaRuntimeAPIEnv, strings.TrimPrefix(srv.URL, "http://"))
	t.Setenv("ATOOM_STORE_TEST_ARGS", `["--socket","`+path+`","--allow-uid","1001"]`)
	var got []string
	code := socket.LambdaMain([]string{"/opt/extensions/atoom-store-test"}, []string{"serve"}, io.Discard, func(a []string) int {
		got = a
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM)
		defer stop()
		l, err := net.Listen("unix", path)
		if err != nil {
			t.Error(err)
			return 1
		}
		defer func() { _ = l.Close() }()
		select {
		case <-ctx.Done():
			return 0
		case <-time.After(10 * time.Second):
			t.Error("no SIGTERM on SHUTDOWN")
			return 1
		}
	})
	if code != 0 {
		t.Fatalf("code %d", code)
	}
	if !slices.Equal(got, []string{"serve", "--socket", path, "--allow-uid", "1001"}) {
		t.Fatalf("args %q", got)
	}
	if api.name.Load() != "atoom-store-test" {
		t.Fatalf("registered as %v", api.name.Load())
	}
}

func TestLambdaMainRefusesAnotherName(t *testing.T) {
	t.Setenv(socket.LambdaRuntimeAPIEnv, "127.0.0.1:1")
	if code := socket.LambdaMain([]string{"/opt/extensions/store"}, nil, io.Discard, func([]string) int { return 0 }); code != 2 {
		t.Fatalf("code %d", code)
	}
	t.Setenv("ATOOM_X_ARGS", "nope")
	if code := socket.LambdaMain([]string{"/opt/extensions/atoom-x"}, nil, io.Discard, func([]string) int { return 0 }); code != 2 {
		t.Fatalf("code %d", code)
	}
}
