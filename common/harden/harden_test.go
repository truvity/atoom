package harden

import (
	"errors"
	"net/http"
	"strings"
	"testing"
)

func ok(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }

func TestCheckNoDebugAcceptsAMuxWithoutTheDebugEndpoints(t *testing.T) {
	empty := http.NewServeMux()
	api := http.NewServeMux()
	api.HandleFunc("/api/", ok)
	api.HandleFunc("GET /health", ok)
	notFound := http.NewServeMux()
	notFound.Handle("/", http.NotFoundHandler())
	for name, h := range map[string]http.Handler{
		"an empty mux":                    empty,
		"a mux with other routes":         api,
		"a mux whose catch-all says 404":  notFound,
		"the not-found handler":           http.NotFoundHandler(),
		"a handler that answers 404 only": http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { http.NotFound(w, nil) }),
	} {
		if err := CheckNoDebug(h); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestCheckNoDebugRefusesAMuxWithADebugEndpoint(t *testing.T) {
	for name, pattern := range map[string]string{
		"pprof":                "/debug/pprof/",
		"pprof with a method":  "GET /debug/pprof/",
		"expvar":               "/debug/vars",
		"a tree that holds it": "/debug/",
		"expvar with a method": "GET /debug/vars",
	} {
		mux := http.NewServeMux()
		mux.HandleFunc("/api/", ok)
		mux.HandleFunc(pattern, ok)
		if err := CheckNoDebug(mux); err == nil {
			t.Errorf("%s: a mux with %q passed", name, pattern)
		}
	}
}

func TestCheckNoDebugRefusesAHandlerThatAnswersAtADebugPath(t *testing.T) {
	catchAll := http.NewServeMux()
	catchAll.HandleFunc("/", ok)
	for name, h := range map[string]http.Handler{
		"a catch-all that answers 200": catchAll,
		"a handler that answers 200":   http.HandlerFunc(ok),
		"a handler that writes":        http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("x")) }),
		"a handler that does nothing":  http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}),
		"a handler that answers 401":   http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusUnauthorized) }),
		"a handler that panics":        http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic("boom") }),
	} {
		if err := CheckNoDebug(h); err == nil {
			t.Errorf("%s passed", name)
		}
	}
	// A wrapper that serves a mux with the profiler is seen by what it answers.
	inner := http.NewServeMux()
	inner.HandleFunc("/debug/pprof/", ok)
	wrapped := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { inner.ServeHTTP(w, r) })
	if err := CheckNoDebug(wrapped); err == nil {
		t.Error("a wrapper around a mux with the profiler passed")
	}
}

func TestCheckNoDebugNamesThePath(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/debug/vars", ok)
	err := CheckNoDebug(mux)
	if err == nil || !strings.Contains(err.Error(), "/debug/vars") {
		t.Fatalf("error = %v, want one that names /debug/vars", err)
	}
	if err := CheckNoDebug(nil); err == nil {
		t.Fatal("a nil handler passed")
	}
}

func TestTheMemoryPathsHaveStableNames(t *testing.T) {
	// A host prints these in its start line and may use them as metric labels: they do not change.
	for path, want := range map[string]string{MemoryMlocked: "mlocked", MemoryNoSwap: "no-swap", MemoryCgroupNoSwap: "cgroup-no-swap"} {
		if path != want {
			t.Errorf("a memory path is %q, want %q", path, want)
		}
		if got := (Report{Steps: []string{"memory-lock: x"}, MemoryPath: path}).String(); got != "memory-lock: x, memory path: "+want {
			t.Errorf("the report of %s is %q", want, got)
		}
	}
}

func TestAStepErrorNamesItsStepAndUnwraps(t *testing.T) {
	cause := errors.New("boom")
	err := error(&StepError{Step: StepMemoryLock, Err: cause})
	if !strings.Contains(err.Error(), StepMemoryLock) || !errors.Is(err, cause) {
		t.Fatalf("error = %v", err)
	}
	var se *StepError
	if !errors.As(err, &se) || se.Step != StepMemoryLock {
		t.Fatal("errors.As does not find the step")
	}
	if got := (Report{Steps: []string{"a: 1", "b: 2"}}).String(); got != "a: 1, b: 2" {
		t.Fatalf("report = %q", got)
	}
}
