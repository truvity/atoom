package harden

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
)

// ErrUnsupported is wrapped by the error of Process and of NewLocked on a platform where the hardening steps do not exist: they are
// Linux system calls, and a production host is Linux. A development host on another platform decides for itself whether it runs
// unhardened; a production host treats the error as fatal.
var ErrUnsupported = errors.New("harden: hardening is Linux only; a production host is Linux")

// The names of the steps of Process, as a *StepError and a Report carry them.
const (
	StepDumpable   = "dumpable"
	StepCoreLimit  = "core-limit"
	StepNoDebug    = "no-debug"
	StepMemoryLock = "memory-lock"
)

// Report names the steps that Process applied, in the order it applied them, for one start line of the host's log. It is plain data.
type Report struct {
	// Steps holds one entry for each applied step: the step's name and, after a colon, what was set and read back.
	Steps []string
}

// String is the report on one line.
func (r Report) String() string { return strings.Join(r.Steps, ", ") }

// StepError is the error of a step of Process. The host does not start on it.
type StepError struct {
	// Step is the name of the step (StepDumpable and the others).
	Step string
	// Err is what the step found.
	Err error
}

func (e *StepError) Error() string { return fmt.Sprintf("harden: %s: %v", e.Step, e.Err) }

// Unwrap returns the error of the step.
func (e *StepError) Unwrap() error { return e.Err }

// debugPaths are the paths of the debug endpoints that no listener of a hardened process serves: the profiler of net/http/pprof and
// the variables of expvar. Both register themselves on http.DefaultServeMux when their package is linked.
var debugPaths = []string{"/debug/pprof/", "/debug/vars"}

// CheckNoDebug returns an error when h would serve /debug/pprof/ or /debug/vars, and nil when it would not. A host calls it for the
// handler of each of its own listeners; Process calls it for http.DefaultServeMux.
//
// A *http.ServeMux is asked which pattern routes the path: a pattern other than "" and "/" is a handler for a debug endpoint (or for
// a tree that holds it), and is refused. Any other handler, and a mux that has a catch-all "/", is asked with a GET of the path
// that carries no body and no credential, and must answer 404. The probe runs the handler, so a handler that has a side effect on a
// GET of an unknown path is the host's to guard. The check is by what the handler answers, not by what is linked: it cannot see an
// endpoint that a handler serves under another path.
func CheckNoDebug(h http.Handler) error {
	if h == nil {
		return errors.New("harden: no handler to check")
	}
	for _, path := range debugPaths {
		if err := checkPath(h, path); err != nil {
			return err
		}
	}
	return nil
}

// checkPath asks h about one debug path.
func checkPath(h http.Handler, path string) (err error) {
	req, rerr := http.NewRequest(http.MethodGet, "http://harden.invalid"+path, http.NoBody)
	if rerr != nil {
		return fmt.Errorf("harden: probe of %s: %w", path, rerr)
	}
	if mux, ok := h.(*http.ServeMux); ok {
		routed, pattern := mux.Handler(req)
		if pattern != "" && patternPath(pattern) != "/" {
			return fmt.Errorf("harden: the handler serves %s (pattern %q): a debug endpoint (net/http/pprof or expvar linked, or registered by hand)", path, pattern)
		}
		h = routed
	}
	w := &probeWriter{header: http.Header{}}
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("harden: the handler panicked on a GET of %s (%v): it serves something there", path, r)
		}
	}()
	h.ServeHTTP(w, req)
	if w.status != http.StatusNotFound {
		return fmt.Errorf("harden: a GET of %s is answered %d, not 404: the handler serves a debug endpoint", path, w.statusOrOK())
	}
	return nil
}

// patternPath is the path part of a ServeMux pattern: the pattern without its method, and without its host.
func patternPath(pattern string) string {
	if _, rest, ok := strings.Cut(pattern, " "); ok {
		pattern = strings.TrimLeft(rest, " ")
	}
	if i := strings.IndexByte(pattern, '/'); i > 0 {
		pattern = pattern[i:]
	}
	return pattern
}

// probeWriter is a ResponseWriter that keeps only the status. (net/http/httptest is not used: it registers a flag in every binary
// that links it.)
type probeWriter struct {
	header http.Header
	status int
}

func (w *probeWriter) Header() http.Header { return w.header }

func (w *probeWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return len(b), nil
}

func (w *probeWriter) WriteHeader(status int) {
	if w.status == 0 {
		w.status = status
	}
}

func (w *probeWriter) statusOrOK() int {
	if w.status == 0 {
		return http.StatusOK
	}
	return w.status
}
