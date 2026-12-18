//go:build linux

package harden

import (
	"bytes"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"syscall"
	"testing"
)

// Process closes the process to dumps for good, so the test binary must never call it: a test runs it in a child, which is this binary
// again, started with the environment variable below. The child runs the one test that is its main, TestHelperProcess, and prints what
// it found; the parent reads it.
const childEnv = "HARDEN_TEST_CHILD"

// TestHelperProcess is the main of the child. In the parent (no marker) it does nothing.
func TestHelperProcess(*testing.T) {
	mode := os.Getenv(childEnv)
	if mode == "" {
		return
	}
	if path, ok := strings.CutPrefix(mode, "debug:"); ok {
		// A program that links net/http/pprof or expvar has a handler for the path on the default mux when main starts.
		http.DefaultServeMux.HandleFunc(path, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	}
	raiseMemlockToItsHardLimit()
	r, err := Process()
	fmt.Println("REPORT", r.String())
	var se *StepError
	switch {
	case err == nil:
		fmt.Println("RESULT ok")
	case errors.As(err, &se):
		fmt.Println("RESULT", se.Step, err)
	default:
		fmt.Println("RESULT other", err)
	}
	dumpable, _, _ := syscall.Syscall6(syscall.SYS_PRCTL, prGetDumpable, 0, 0, 0, 0, 0)
	var core syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_CORE, &core); err != nil {
		fmt.Println("CORE error", err)
	}
	fmt.Println("DUMPABLE", dumpable)
	fmt.Println("CORE", core.Cur, core.Max)
	fmt.Println("MEMPROFILE", runtime.MemProfileRate)
	os.Exit(0)
}

// raiseMemlockToItsHardLimit lets the child lock memory where the hard limit allows it (a soft limit of 8 MiB is common, a hard limit of
// unlimited is common too). Where the hard limit is low, mlockall fails in the child and the test says so.
func raiseMemlockToItsHardLimit() {
	var l syscall.Rlimit
	const rlimitMemlock = 8
	if err := syscall.Getrlimit(rlimitMemlock, &l); err == nil && l.Cur != l.Max {
		l.Cur = l.Max
		_ = syscall.Setrlimit(rlimitMemlock, &l)
	}
}

// child is what a child printed, line by line, by its first word.
type child map[string]string

func runChild(t *testing.T, mode string) child {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestHelperProcess$") //nolint:gosec // this test binary again, as its own child
	cmd.Env = append(os.Environ(), childEnv+"="+mode)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		t.Fatalf("the child (%s) failed: %v\nstdout: %s\nstderr: %s", mode, err, out.String(), errb.String())
	}
	c := child{}
	for _, line := range strings.Split(out.String(), "\n") {
		if k, v, ok := strings.Cut(line, " "); ok {
			c[k] = v
		}
	}
	for _, k := range []string{"REPORT", "RESULT", "DUMPABLE", "CORE", "MEMPROFILE"} {
		if _, ok := c[k]; !ok {
			t.Fatalf("the child (%s) printed no %s line:\n%s", mode, k, out.String())
		}
	}
	return c
}

// closedToDumps asserts what every step before the memory lock leaves, even when a later step fails.
func (c child) closedToDumps(t *testing.T) {
	t.Helper()
	if c["DUMPABLE"] != "0" {
		t.Errorf("PR_GET_DUMPABLE in the child is %s, want 0", c["DUMPABLE"])
	}
	if c["CORE"] != "0 0" {
		t.Errorf("RLIMIT_CORE in the child is %q, want 0 0", c["CORE"])
	}
}

func TestProcessClosesTheProcessToDumpsAndLocksItsMemory(t *testing.T) {
	c := runChild(t, "process")
	if strings.HasPrefix(c["RESULT"], StepMemoryLock+" ") {
		// The other steps are checked first, and a skip names its reason: this environment does not allow mlockall.
		c.closedToDumps(t)
		if c["MEMPROFILE"] != "0" {
			t.Errorf("MemProfileRate in the child is %s, want 0", c["MEMPROFILE"])
		}
		for _, name := range []string{StepDumpable, StepCoreLimit, StepNoDebug} {
			if !strings.Contains(c["REPORT"], name) {
				t.Errorf("the report %q lacks %s", c["REPORT"], name)
			}
		}
		if t.Failed() {
			return
		}
		t.Skipf("SKIP: mlockall is not allowed here (RLIMIT_MEMLOCK too low and no CAP_IPC_LOCK), the host has swap and so may the cgroup: %s", c["RESULT"])
	}
	if c["RESULT"] != "ok" {
		t.Fatalf("Process in the child: %s", c["RESULT"])
	}
	c.closedToDumps(t)
	if c["MEMPROFILE"] != "0" {
		t.Errorf("MemProfileRate in the child is %s, want 0", c["MEMPROFILE"])
	}
	// The report names the path: mlocked where the limit allows it, no-swap where it does not and the host has no swap, and cgroup-no-swap
	// where the host has swap and the process's cgroup cannot swap. Which of the three it is depends on the machine, and the test says which.
	switch {
	case strings.HasSuffix(c["REPORT"], "memory path: "+MemoryMlocked):
		t.Log("the memory was locked (mlockall)")
	case strings.HasSuffix(c["REPORT"], "memory path: "+MemoryNoSwap):
		t.Log("the memory was not locked, and the host has no swap (the no-swap path, with its watcher)")
	case strings.HasSuffix(c["REPORT"], "memory path: "+MemoryCgroupNoSwap):
		t.Log("the memory was not locked, and the cgroup of the process cannot swap (the cgroup-no-swap path, with its watcher)")
	default:
		t.Errorf("the report %q names no memory path", c["REPORT"])
	}
	// The steps are reported in their order.
	last := -1
	for _, name := range []string{StepDumpable, StepCoreLimit, StepNoDebug, StepMemoryLock} {
		i := strings.Index(c["REPORT"], name+": ")
		if i <= last {
			t.Errorf("the report %q does not have %s after the step before it", c["REPORT"], name)
		}
		last = i
	}
}

func TestProcessRefusesAProgramThatServesADebugEndpoint(t *testing.T) {
	for _, path := range []string{"/debug/pprof/", "/debug/vars"} {
		c := runChild(t, "debug:"+path)
		if !strings.HasPrefix(c["RESULT"], StepNoDebug+" ") || !strings.Contains(c["RESULT"], path) {
			t.Errorf("%s: Process in the child: %s, want a refusal of step %s that names the path", path, c["RESULT"], StepNoDebug)
		}
		// The steps before it were applied, in order, and the one after it was not.
		c.closedToDumps(t)
		if got := c["REPORT"]; !strings.Contains(got, StepDumpable) || !strings.Contains(got, StepCoreLimit) || strings.Contains(got, StepNoDebug) || strings.Contains(got, StepMemoryLock) {
			t.Errorf("%s: the report of the failed run is %q", path, got)
		}
	}
}
