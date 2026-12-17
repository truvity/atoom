package main

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/truvity/atoom/common/harden"
)

// The main hardens the process before it reads its command (record 0049). The tests give hardenFirst a stand-in for harden.Process: the
// test binary must not close itself to dumps or lock its memory.
func TestTheMainHardensBeforeAnythingButVersion(t *testing.T) {
	var calls int
	applied := func() (harden.Report, error) {
		calls++
		return harden.Report{Steps: []string{"dumpable: set", "memory-lock: mlockall"}}, nil
	}
	refused := func() (harden.Report, error) {
		calls++
		return harden.Report{}, &harden.StepError{Step: harden.StepMemoryLock, Err: errors.New("cannot allocate memory")}
	}
	for _, args := range [][]string{{"serve", "--socket", "/x"}, {"check"}, {"nonsense"}, nil} {
		calls = 0
		var errb bytes.Buffer
		if code := hardenFirst(args, &errb, applied); code != 0 || calls != 1 {
			t.Errorf("%v: exit %d, %d calls, want 0 and 1", args, code, calls)
		}
		start := len(args) == 0 || args[0] == "serve"
		if got := strings.Contains(errb.String(), "process hardened: dumpable: set, memory-lock: mlockall"); got != start {
			t.Errorf("%v: start line is %t, want %t (%q)", args, got, start, errb.String())
		}
		calls = 0
		errb.Reset()
		if code := hardenFirst(args, &errb, refused); code != 1 || calls != 1 || !strings.Contains(errb.String(), "memory-lock") {
			t.Errorf("%v with a step refused: exit %d, %d calls, %q; want 1, 1 and the step named", args, code, calls, errb.String())
		}
	}
	for _, arg := range []string{"version", "--version"} {
		calls = 0
		if code := hardenFirst([]string{arg}, &bytes.Buffer{}, refused); code != 0 || calls != 0 {
			t.Errorf("%s: exit %d, %d calls, want 0 and none", arg, code, calls)
		}
	}
}
