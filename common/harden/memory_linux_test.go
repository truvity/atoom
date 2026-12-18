//go:build linux

package harden

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// The tests of the memory step run in this process, over the seams of harden_linux.go: a stand-in for mlockall (the test process is not
// locked), two files of the test's own for /proc/swaps and /proc/meminfo (no test depends on whether the host has swap), and a counter
// in place of the watcher goroutine. Process itself, which closes the process to dumps, runs in a child (harden_linux_test.go).

const (
	noSwapsFile  = "Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n"
	swapsFile    = noSwapsFile + "/dev/sda2                               partition\t8388604\t\t0\t\t-2\n"
	noSwapMemory = "MemTotal:       16384000 kB\nSwapTotal:             0 kB\nSwapFree:              0 kB\n"
	swapMemory   = "MemTotal:       16384000 kB\nSwapTotal:       8388604 kB\nSwapFree:        8388604 kB\n"
)

// seams points the package at files of the test's own, with the given contents, and at an mlockall that answers with the errors in turn
// (the last answer repeats), and counts the watchers that would start, with the check each would run. /proc/self/cgroup is a file that
// does not exist, so the cgroup-no-swap path is closed unless a test opens it (fakeCgroup in cgroup_linux_test.go): no test depends on the
// cgroup the test itself runs in. It restores everything at the end of the test.
type seams struct {
	swaps, meminfo string
	selfCgroup     string
	mountinfo      string
	flags          []int
	watchers       int
	checks         []func() error
}

func newSeams(t *testing.T, swaps, meminfo string, mlockErrs ...error) *seams {
	t.Helper()
	dir := t.TempDir()
	s := &seams{
		swaps: filepath.Join(dir, "swaps"), meminfo: filepath.Join(dir, "meminfo"),
		selfCgroup: filepath.Join(dir, "self-cgroup"), mountinfo: filepath.Join(dir, "mountinfo"),
	}
	s.write(t, swaps, meminfo)
	oldMlockall, oldSwaps, oldMeminfo, oldWatch := mlockall, swapsPath, meminfoPath, startSwapWatcherFn
	oldSelfCgroup, oldMountinfo, oldFS := selfCgroupPath, mountinfoPath, cgroup2FS
	t.Cleanup(func() {
		mlockall, swapsPath, meminfoPath, startSwapWatcherFn = oldMlockall, oldSwaps, oldMeminfo, oldWatch
		selfCgroupPath, mountinfoPath, cgroup2FS = oldSelfCgroup, oldMountinfo, oldFS
	})
	swapsPath, meminfoPath = s.swaps, s.meminfo
	selfCgroupPath, mountinfoPath = s.selfCgroup, s.mountinfo
	mlockall = func(flags int) error {
		s.flags = append(s.flags, flags)
		i := len(s.flags) - 1
		if i >= len(mlockErrs) {
			i = len(mlockErrs) - 1
		}
		return mlockErrs[i]
	}
	startSwapWatcherFn = func(check func() error) { s.watchers++; s.checks = append(s.checks, check) }
	return s
}

// write replaces the two files at once (a rename, so that a watcher never reads half of one).
func (s *seams) write(t *testing.T, swaps, meminfo string) {
	t.Helper()
	for path, content := range map[string]string{s.swaps: swaps, s.meminfo: meminfo} {
		writeAtOnce(t, path, content)
	}
}

// writeAtOnce replaces a file by a rename, so that a watcher never reads half of it.
func writeAtOnce(t *testing.T, path, content string) {
	t.Helper()
	tmp := path + ".new"
	if err := os.WriteFile(tmp, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, path); err != nil {
		t.Fatal(err)
	}
}

func TestWhereMlockallSucceedsTheMemoryIsMlockedAndNoWatcherRuns(t *testing.T) {
	// The files say swap: they are not asked, as mlockall has done what the record wants.
	s := newSeams(t, swapsFile, swapMemory, nil)
	path, what, err := keepOutOfSwap()
	if err != nil || path != MemoryMlocked || s.watchers != 0 {
		t.Fatalf("path %q, error %v, %d watchers; want %q, none and none", path, err, s.watchers, MemoryMlocked)
	}
	if len(s.flags) != 1 || s.flags[0] != syscall.MCL_CURRENT|syscall.MCL_FUTURE|mclOnFault || !strings.Contains(what, "MCL_ONFAULT") {
		t.Fatalf("mlockall was called with %v (%s)", s.flags, what)
	}
}

func TestAKernelThatDoesNotKnowOnFaultGetsOneRetryWithoutIt(t *testing.T) {
	s := newSeams(t, noSwapsFile, noSwapMemory, syscall.EINVAL, nil)
	path, what, err := keepOutOfSwap()
	want := []int{syscall.MCL_CURRENT | syscall.MCL_FUTURE | mclOnFault, syscall.MCL_CURRENT | syscall.MCL_FUTURE}
	if err != nil || path != MemoryMlocked || len(s.flags) != 2 || s.flags[0] != want[0] || s.flags[1] != want[1] || strings.Contains(what, "ONFAULT") {
		t.Fatalf("path %q, error %v, flags %v (%s), want %q and flags %v", path, err, s.flags, what, MemoryMlocked, want)
	}
	// The retry's own answer decides: ENOMEM there is the no-swap path, EINVAL again is a refusal, and there is no third call.
	s = newSeams(t, noSwapsFile, noSwapMemory, syscall.EINVAL, syscall.ENOMEM)
	if path, _, err := keepOutOfSwap(); err != nil || path != MemoryNoSwap || len(s.flags) != 2 || s.watchers != 1 {
		t.Fatalf("EINVAL then ENOMEM: path %q, error %v, flags %v, %d watchers", path, err, s.flags, s.watchers)
	}
	s = newSeams(t, noSwapsFile, noSwapMemory, syscall.EINVAL)
	if _, _, err := keepOutOfSwap(); err == nil || len(s.flags) != 2 || s.watchers != 0 {
		t.Fatalf("EINVAL twice: error %v, flags %v, %d watchers; want a refusal after two calls", err, s.flags, s.watchers)
	}
}

func TestWhereMlockallIsRefusedForWantOfAPrivilegeAndThereIsNoSwapTheMemoryHasTheNoSwapPathAndAWatcher(t *testing.T) {
	for _, errno := range []syscall.Errno{syscall.EPERM, syscall.ENOMEM} {
		s := newSeams(t, noSwapsFile, noSwapMemory, errno)
		path, what, err := keepOutOfSwap()
		if err != nil || path != MemoryNoSwap || s.watchers != 1 {
			t.Fatalf("%v: path %q, error %v, %d watchers; want %q, none and 1", errno, path, err, s.watchers, MemoryNoSwap)
		}
		if !strings.Contains(what, "no swap") || !strings.Contains(what, errno.Error()) {
			t.Errorf("%v: the report line is %q", errno, what)
		}
		// The watcher re-checks the host's swap: its check passes now and fails once swap appears.
		if err := s.checks[0](); err != nil {
			t.Fatalf("%v: the watcher's check fails on a host with no swap: %v", errno, err)
		}
		s.write(t, swapsFile, swapMemory)
		if err := s.checks[0](); err == nil {
			t.Errorf("%v: the watcher's check passes on a host with swap", errno)
		}
	}
}

func TestWhereMlockallIsRefusedAndTheHostHasSwapTheStepIsRefused(t *testing.T) {
	for name, files := range map[string][2]string{
		"an entry in /proc/swaps":     {swapsFile, noSwapMemory},
		"a SwapTotal that is not 0":   {noSwapsFile, swapMemory},
		"both":                        {swapsFile, swapMemory},
		"an unparsable /proc/meminfo": {noSwapsFile, "SwapTotal: lots\n"},
	} {
		for _, errno := range []syscall.Errno{syscall.EPERM, syscall.ENOMEM} {
			s := newSeams(t, files[0], files[1], errno)
			path, _, err := keepOutOfSwap()
			if err == nil || path != "" || s.watchers != 0 {
				t.Errorf("%s, %v: path %q, error %v, %d watchers; want a refusal and no watcher", name, errno, path, err, s.watchers)
				continue
			}
			// The error says what to give the host, and why the other path was closed.
			if msg := err.Error(); !strings.Contains(msg, "RLIMIT_MEMLOCK") || !strings.Contains(msg, "swap") {
				t.Errorf("%s, %v: the error is %q", name, errno, msg)
			}
		}
	}
}

func TestAnyOtherErrorOfMlockallIsARefusalWhateverTheSwapSays(t *testing.T) {
	for _, errno := range []syscall.Errno{syscall.EAGAIN, syscall.EFAULT, syscall.EBADF, syscall.EACCES, syscall.ENOSYS, syscall.EINTR} {
		// The files say there is no swap, and they must not be believed: the failure is not the one that the second path is for.
		s := newSeams(t, noSwapsFile, noSwapMemory, errno)
		path, _, err := keepOutOfSwap()
		if err == nil || path != "" || s.watchers != 0 || !errors.Is(err, errno) {
			t.Errorf("%v: path %q, error %v, %d watchers; want a refusal that wraps the error", errno, path, err, s.watchers)
		}
	}
}

func TestNoSwapIsJudgedFromBothFilesAndFailsClosed(t *testing.T) {
	for name, tc := range map[string]struct {
		swaps, meminfo string
		ok             bool
	}{
		"no swap":                          {noSwapsFile, noSwapMemory, true},
		"no swap, no final newline":        {strings.TrimSuffix(noSwapsFile, "\n"), strings.TrimSuffix(noSwapMemory, "\n"), true},
		"SwapTotal after other lines":      {noSwapsFile, "MemTotal: 1 kB\nSwapCached: 0 kB\nSwapTotal: 0 kB\n", true},
		"an entry in /proc/swaps":          {swapsFile, noSwapMemory, false},
		"a zram entry in /proc/swaps":      {noSwapsFile + "/dev/zram0 partition 4096 0 100\n", noSwapMemory, false},
		"a SwapTotal that is not 0":        {noSwapsFile, swapMemory, false},
		"a SwapTotal of 1 kB":              {noSwapsFile, "SwapTotal: 1 kB\n", false},
		"no SwapTotal":                     {noSwapsFile, "MemTotal: 1 kB\nSwapFree: 0 kB\n", false},
		"an empty /proc/meminfo":           {noSwapsFile, "", false},
		"a SwapTotal that is garbage":      {noSwapsFile, "SwapTotal: zero kB\n", false},
		"a SwapTotal with no unit":         {noSwapsFile, "SwapTotal: 0\n", false},
		"a SwapTotal in another unit":      {noSwapsFile, "SwapTotal: 0 MB\n", false},
		"a negative SwapTotal":             {noSwapsFile, "SwapTotal: -0 kB\n", false},
		"a SwapTotal with a trailing word": {noSwapsFile, "SwapTotal: 0 kB extra\n", false},
		"an empty /proc/swaps":             {"", noSwapMemory, false},
		"a /proc/swaps with no header":     {"/dev/sda2 partition 1 0 -2\n", noSwapMemory, false},
		"a garbage /proc/swaps":            {"nonsense\n", noSwapMemory, false},
	} {
		err := noSwapIn([]byte(tc.swaps), []byte(tc.meminfo))
		if (err == nil) != tc.ok {
			t.Errorf("%s: error %v, want ok = %t", name, err, tc.ok)
		}
	}
}

func TestAFileThatCannotBeReadIsARefusal(t *testing.T) {
	if s := newSeams(t, noSwapsFile, noSwapMemory, syscall.EPERM); noSwap() != nil {
		t.Fatalf("noSwap over files that say no swap: %v", noSwap())
	} else if _, _, err := keepOutOfSwap(); err != nil || s.watchers != 1 {
		t.Fatalf("the control run: error %v, %d watchers", err, s.watchers)
	}
	for name, remove := range map[string]func(*seams) string{
		"/proc/swaps":   func(s *seams) string { return s.swaps },
		"/proc/meminfo": func(s *seams) string { return s.meminfo },
	} {
		s := newSeams(t, noSwapsFile, noSwapMemory, syscall.EPERM)
		if err := os.Remove(remove(s)); err != nil {
			t.Fatal(err)
		}
		if _, _, err := keepOutOfSwap(); err == nil || s.watchers != 0 {
			t.Errorf("%s is missing: error %v, %d watchers; want a refusal", name, err, s.watchers)
		}
	}
}

// watcherSeams makes the watcher fast and its exit harmless: the exit stub reports its code on a channel, and the hook records that it
// ran before the exit did.
type watcherSeams struct {
	*seams
	exits    chan int
	reasons  chan error
	hookRan  atomic.Bool
	ranFirst atomic.Bool
}

func newWatcherSeams(t *testing.T, hook func(error)) *watcherSeams {
	t.Helper()
	w := &watcherSeams{seams: newSeams(t, noSwapsFile, noSwapMemory, syscall.EPERM), exits: make(chan int, 4), reasons: make(chan error, 4)}
	oldExit, oldWait := exitProcess, swapLossHookWait
	t.Cleanup(func() { exitProcess, swapLossHookWait = oldExit, oldWait; OnSwapLoss(nil) })
	exitProcess = func(code int) {
		w.ranFirst.Store(w.hookRan.Load())
		w.exits <- code
	}
	if hook != nil {
		OnSwapLoss(func(err error) { w.reasons <- err; hook(err); w.hookRan.Store(true) })
	}
	return w
}

// startWatching runs the watcher of the no-swap path (the check of /proc/swaps and /proc/meminfo).
func (w *watcherSeams) startWatching(t *testing.T) {
	t.Helper()
	w.startWatchingWith(t, noSwap)
}

func (w *watcherSeams) startWatchingWith(t *testing.T, check func() error) {
	t.Helper()
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { defer wg.Done(); watchSwap(5*time.Millisecond, check, stop) }()
	t.Cleanup(func() { close(stop); wg.Wait() })
}

func (w *watcherSeams) wantExit(t *testing.T, what string) {
	t.Helper()
	select {
	case code := <-w.exits:
		if code != ExitCodeSwapLoss || code == 0 {
			t.Fatalf("%s: exit code %d, want %d", what, code, ExitCodeSwapLoss)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("%s: the watcher did not exit the process in 5 seconds", what)
	}
}

func TestTheWatcherCallsTheHookAndThenExitsWhenSwapAppears(t *testing.T) {
	w := newWatcherSeams(t, func(error) {})
	w.startWatching(t)
	select {
	case code := <-w.exits:
		t.Fatalf("the watcher exited (%d) while there was no swap", code)
	case <-time.After(60 * time.Millisecond):
	}
	w.write(t, swapsFile, swapMemory)
	w.wantExit(t, "swap appeared")
	if !w.ranFirst.Load() {
		t.Error("the process exited before the hook returned")
	}
	if reason := <-w.reasons; reason == nil || !strings.Contains(reason.Error(), "swap") {
		t.Errorf("the hook was given %v", reason)
	}
}

func TestTheWatcherSeesSwapInMeminfoAloneToo(t *testing.T) {
	w := newWatcherSeams(t, func(error) {})
	w.startWatching(t)
	w.write(t, noSwapsFile, swapMemory)
	w.wantExit(t, "SwapTotal rose")
}

func TestTheWatcherExitsWhenAFileCannotBeReadOrParsed(t *testing.T) {
	for name, change := range map[string]func(w *watcherSeams, t *testing.T){
		"swaps is gone":      func(w *watcherSeams, _ *testing.T) { _ = os.Remove(w.swaps) },
		"meminfo is gone":    func(w *watcherSeams, _ *testing.T) { _ = os.Remove(w.meminfo) },
		"meminfo is garbage": func(w *watcherSeams, t *testing.T) { w.write(t, noSwapsFile, "SwapTotal: ???\n") },
		"swaps is empty":     func(w *watcherSeams, t *testing.T) { w.write(t, "", noSwapMemory) },
		"swaps is garbage":   func(w *watcherSeams, t *testing.T) { w.write(t, "x\n", noSwapMemory) },
	} {
		w := newWatcherSeams(t, func(error) {})
		w.startWatching(t)
		change(w, t)
		w.wantExit(t, name)
		if !w.ranFirst.Load() {
			t.Errorf("%s: the process exited before the hook returned", name)
		}
	}
}

func TestTheProcessExitsEvenWhenThereIsNoHookOrTheHookHangsOrPanics(t *testing.T) {
	w := newWatcherSeams(t, nil) // no hook
	w.startWatching(t)
	w.write(t, swapsFile, swapMemory)
	w.wantExit(t, "no hook")

	hang := make(chan struct{})
	t.Cleanup(func() { close(hang) })
	w = newWatcherSeams(t, func(error) { <-hang })
	swapLossHookWait = 30 * time.Millisecond // the hook has a few seconds in the program; a test cannot wait for them
	w.startWatching(t)
	w.write(t, swapsFile, swapMemory)
	w.wantExit(t, "a hook that hangs")
	if w.ranFirst.Load() {
		t.Error("a hook that never returned is reported as returned")
	}

	w = newWatcherSeams(t, func(error) { panic("boom") })
	w.startWatching(t)
	w.write(t, swapsFile, swapMemory)
	w.wantExit(t, "a hook that panics")
}

func TestTheReportNamesThePathAndASuccessNeverHasNone(t *testing.T) {
	r := Report{Steps: []string{"dumpable: set", "memory-lock: x"}, MemoryPath: MemoryNoSwap}
	if got := r.String(); got != "dumpable: set, memory-lock: x, memory path: no-swap" {
		t.Fatalf("report = %q", got)
	}
	if got := (Report{MemoryPath: MemoryMlocked}).String(); got != "memory path: mlocked" {
		t.Fatalf("report = %q", got)
	}
	if MemoryMlocked == MemoryNoSwap || MemoryMlocked == MemoryCgroupNoSwap || MemoryNoSwap == MemoryCgroupNoSwap ||
		MemoryMlocked == "" || MemoryNoSwap == "" || MemoryCgroupNoSwap == "" {
		t.Fatal("the three paths are not three distinct names")
	}
	// Every success of the step names one of the three paths: that is what Process checks before it returns a nil error.
	for _, swap := range []bool{false, true} {
		for _, errs := range [][]error{{nil}, {syscall.EPERM}, {syscall.ENOMEM}, {syscall.EINVAL, nil}} {
			s := newSeams(t, noSwapsFile, noSwapMemory, errs...)
			if swap {
				s.write(t, swapsFile, swapMemory)
				s.fakeCgroup(t, "0::/\n", "/", map[string]string{"memory.swap.max": "0\n", "memory.swap.current": "0\n"})
			}
			path, _, err := keepOutOfSwap()
			if err != nil {
				t.Errorf("%v, host swap %t: %v", errs, swap, err)
			}
			if err == nil && path != MemoryMlocked && path != MemoryNoSwap && path != MemoryCgroupNoSwap {
				t.Errorf("%v: no error and the path is %q", errs, path)
			}
		}
	}
}
