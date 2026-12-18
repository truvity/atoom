//go:build linux

package harden

import (
	"errors"
	"fmt"
	"net/http"
	"os"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// The constants of linux/prctl.h, linux/mman.h and linux/mman-common.h that package syscall does not name.
const (
	prGetDumpable = 3
	prSetDumpable = 4
	mclOnFault    = 4  // MCL_ONFAULT: lock a page when it is first touched, so that the call does not fault the whole address space in.
	madvDontDump  = 16 // MADV_DONTDUMP
)

// The seams of the tests. A test replaces them and restores them; the program never does.
var (
	mlockall           = syscall.Mlockall
	swapsPath          = "/proc/swaps"
	meminfoPath        = "/proc/meminfo"
	selfCgroupPath     = "/proc/self/cgroup"
	mountinfoPath      = "/proc/self/mountinfo"
	cgroup2FS          = checkCgroup2FS
	recheckInterval    = SwapRecheckInterval
	swapLossHookWait   = swapLossWait
	exitProcess        = os.Exit
	startSwapWatcherFn = startSwapWatcher
)

// Process hardens the process, in the order the package comment gives: non-dumpable, no core file, no heap profile and no debug
// endpoint on the default mux, and the memory out of swap (mlockall; or a host with no swap at all, or a cgroup that cannot swap, either
// of them watched). It is called once, first thing in main, before any key is opened, and a host that gets an error does not start. The
// Report names the steps that were applied and the memory path; when Process fails, it names those that were applied before the step that
// failed.
func Process() (Report, error) {
	var r Report
	steps := []struct {
		name string
		do   func() (string, error)
	}{
		{StepDumpable, setNonDumpable},
		{StepCoreLimit, setNoCoreFile},
		{StepNoDebug, setNoDebug},
	}
	for _, s := range steps {
		what, err := s.do()
		if err != nil {
			return r, &StepError{Step: s.name, Err: err}
		}
		r.Steps = append(r.Steps, s.name+": "+what)
	}
	path, what, err := keepOutOfSwap()
	if err != nil {
		return r, &StepError{Step: StepMemoryLock, Err: err}
	}
	r.Steps = append(r.Steps, StepMemoryLock+": "+what)
	r.MemoryPath = path
	if r.MemoryPath != MemoryMlocked && r.MemoryPath != MemoryNoSwap && r.MemoryPath != MemoryCgroupNoSwap {
		// Not reachable: keepOutOfSwap returns a path with every nil error. The check is here so that a later change cannot turn it into a
		// Process that succeeds with the memory neither locked nor known to be out of swap.
		return r, &StepError{Step: StepMemoryLock, Err: errors.New("neither locked nor out of swap")}
	}
	return r, nil
}

// setNonDumpable makes the process non-dumpable and reads the flag back.
func setNonDumpable() (string, error) {
	if _, _, errno := syscall.Syscall6(syscall.SYS_PRCTL, prSetDumpable, 0, 0, 0, 0, 0); errno != 0 {
		return "", fmt.Errorf("prctl(PR_SET_DUMPABLE, 0): %w", errno)
	}
	got, _, errno := syscall.Syscall6(syscall.SYS_PRCTL, prGetDumpable, 0, 0, 0, 0, 0)
	if errno != 0 {
		return "", fmt.Errorf("prctl(PR_GET_DUMPABLE): %w", errno)
	}
	if got != 0 {
		return "", fmt.Errorf("prctl(PR_GET_DUMPABLE) is %d after PR_SET_DUMPABLE 0", got)
	}
	return "PR_SET_DUMPABLE 0", nil
}

// setNoCoreFile sets both limits of RLIMIT_CORE to 0 and reads them back.
func setNoCoreFile() (string, error) {
	if err := syscall.Setrlimit(syscall.RLIMIT_CORE, &syscall.Rlimit{Cur: 0, Max: 0}); err != nil {
		return "", fmt.Errorf("setrlimit(RLIMIT_CORE, 0, 0): %w", err)
	}
	var got syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_CORE, &got); err != nil {
		return "", fmt.Errorf("getrlimit(RLIMIT_CORE): %w", err)
	}
	if got.Cur != 0 || got.Max != 0 {
		return "", fmt.Errorf("getrlimit(RLIMIT_CORE) is %d and %d after setrlimit 0 and 0", got.Cur, got.Max)
	}
	return "RLIMIT_CORE 0/0", nil
}

// setNoDebug stops the heap profile and refuses a default mux that serves a debug endpoint.
func setNoDebug() (string, error) {
	runtime.MemProfileRate = 0
	if runtime.MemProfileRate != 0 {
		return "", errors.New("the heap profile rate is not 0")
	}
	if err := CheckNoDebug(http.DefaultServeMux); err != nil {
		return "", fmt.Errorf("http.DefaultServeMux: %w", err)
	}
	return "MemProfileRate 0, no debug endpoint on the default mux", nil
}

// keepOutOfSwap locks every page of the process, present and future, into RAM; or, when mlockall is refused for want of a privilege or a
// limit (EPERM, ENOMEM) and nothing else, it accepts a host that has no swap at all, and failing that a process whose cgroup v2 cannot swap
// (memory.swap.max 0), and starts the watcher that keeps checking the one that was accepted. The order keeps a host that passed before
// on the path it had. Any other error, and any doubt about the swap, is a refusal: the step fails closed. It returns the path
// (MemoryMlocked, MemoryNoSwap or MemoryCgroupNoSwap) and a line for the report.
func keepOutOfSwap() (path, what string, err error) {
	flags := syscall.MCL_CURRENT | syscall.MCL_FUTURE | mclOnFault
	what = "mlockall(MCL_CURRENT|MCL_FUTURE|MCL_ONFAULT)"
	err = mlockall(flags)
	if errors.Is(err, syscall.EINVAL) {
		// A kernel before 4.4 does not know MCL_ONFAULT.
		flags = syscall.MCL_CURRENT | syscall.MCL_FUTURE
		what = "mlockall(MCL_CURRENT|MCL_FUTURE)"
		err = mlockall(flags)
	}
	if err == nil {
		return MemoryMlocked, what, nil
	}
	if !errors.Is(err, syscall.EPERM) && !errors.Is(err, syscall.ENOMEM) {
		return "", "", fmt.Errorf("%s: %w: the memory is neither locked nor known to be out of swap", what, err)
	}
	swapErr := noSwap()
	if swapErr == nil {
		startSwapWatcherFn(noSwap)
		return MemoryNoSwap, fmt.Sprintf("no swap on this host, so no lock (%s: %v); re-checked every %s", what, err, recheckInterval), nil
	}
	where, cgroupErr := cgroupNoSwap()
	if cgroupErr == nil {
		startSwapWatcherFn(checkCgroupNoSwap)
		return MemoryCgroupNoSwap, fmt.Sprintf("the cgroup of this process cannot swap (%s), so no lock (%s: %v); re-checked every %s", where, what, err, recheckInterval), nil
	}
	return "", "", fmt.Errorf("%s: %w: the host needs RLIMIT_MEMLOCK unlimited (LimitMEMLOCK=infinity) or CAP_IPC_LOCK, or no swap at all (%w), or a cgroup v2 whose memory.swap.max is 0 (%w)", what, err, swapErr, cgroupErr)
}

// noSwap reads /proc/swaps and /proc/meminfo and returns nil only when both say that the host has no swap. A file that cannot be read or
// parsed is an error. zram and zswap count as swap: no attempt is made to tell a disk from RAM.
func noSwap() error {
	swaps, err := os.ReadFile(swapsPath)
	if err != nil {
		return fmt.Errorf("swap: %w", err)
	}
	meminfo, err := os.ReadFile(meminfoPath)
	if err != nil {
		return fmt.Errorf("swap: %w", err)
	}
	return noSwapIn(swaps, meminfo)
}

// noSwapIn is the judgement of noSwap over the contents of the two files. /proc/swaps is a header line and one line for each swap area, so
// any line after the header is swap, and a file with no header is not /proc/swaps. /proc/meminfo must have "SwapTotal:" with a number and
// the unit kB, and the number must be 0.
func noSwapIn(swaps, meminfo []byte) error {
	lines := strings.Split(strings.TrimRight(string(swaps), "\n"), "\n")
	if len(lines) == 0 || !strings.HasPrefix(lines[0], "Filename") {
		return errors.New("swap: /proc/swaps has no header line")
	}
	for _, l := range lines[1:] {
		if strings.TrimSpace(l) != "" {
			return fmt.Errorf("swap: /proc/swaps lists a swap area (%s)", strings.Fields(l)[0])
		}
	}
	for _, l := range strings.Split(string(meminfo), "\n") {
		f := strings.Fields(l)
		if len(f) == 0 || f[0] != "SwapTotal:" {
			continue
		}
		if len(f) != 3 || f[2] != "kB" {
			return fmt.Errorf("swap: /proc/meminfo SwapTotal is not a number of kB (%q)", l)
		}
		n, err := strconv.ParseUint(f[1], 10, 64)
		if err != nil {
			return fmt.Errorf("swap: /proc/meminfo SwapTotal is not a number (%q)", l)
		}
		if n != 0 {
			return fmt.Errorf("swap: /proc/meminfo SwapTotal is %d kB", n)
		}
		return nil
	}
	return errors.New("swap: /proc/meminfo has no SwapTotal")
}

// startSwapWatcher starts the one goroutine that guards the no-swap or the cgroup-no-swap path, with the check of that path.
func startSwapWatcher(check func() error) {
	go watchSwap(recheckInterval, check, nil)
}

// watchSwap runs check every interval until stop is closed (a nil stop never is), and when it fails (swap appears, or a file cannot be
// read or parsed), it calls the hook of OnSwapLoss with the reason, waits for it for at most swapLossHookWait and exits the process with
// ExitCodeSwapLoss.
func watchSwap(interval time.Duration, check func() error, stop <-chan struct{}) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
		}
		if err := check(); err != nil {
			loseSwap(err)
			return
		}
	}
}

// loseSwap runs the hook, bounded, and exits.
func loseSwap(reason error) {
	if hook := currentSwapLossHook(); hook != nil {
		done := make(chan struct{})
		go func() {
			defer close(done)
			defer func() { _ = recover() }() // a hook that panics does not keep the process alive
			hook(reason)
		}()
		select {
		case <-done:
		case <-time.After(swapLossHookWait):
		}
	}
	exitProcess(ExitCodeSwapLoss)
}
