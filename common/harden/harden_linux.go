//go:build linux

package harden

import (
	"errors"
	"fmt"
	"net/http"
	"runtime"
	"syscall"
)

// The constants of linux/prctl.h, linux/mman.h and linux/mman-common.h that package syscall does not name.
const (
	prGetDumpable = 3
	prSetDumpable = 4
	mclOnFault    = 4  // MCL_ONFAULT: lock a page when it is first touched, so that the call does not fault the whole address space in.
	madvDontDump  = 16 // MADV_DONTDUMP
)

// Process hardens the process, in the order the package comment gives: non-dumpable, no core file, no heap profile and no debug
// endpoint on the default mux, and all memory locked. It is called once, first thing in main, before any key is opened, and a host
// that gets an error does not start. The Report names the steps that were applied; when Process fails, it names those that were
// applied before the step that failed.
func Process() (Report, error) {
	var r Report
	steps := []struct {
		name string
		do   func() (string, error)
	}{
		{StepDumpable, setNonDumpable},
		{StepCoreLimit, setNoCoreFile},
		{StepNoDebug, setNoDebug},
		{StepMemoryLock, lockAllMemory},
	}
	for _, s := range steps {
		what, err := s.do()
		if err != nil {
			return r, &StepError{Step: s.name, Err: err}
		}
		r.Steps = append(r.Steps, s.name+": "+what)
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

// lockAllMemory locks every page of the process, present and future, into RAM.
func lockAllMemory() (string, error) {
	flags := syscall.MCL_CURRENT | syscall.MCL_FUTURE | mclOnFault
	what := "mlockall(MCL_CURRENT|MCL_FUTURE|MCL_ONFAULT)"
	err := syscall.Mlockall(flags)
	if errors.Is(err, syscall.EINVAL) {
		// A kernel before 4.4 does not know MCL_ONFAULT.
		flags = syscall.MCL_CURRENT | syscall.MCL_FUTURE
		what = "mlockall(MCL_CURRENT|MCL_FUTURE)"
		err = syscall.Mlockall(flags)
	}
	if err != nil {
		return "", fmt.Errorf("%s: %w: the host needs RLIMIT_MEMLOCK unlimited (LimitMEMLOCK=infinity) or CAP_IPC_LOCK", what, err)
	}
	return what, nil
}
