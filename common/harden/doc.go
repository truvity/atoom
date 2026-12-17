// Package harden is the process hardening that record 0049 asks of every process that holds opened keys or a software root: a thin
// main, or a host that wraps a driver or a block, calls Process once, first thing in main and before any key is opened, and does
// not start when it returns an error.
//
// # The steps
//
// Process applies four steps, in this order, and each one is required. The first that fails ends Process with a *StepError that
// names it, and the host must not start.
//
//  1. dumpable: prctl(PR_SET_DUMPABLE, 0), read back with PR_GET_DUMPABLE. The process writes no core file, and a process of the
//     same user cannot ptrace it or read its memory through /proc.
//  2. core-limit: setrlimit(RLIMIT_CORE, 0, 0), read back with getrlimit. A core file is never written, and the limit cannot be
//     raised again by the process.
//  3. no-debug: runtime.MemProfileRate is set to 0 (the heap is not sampled), and http.DefaultServeMux must hold no handler for
//     /debug/pprof/ or /debug/vars. A program that links net/http/pprof or expvar registers them on the default mux, and such a
//     program does not start. A host that serves on a mux or a handler of its own checks each one with CheckNoDebug.
//  4. memory-lock: mlockall(MCL_CURRENT|MCL_FUTURE|MCL_ONFAULT). Every page of the process is locked into RAM when it is first
//     touched, and so never swapped out. This is how the Go heap is locked: the seal block's opened scalars live there, and a
//     Go heap cannot be locked page by page. If the kernel rejects MCL_ONFAULT (before Linux 4.4) the call is made once more with
//     MCL_CURRENT|MCL_FUTURE only.
//
// The order is not arbitrary. The process is made non-dumpable and its core limit is zero before anything else, so that a crash in
// a later step leaves no dump. The memory lock is last because it is the step that depends on the environment (the next section),
// and a process that is already closed to dumps and debug is the one that may fail there.
//
// # The memory lock needs a limit that allows it
//
// mlockall counts against RLIMIT_MEMLOCK unless the process has CAP_IPC_LOCK. With MCL_CURRENT the kernel compares the size of
// the whole address space of the process, not what is resident, with the limit, and a Go program reserves much more than it uses.
// The host therefore needs RLIMIT_MEMLOCK unlimited (a systemd unit says LimitMEMLOCK=infinity), or CAP_IPC_LOCK
// (AmbientCapabilities=CAP_IPC_LOCK); a container needs the same of its runtime. The error of the step says so. MCL_FUTURE also
// means that a later mapping that the limit does not allow (a new thread stack, a growing heap) fails: size the limit for the
// host, and do not set it near the size of the process.
//
// # Why there is no opt-out
//
// Record 0049 says that a process that cannot do one of these steps does not start. Process takes no argument and has no switch
// that skips a step, and the package has no such flag to add later: a host that holds opened keys either is hardened or does not
// run. The reservation of an Options argument was dropped for that reason; a later step is added to Process itself, for every host
// at once, and Report names the steps that were applied so that a host can log them in one line.
//
// Process logs nothing. The Report is plain data, and the host puts it in its start line.
//
// # Locked memory for small secrets
//
// A Locked is a page-aligned anonymous mapping that is mlocked and excluded from core dumps (MADV_DONTDUMP). It is the resting
// place of a small secret that a driver keeps for a long time, such as the PIN of a card, and, unlike mlockall, it can be wiped
// and given back. It is not a way to lock a Go value: a copy that is made on the Go heap is locked only by the memory-lock step of
// Process, and Go cannot wipe every copy of a value it has moved.
//
// # Platforms
//
// The steps are Linux system calls, and a production host is Linux. On another platform Process returns an error that wraps
// ErrUnsupported, and so does NewLocked. A development host on such a platform decides for itself whether it runs without
// hardening (it knows where it runs, and it says so in its own log); a production host treats any error of Process as fatal. This
// package has no setting that lets a Linux host skip a step or turns an unsupported platform into a success.
package harden
