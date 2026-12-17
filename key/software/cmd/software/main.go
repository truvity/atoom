// Command software is the thin main of the software key driver: it serves the key port over keys held in files, on a UNIX
// socket, and does nothing else. The library (github.com/truvity/atoom/key/software) is the driver; a larger system that needs names for
// its callers or a command line of its own wraps the library instead (sluis does, until its host is deleted).
//
//	software serve --socket PATH --state-dir DIR --purposes FILE [--lab-root]
//	               [--allow-uid UID]... [--allow-any-uid] [--socket-gid GID] [--socket-mode MODE]
//	software check --state-dir DIR --purposes FILE [--lab-root]
//	software root-version --state-dir DIR --purposes FILE --purpose NAME
//	software version  (also --version)
//
// --purposes names the JSON file in which the host declares its purposes: a name, an algorithm (ES384, ES256, RS256 or ECDH-P384) and
// the operations (sign or agree) of each (github.com/truvity/atoom/key/purpose). The driver holds a key for those names and no other.
//
// --lab-root turns on the lab root (record 0048, driver (b)): a purpose declared ROOT (operations encrypt, decrypt or both) is served by
// the root layer of the port over its root key set file in the state directory. FOR DEVELOPMENT AND LAB HOSTS ONLY (record 0049): the
// key set is as copyable as any key file, and a host that issues production tokens never passes it. Without it a ROOT purpose refuses
// the start. root-version makes the root key set of a ROOT purpose of the declaration, or adds a new version to it, and prints the new
// version; a running driver uses it from its next start, and blobs made under older versions keep opening.
//
// The socket is guarded (github.com/truvity/atoom/socket, docs/socket-guard.md): mode 0600 and the uid of the process by default, so
// that no other process may use the keys; --allow-uid names the callers, and a caller outside the set is refused with the reason
// caller. The exit status is 0 on success, 1 on a refusal or a failure, 2 on a usage error.
//
// Started by Lambda as the extension atoom-key-software (no argument, AWS_LAMBDA_RUNTIME_API set), it serves with the flags of
// ATOOM_KEY_SOFTWARE_ARGS, a JSON array, on /tmp/atoom/key-software.sock unless they name --socket, registers with the Extensions API once the
// socket answers and stops on SHUTDOWN (socket.LambdaMain, record 0038).
//
// Every command but version first hardens the process (github.com/truvity/atoom/common/harden, record 0049): non-dumpable, no core file,
// no heap profile or debug endpoint, and the memory out of swap: all of it locked, or, where the lock is refused for want of a limit or a
// privilege, a host with no swap at all that a watcher keeps checking. A step that fails ends the main with status 1, so a host that has
// swap needs RLIMIT_MEMLOCK unlimited or CAP_IPC_LOCK. When the watcher finds swap, the main stops serving and exits with status 70.
// The main is Linux only for that reason.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"runtime/debug"
	"syscall"

	"github.com/truvity/atoom/common/harden"
	"github.com/truvity/atoom/key/purpose"
	"github.com/truvity/atoom/key/software"
	atoomsocket "github.com/truvity/atoom/socket"
)

// version is stamped at build time (-ldflags "-X main.version=..."); a build without it reports the module version.
var version = ""

func main() {
	if code := hardenFirst(os.Args[1:], os.Stderr, harden.Process); code != 0 {
		os.Exit(code)
	}
	os.Exit(atoomsocket.LambdaMain(os.Args, []string{"serve"}, os.Stderr, func(args []string) int { return run(args, os.Stdout, os.Stderr) }))
}

// hardenFirst hardens the process before anything else is opened (record 0049; github.com/truvity/atoom/common/harden): a main that
// holds a software root must be closed to dumps, locked in memory and free of debug endpoints. Every command but version takes the
// steps, and a step that fails ends the main with status 1 before the command is read. The start line of serve, and of the Lambda
// extension (no argument), names the steps.
func hardenFirst(args []string, stderr io.Writer, process func() (harden.Report, error)) int {
	if len(args) > 0 && (args[0] == "version" || args[0] == "--version") {
		return 0
	}
	r, err := process()
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "software:", err)
		return 1
	}
	if len(args) == 0 || args[0] == "serve" {
		_, _ = fmt.Fprintln(stderr, "software: process hardened:", r)
	}
	return 0
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		_, _ = fmt.Fprintln(stderr, "usage: software serve|check|root-version|version")
		return 2
	}
	switch args[0] {
	case "version", "--version":
		_, _ = fmt.Fprintln(stdout, versionString())
		return 0
	case "serve":
		return serve(args[1:], stderr)
	case "check":
		return check(args[1:], stderr)
	case "root-version":
		return rootVersion(args[1:], stdout, stderr)
	default:
		_, _ = fmt.Fprintf(stderr, "software: unknown command %q (serve, check, root-version or version)\n", args[0])
		return 2
	}
}

// rootVersion makes the lab root's key set of a ROOT purpose, or adds a version to it, and prints the new version (software.AddRootVersion).
func rootVersion(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("software root-version", flag.ContinueOnError)
	fs.SetOutput(stderr)
	state := fs.String("state-dir", "", "the directory of the key files, mode 0700 (required)")
	purposes := fs.String("purposes", "", "the JSON file of the purposes the host declares (required)")
	name := fs.String("purpose", "", "the ROOT purpose of the declaration whose root key set gets a new version (required)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *state == "" || *purposes == "" || *name == "" || fs.NArg() != 0 {
		_, _ = fmt.Fprintln(stderr, "software root-version: --state-dir, --purposes and --purpose are required")
		return 2
	}
	decls, err := readPurposes(*purposes)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "software root-version:", err)
		return 2
	}
	v, err := software.AddRootVersion(*state, decls, *name)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "software:", err)
		return 1
	}
	_, _ = fmt.Fprintln(stdout, v)
	return 0
}

func versionString() string {
	if version != "" {
		return version
	}
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" {
		return bi.Main.Version
	}
	return "(devel)"
}

func serve(args []string, stderr io.Writer) int {
	fs := flag.NewFlagSet("software serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var guard atoomsocket.Flags
	guard.Register(fs)
	socket := fs.String("socket", "", "the UNIX socket to serve on (required)")
	state := fs.String("state-dir", "", "the directory of the key files, mode 0700 (required)")
	purposes := fs.String("purposes", "", "the JSON file of the purposes the host declares (required)")
	labRoot := fs.Bool("lab-root", false, "serve ROOT purposes from root key set files of the state directory: development and lab hosts only (record 0049)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *socket == "" || *state == "" || *purposes == "" || fs.NArg() != 0 {
		_, _ = fmt.Fprintln(stderr, "software serve: --socket, --state-dir and --purposes are required")
		return 2
	}
	decls, err := readPurposes(*purposes)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "software serve:", err)
		return 2
	}
	cfg, err := guard.Config(*socket)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "software serve:", err)
		return 2
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	// When the watcher of the no-swap path finds swap (harden.OnSwapLoss), the main says so and stops serving; the process exits right
	// after, with harden.ExitCodeSwapLoss. There is no natural wipe to call: the driver keeps its parsed keys (crypto.Signer values of
	// the standard library) for its lifetime and has no Close, and the exit that follows ends the process that holds them.
	harden.OnSwapLoss(func(reason error) {
		_, _ = fmt.Fprintln(stderr, "software: swap found while running without a memory lock, stopping:", reason)
		stop()
	})
	host := software.Host{Serve: func(ctx context.Context, path string, h http.Handler) error {
		return atoomsocket.Serve(ctx, cfg, path, h)
	}}
	opts := software.Options{StateDir: *state, Purposes: decls, LabRoot: *labRoot}
	if err := software.Run(ctx, opts, host); err != nil {
		_, _ = fmt.Fprintln(stderr, "software:", err)
		return 1
	}
	return 0
}

func check(args []string, stderr io.Writer) int {
	fs := flag.NewFlagSet("software check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	state := fs.String("state-dir", "", "the directory of the key files (required)")
	purposes := fs.String("purposes", "", "the JSON file of the purposes the host declares (required)")
	labRoot := fs.Bool("lab-root", false, "take ROOT purposes and check their root key set files, as serve --lab-root does")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *state == "" || *purposes == "" || fs.NArg() != 0 {
		_, _ = fmt.Fprintln(stderr, "software check: --state-dir and --purposes are required")
		return 2
	}
	decls, err := readPurposes(*purposes)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "software check:", err)
		return 2
	}
	if err := software.CheckOptions(software.Options{StateDir: *state, Purposes: decls, LabRoot: *labRoot}); err != nil {
		_, _ = fmt.Fprintln(stderr, "software:", err)
		return 1
	}
	return 0
}

// readPurposes reads the declaration file and checks it, and returns the declarations. A file that cannot be read or is not a
// declaration is a refusal of the command line (status 2), and the message names a path and a word, never a value of the file.
func readPurposes(path string) ([]purpose.Declaration, error) {
	f, err := os.Open(path) //nolint:gosec // the path is the operator's flag
	if err != nil {
		return nil, fmt.Errorf("--purposes: %s cannot be read", path)
	}
	defer func() { _ = f.Close() }()
	set, err := purpose.Parse(f)
	if err != nil {
		return nil, fmt.Errorf("--purposes %s: %w", path, err)
	}
	return set.List(), nil
}
