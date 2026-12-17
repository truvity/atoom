// Command yubikeypiv is the thin main of the YubiKey PIV key driver: it serves the key port over the keys of a card, on a UNIX socket,
// and the unlock service on a local admin socket, and does nothing else. The library (github.com/truvity/atoom/key/yubikeypiv) is the
// driver; a larger system that needs a peer check, an owner, a signed key plan or a command line of its own wraps the library instead
// (sluis does). This main takes no key plan, so it releases no PIN to a peer: the PIN is delivered on the admin socket alone.
//
//	yubikeypiv serve --socket PATH --admin-socket PATH --node NAME --purposes FILE
//	                 [--allow-factory-defaults] [--boundary NAME] [--reader NAME] [--serial N] [--state-dir DIR] [--admin-uid N]
//	                 [--allow-uid UID]... [--allow-any-uid] [--socket-gid GID] [--socket-mode MODE]
//	yubikeypiv check --purposes FILE [--reader NAME] [--serial N] [--allow-factory-defaults]
//	yubikeypiv version  (also --version)
//
// --purposes names the JSON file in which the host declares its purposes: a name, an algorithm (ES384, ES256, RS256 or ECDH-P384), the
// operations (sign or agree) and, for a purpose that is not in the reference slot map (key/slotplan), its PIV slot
// (github.com/truvity/atoom/key/purpose). The driver holds a key for those names and no other, each in the slot the file or the map gives it.
//
// The key socket is guarded (github.com/truvity/atoom/socket, docs/socket-guard.md): mode 0600 and the uid of the process by default;
// the guard flags do not apply to the admin socket, which admits --admin-uid only. The driver holds the card exclusively and starts locked: it has no PIN until an administrator delivers it on the admin socket. A build
// without the build tag atoom_card has the same commands and refuses to open a card; the executable that talks to a card is built
// natively with the tag and CGO_ENABLED=1. The exit status is 0 on success, 1 on a refusal or a failure, 2 on a usage error.
//
// Every command but version first hardens the process (github.com/truvity/atoom/common/harden, record 0049): non-dumpable, no core file,
// no heap profile or debug endpoint, and the memory out of swap: all of it locked, or, where the lock is refused for want of a limit or a
// privilege, a host with no swap at all that a watcher keeps checking. A step that fails ends the main with status 1, so a host that has
// swap needs LimitMEMLOCK=infinity or CAP_IPC_LOCK (a unit of systemd, say). When the watcher finds swap, the main stops serving, wipes
// the PIN, closes the card and exits with status 70. The main is Linux only for that reason.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"runtime/debug"
	"syscall"
	"time"

	"github.com/truvity/atoom/common/harden"
	"github.com/truvity/atoom/key/purpose"
	"github.com/truvity/atoom/key/yubikeypiv"
	atoomsocket "github.com/truvity/atoom/socket"
)

// factoryHelp is the text of --allow-factory-defaults (yubikeypiv.Options.AllowFactoryDefaults).
const factoryHelp = "a card in factory state, on a bench or a developer's machine: make an absent key with the factory management key, and take the only card when --serial is not given"

// readerHelp is the text of --reader: the driver connects to this reader only, and refuses to choose among several.
const readerHelp = "the exact PC/SC reader name of the card; required when there is more than one reader (the refusal lists them), and the only reader the driver connects to"

// version is stamped at build time (-ldflags "-X main.version=..."); a build without it reports the module version.
var version = ""

func main() {
	if code := hardenFirst(os.Args[1:], os.Stderr, harden.Process); code != 0 {
		os.Exit(code)
	}
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// stopOnSwapLoss registers the hook of the no-swap path (harden.OnSwapLoss): when swap shows up while the main runs unlocked, it says so,
// ends the serving context and gives Run a moment to return, which closes the card and wipes the PIN on the way out. The process exits
// as soon as the hook returns, with harden.ExitCodeSwapLoss.
func stopOnSwapLoss(stderr io.Writer, stop context.CancelFunc) {
	harden.OnSwapLoss(func(reason error) {
		_, _ = fmt.Fprintln(stderr, "yubikeypiv: swap found while running without a memory lock, stopping:", reason)
		stop()
		time.Sleep(swapLossGrace)
	})
}

// swapLossGrace is how long the hook lets Run wipe the PIN and close the card; harden gives a hook a few seconds and then exits.
const swapLossGrace = 2 * time.Second

// hardenFirst hardens the process before anything else is opened (record 0049; github.com/truvity/atoom/common/harden): a main that
// holds the PIN of a card must be closed to dumps, locked in memory and free of debug endpoints. Every command but version takes the
// steps, and a step that fails ends the main with status 1 before the command is read. The start line of serve names the steps.
func hardenFirst(args []string, stderr io.Writer, process func() (harden.Report, error)) int {
	if len(args) > 0 && (args[0] == "version" || args[0] == "--version") {
		return 0
	}
	r, err := process()
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "yubikeypiv:", err)
		return 1
	}
	if len(args) > 0 && args[0] == "serve" {
		_, _ = fmt.Fprintln(stderr, "yubikeypiv: process hardened:", r)
	}
	return 0
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		_, _ = fmt.Fprintln(stderr, "usage: yubikeypiv serve|check|version")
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
	default:
		_, _ = fmt.Fprintf(stderr, "yubikeypiv: unknown command %q (serve, check or version)\n", args[0])
		return 2
	}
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

// fail prints the error and returns the exit status: 2 for a problem of the command line, 1 otherwise.
func fail(stderr io.Writer, err error) int {
	_, _ = fmt.Fprintln(stderr, "yubikeypiv:", err)
	if errors.Is(err, yubikeypiv.ErrSerial) {
		return 2
	}
	return 1
}

func serve(args []string, stderr io.Writer) int {
	fs := flag.NewFlagSet("yubikeypiv serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var guard atoomsocket.Flags
	guard.Register(fs)
	socket := fs.String("socket", "", "the UNIX socket of the key-store service (required)")
	adminSocket := fs.String("admin-socket", "", "the absolute path of the local admin socket that takes the PIN (required)")
	node := fs.String("node", "", "the node whose card this is (required)")
	factory := fs.Bool("allow-factory-defaults", false, factoryHelp)
	boundary := fs.String("boundary", "", "the boundary of the node, which a PIN release names")
	serial := fs.Uint("serial", 0, "the serial number of the card the driver is bound to; required without --allow-factory-defaults (with it, none means the only card)")
	reader := fs.String("reader", "", readerHelp)
	state := fs.String("state-dir", "", "the driver's own state directory, mode 0700: it holds the stop that a refused released PIN leaves")
	adminUID := fs.Uint("admin-uid", 0, "the uid that may use the admin socket (the socket is mode 0600 as well)")
	purposes := fs.String("purposes", "", "the JSON file of the purposes the host declares (required)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *socket == "" || *adminSocket == "" || *node == "" || *purposes == "" || fs.NArg() != 0 {
		_, _ = fmt.Fprintln(stderr, "yubikeypiv serve: --socket, --admin-socket, --node and --purposes are required")
		return 2
	}
	decls, err := readPurposes(*purposes)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "yubikeypiv serve:", err)
		return 2
	}
	cfg, err := guard.Config(*socket)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "yubikeypiv serve:", err)
		return 2
	}
	if *serial > 1<<32-1 {
		_, _ = fmt.Fprintln(stderr, "yubikeypiv serve: --serial is not a serial number")
		return 2
	}
	// The serial is checked before anything is opened: no socket, no card.
	if !*factory && *serial == 0 {
		return fail(stderr, yubikeypiv.ErrSerial)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	stopOnSwapLoss(stderr, stop)
	host := yubikeypiv.Host{Serve: func(ctx context.Context, path string, h http.Handler) error {
		return atoomsocket.Serve(ctx, cfg, path, h)
	}}
	uid := uint32(*adminUID) //nolint:gosec // a uid fits 32 bits
	admin := yubikeypiv.AdminConfig{Socket: *adminSocket, Allow: func(peer uint32) bool { return peer == uid }}
	opts := yubikeypiv.Options{AllowFactoryDefaults: *factory, Node: *node, Boundary: *boundary, Reader: *reader, Serial: uint32(*serial), StateDir: *state, Purposes: decls}
	if err := yubikeypiv.Run(ctx, opts, host, admin); err != nil {
		return fail(stderr, err)
	}
	return 0
}

// check opens the card, applies the firmware floor and verifies the attestation of every key it holds. It writes nothing. The card is
// exclusive, so it cannot run beside a driver that serves.
func check(args []string, stderr io.Writer) int {
	fs := flag.NewFlagSet("yubikeypiv check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	factory := fs.Bool("allow-factory-defaults", false, "check makes no key, so this only lets --serial be left out when there is one card")
	reader := fs.String("reader", "", readerHelp)
	serial := fs.Uint("serial", 0, "the serial number of the card; required without --allow-factory-defaults")
	purposes := fs.String("purposes", "", "the JSON file of the purposes the host declares (required)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 || *serial > 1<<32-1 || *purposes == "" {
		_, _ = fmt.Fprintln(stderr, "yubikeypiv check: --purposes is required, and nothing else is taken")
		return 2
	}
	decls, err := readPurposes(*purposes)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "yubikeypiv check:", err)
		return 2
	}
	if err := yubikeypiv.Check(yubikeypiv.Options{AllowFactoryDefaults: *factory, Reader: *reader, Serial: uint32(*serial), Purposes: decls}); err != nil {
		return fail(stderr, err)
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
