// Command token is the thin main of the token block: it serves TokenService on a UNIX socket, over a seal block, and does nothing else.
// A host in another language reaches the block through it (record 0008: one implementation, in Go; sluis's Rust signer is such a host).
//
//	token serve --socket PATH --purposes FILE --seal-socket PATH [--store-socket PATH] [--node NAME] [--ring-prefix PREFIX]
//	            [--role server --installation NAME] [--allow-uid UID]... [--allow-any-uid] [--socket-gid GID] [--socket-mode MODE]
//	token serve --socket PATH --purposes FILE --key-socket PATH --store-socket PATH --installation NAME [--role server] [--node NAME]
//	            [--ring-prefix PREFIX] [the guard flags]
//	token serve --socket PATH --purposes FILE --store-socket PATH --role minter --installation NAME --root-socket PATH
//	            [--node NAME] [--ring-prefix PREFIX] [the guard flags]      (every purpose a wrapped-pair ring: no seal block)
//	token key-purposes --purposes FILE
//	token check --purposes FILE
//	token version  (also --version)
//
// --purposes names the JSON file in which the host declares the block's purposes (github.com/truvity/atoom/blocks/token,
// ParseDeclaration): each a name, its algorithm, the typ values it signs and its kid rule.
//
// With --seal-socket the block calls a seal block that another process serves (sluis key@). With --key-socket and --store-socket it
// hosts a seal block in this process over those two drivers, with the signing purposes of the declaration and no other, and is its only
// caller; key-purposes prints the declaration that key driver must be started with (the JSON file of its --purposes).
//
// A purpose with a ring (record 0024) keeps its ring in the store driver on --store-socket, under --ring-prefix (token-ring/ by default),
// which a declaration with a ring requires also with --seal-socket; --node names the node of this instance (the holder of the keys of its
// slots).
//
// A purpose with a wrapped-pair ring (record 0050) holds no slot. --role says what this process does with its pairs, and there is no
// default. A minter makes the next generation ahead through a ROOT purpose of the key driver on --root-socket (--key-socket when it is
// the same driver), keeps the pairs as blobs in the ring, and signs nothing: its root is declared encrypt only, and it needs no seal block
// for those purposes. A server signs through the seal block's SignWrapped, which opens the blob under its own root and signs in its own
// memory: it needs the seal block (--seal-socket, or a block hosted here over --key-socket whose root purpose is declared decrypt only,
// token key-purposes prints it), holds no root of its own and takes no --root-socket. The seal block declares each wrapped purpose with
// the ring's interval and an overlap of at most token.SealOverlap (a few seconds), or the server does not start. --installation is the installation of
// the encryption context, and the seal block's own.
//
// A process that hosts its seal block here (--key-socket, any declaration: the block may open keys in this process) and a minter
// (--role minter), which holds the only credential that can mint, each first harden the process (github.com/truvity/atoom/common/harden,
// records 0049 and 0056): non-dumpable, no core file, no heap profile or debug endpoint, and the memory out of swap (all locked, or a
// host with no swap that a watcher keeps checking), and it exits with status 1 when a step fails (a host that has swap needs
// RLIMIT_MEMLOCK unlimited or CAP_IPC_LOCK). When the watcher finds swap, the main stops serving, which closes a hosted seal block and
// zeroes its opened keys, and exits with status 70. A process over --seal-socket that is no minter opens nothing in this process, and
// the seal host hardens itself: it does not.
//
// The socket is guarded (github.com/truvity/atoom/socket, docs/socket-guard.md): mode 0600 and the uid of the process by default;
// --allow-uid names the callers. The guard is the access rule of this main: every caller it admits may sign by every purpose, so a host
// checks its claims before it calls (record 0020). The exit status is 0 on success, 1 on a failure, 2 on a usage error.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime/debug"
	"slices"
	"syscall"
	"time"

	"github.com/truvity/atoom/blocks/seal"
	"github.com/truvity/atoom/blocks/seal/gen/atoom/seal/v1alpha1/sealv1alpha1connect"
	"github.com/truvity/atoom/blocks/token"
	"github.com/truvity/atoom/common/call"
	"github.com/truvity/atoom/common/harden"
	"github.com/truvity/atoom/key/gen/atoom/key/v1alpha1/keyv1alpha1connect"
	"github.com/truvity/atoom/key/purpose"
	atoomsocket "github.com/truvity/atoom/socket"
	"github.com/truvity/atoom/store/gen/atoom/store/v1alpha1/storev1alpha1connect"
)

// version is stamped at build time (-ldflags "-X main.version=..."); a build without it reports the module version.
var version = ""

// hardenProcess is the process hardening of record 0049 (github.com/truvity/atoom/common/harden). The tests of this main run the
// command in their own process, which must not be closed to dumps or locked in memory, so they replace it; the binary never does.
var hardenProcess = harden.Process

// onSwapLoss registers the hook of the no-swap path (harden.OnSwapLoss); the tests replace it to see that it comes before hardenProcess.
var onSwapLoss = harden.OnSwapLoss

// swapLossGrace is how long the hook of the no-swap path lets serve return and the hosted seal block zero its opened keys; harden gives a
// hook a few seconds and then exits.
const swapLossGrace = 2 * time.Second

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		_, _ = fmt.Fprintln(stderr, "usage: token serve|key-purposes|check|version")
		return 2
	}
	switch args[0] {
	case "version", "--version":
		_, _ = fmt.Fprintln(stdout, versionString())
		return 0
	case "serve":
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		return serve(ctx, args[1:], stderr)
	case "key-purposes":
		return keyPurposes(args[1:], stdout, stderr)
	case "check":
		return check(args[1:], stderr)
	default:
		_, _ = fmt.Fprintf(stderr, "token: unknown command %q (serve, key-purposes, check or version)\n", args[0])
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

// errUsage is a refusal of the command line.
var errUsage = errors.New("usage")

// serve serves until ctx ends.
func serve(ctx context.Context, args []string, stderr io.Writer) int {
	fs := flag.NewFlagSet("token serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var guard atoomsocket.Flags
	guard.Register(fs)
	socket := fs.String("socket", "", "the UNIX socket to serve on (required)")
	purposes := fs.String("purposes", "", "the JSON file of the block's purposes (required)")
	sealSocket := fs.String("seal-socket", "", "the UNIX socket of the seal block that holds the keys")
	keySocket := fs.String("key-socket", "", "host a seal block in this process over the key driver on this socket")
	storeSocket := fs.String("store-socket", "", "the store driver on this socket: the hosted seal block's, and the rings'")
	installation := fs.String("installation", "", "the installation of the hosted seal block and of the wrapped pairs' encryption context")
	node := fs.String("node", "", "the node of this instance, for the rings")
	ringPrefix := fs.String("ring-prefix", "", "the prefix of the rings' items in the store (token-ring/ when empty)")
	role := fs.String("role", "", "minter or server: this instance's role on the root of the wrapped pairs (required with a wrapped-pair ring)")
	rootSocket := fs.String("root-socket", "", "a minter's: the key driver on this socket serves the root that makes the wrapped pairs (--key-socket when empty)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *socket == "" || *purposes == "" || fs.NArg() != 0 {
		_, _ = fmt.Fprintln(stderr, "token serve: --socket and --purposes are required")
		return 2
	}
	decls, err := readPurposes(*purposes)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "token serve:", err)
		return 2
	}
	wrapped := slices.ContainsFunc(decls, func(p token.Purpose) bool { return p.Ring != nil && p.Ring.Wrapped != nil })
	minter, server := wrapped && *role == string(token.RoleMinter), wrapped && *role == string(token.RoleServer)
	// The seal block is called for every purpose of a key of the key port, and by a server for the wrapped pairs (record 0050): it opens
	// them under its own root and signs. A minter of wrapped pairs only has no seal block to call, it makes the pairs on --root-socket.
	needSeal := server || slices.ContainsFunc(decls, func(p token.Purpose) bool { return p.Ring == nil || p.Ring.Wrapped == nil })
	switch {
	case needSeal && (*sealSocket != "") == (*keySocket != ""):
		_, _ = fmt.Fprintln(stderr, "token serve: --seal-socket, or --key-socket, --store-socket and --installation")
		return 2
	case needSeal && *sealSocket == "" && (*storeSocket == "" || *installation == ""):
		_, _ = fmt.Fprintln(stderr, "token serve: --key-socket, --store-socket and --installation go together")
		return 2
	case wrapped && !minter && !server:
		_, _ = fmt.Fprintln(stderr, "token serve: a purpose has a wrapped-pair ring: --role is minter or server (there is no default)")
		return 2
	case wrapped && *installation == "":
		_, _ = fmt.Fprintln(stderr, "token serve: a purpose has a wrapped-pair ring: --installation is required (the installation of its encryption context)")
		return 2
	case minter && *rootSocket == "" && *keySocket == "":
		_, _ = fmt.Fprintln(stderr, "token serve: a minter makes the pairs through the root layer of the key port: --root-socket (or --key-socket) is required")
		return 2
	case server && *rootSocket != "":
		_, _ = fmt.Fprintln(stderr, "token serve: --root-socket is the minter's; a server holds no root, its seal block opens the pairs (--seal-socket, or --key-socket whose root declares decrypt only)")
		return 2
	case !wrapped && (*role != "" || *rootSocket != ""):
		_, _ = fmt.Fprintln(stderr, "token serve: --role and --root-socket are for a wrapped-pair ring, and no purpose has one")
		return 2
	}
	if *storeSocket == "" && slices.ContainsFunc(decls, func(p token.Purpose) bool { return p.Ring != nil }) {
		_, _ = fmt.Fprintln(stderr, "token serve: a purpose has a ring: --store-socket names the store that keeps it")
		return 2
	}
	cfg, err := guard.Config(*socket)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "token serve:", err)
		return 2
	}
	// The rule of records 0049 and 0056: a process that hosts a seal block hardens itself, whatever the block is asked to do today. With
	// --key-socket the seal block lives in this process (sealFor, seal.New), so it may open keys here: the wrapped pairs of a server, or
	// any key a later change has it open. A minter holds the only credential that can mint (and a later form of minting would put
	// plaintext in it). Both are hardened before any key client or seal block is made. A process over --seal-socket that mints nothing
	// opens nothing here (the seal host opens the keys, and hardens itself), so it is not hardened.
	hostsSeal := needSeal && *sealSocket == ""
	if minter || hostsSeal {
		// When the watcher of the no-swap path finds swap (harden.OnSwapLoss), the hook ends the serving context and gives the return of
		// serve a moment: closing the hosted seal block, if any (the deferred closeSeal), zeroes the opened scalars. The process exits
		// right after the hook, with harden.ExitCodeSwapLoss. Registered before Process, so that no window is open without it.
		var cancel context.CancelFunc
		ctx, cancel = context.WithCancel(ctx)
		defer cancel()
		onSwapLoss(func(reason error) {
			_, _ = fmt.Fprintln(stderr, "token: swap found while running without a memory lock, stopping:", reason)
			cancel()
			time.Sleep(swapLossGrace)
		})
		r, err := hardenProcess()
		if err != nil {
			_, _ = fmt.Fprintln(stderr, "token serve:", err)
			return 1
		}
		_, _ = fmt.Fprintln(stderr, "token: process hardened:", r)
	}
	opts := token.Options{Purposes: decls, Rules: token.AllowAll(), Node: *node, RingPrefix: *ringPrefix}
	if needSeal {
		sealClient, closeSeal, err := sealFor(ctx, decls, minter, *sealSocket, *keySocket, *storeSocket, *installation)
		if err != nil {
			_, _ = fmt.Fprintln(stderr, "token serve:", err)
			if errors.Is(err, errUsage) {
				return 2
			}
			return 1
		}
		defer closeSeal()
		opts.Seal = sealClient
	}
	if wrapped {
		opts.Role, opts.Installation = token.Role(*role), *installation
	}
	if minter {
		root := *rootSocket
		if root == "" {
			root = *keySocket
		}
		opts.Keys = keyv1alpha1connect.NewKeyStoreServiceClient(atoomsocket.Client(root), "http://key", call.ClientOptions()...)
	}
	if *storeSocket != "" {
		opts.Items = storev1alpha1connect.NewItemServiceClient(atoomsocket.Client(*storeSocket), "http://store", call.ClientOptions()...)
	}
	b, err := token.New(ctx, opts)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "token:", err)
		return 1
	}
	path, h := b.Handler()
	if err := atoomsocket.Serve(ctx, cfg, path, h); err != nil {
		_, _ = fmt.Fprintln(stderr, "token:", err)
		return 1
	}
	return 0
}

// sealFor is the client of the seal block: on a socket, or a block hosted here over a key driver and a store driver. A block hosted here
// declares the wrapped-pair purposes (seal.UseSignWrapped, with the root that token.SealRoot names, declared with decrypt only) for a
// server, which signs through it; a minter makes the pairs and opens none, so its hosted block declares the other purposes only.
func sealFor(ctx context.Context, decls []token.Purpose, minter bool, sealSocket, keySocket, storeSocket, installation string) (sealv1alpha1connect.SealServiceClient, func(), error) {
	if sealSocket != "" {
		return sealv1alpha1connect.NewSealServiceClient(atoomsocket.Client(sealSocket), "http://seal", call.ClientOptions()...), func() {}, nil
	}
	if minter {
		decls = slices.DeleteFunc(slices.Clone(decls), func(p token.Purpose) bool { return p.Ring != nil && p.Ring.Wrapped != nil })
	}
	ps, err := token.SealPurposes(decls)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: --purposes: %w", errUsage, err)
	}
	root, err := token.SealRoot(decls)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: --purposes: %w", errUsage, err)
	}
	s, err := seal.New(ctx, seal.Options{
		Keys:         keyv1alpha1connect.NewKeyStoreServiceClient(atoomsocket.Client(keySocket), "http://key", call.ClientOptions()...),
		Items:        storev1alpha1connect.NewItemServiceClient(atoomsocket.Client(storeSocket), "http://store", call.ClientOptions()...),
		Purposes:     ps,
		Rules:        seal.AllowAll(), // the token block in this process is its one caller
		Installation: installation,
		RootPurpose:  root,
	})
	if err != nil {
		return nil, nil, err
	}
	hc, stop := atoomsocket.InProcess(s.Handler())
	return sealv1alpha1connect.NewSealServiceClient(hc, "http://seal", call.ClientOptions()...), func() { stop(); s.Close() }, nil
}

func keyPurposes(args []string, stdout, stderr io.Writer) int {
	decls, code := purposesFlag("token key-purposes", args, stderr)
	if code != 0 {
		return code
	}
	ps, err := token.SealPurposes(decls)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "token key-purposes:", err)
		return 2
	}
	root, err := token.SealRoot(decls)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "token key-purposes:", err)
		return 2
	}
	set, err := purpose.New(seal.KeyPurposesRoot("", root, ps))
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "token key-purposes:", err)
		return 1
	}
	raw, err := purpose.Marshal(set)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "token key-purposes:", err)
		return 1
	}
	_, _ = fmt.Fprintln(stdout, string(raw))
	return 0
}

func check(args []string, stderr io.Writer) int {
	_, code := purposesFlag("token check", args, stderr)
	return code
}

func purposesFlag(name string, args []string, stderr io.Writer) ([]token.Purpose, int) {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	purposes := fs.String("purposes", "", "the JSON file of the block's purposes (required)")
	if err := fs.Parse(args); err != nil {
		return nil, 2
	}
	if *purposes == "" || fs.NArg() != 0 {
		_, _ = fmt.Fprintln(stderr, name+": --purposes is required")
		return nil, 2
	}
	decls, err := readPurposes(*purposes)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, name+":", err)
		return nil, 2
	}
	return decls, 0
}

// readPurposes reads the declaration file. The message names the path and a word, never a value of the file.
func readPurposes(path string) ([]token.Purpose, error) {
	f, err := os.Open(path) //nolint:gosec // the path is the operator's flag
	if err != nil {
		return nil, fmt.Errorf("--purposes: %s cannot be read", path)
	}
	defer func() { _ = f.Close() }()
	decls, err := token.ParseDeclaration(f)
	if err != nil {
		return nil, fmt.Errorf("--purposes %s: %w", path, err)
	}
	return decls, nil
}
