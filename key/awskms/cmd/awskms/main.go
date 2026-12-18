// Command awskms is the thin main of the AWS KMS key driver: it serves the key port over KMS keys, on a UNIX socket, and does nothing else.
// The library (github.com/truvity/atoom/key/awskms) is the driver; a program that needs the driver inside its own process (a Lambda
// function) links the library instead and needs no socket.
//
//	awskms serve --socket PATH --purposes FILE [--alias-prefix atoom] [--create-keys]
//	             [--allow-uid UID]... [--allow-any-uid] [--socket-gid GID] [--socket-mode MODE]
//	awskms version  (also --version)
//
// --purposes names the JSON file in which the host declares its purposes: a name, an algorithm (ES384, ES256, RS256, ECDH-P384 or ROOT)
// and the operations (sign, agree, encrypt or decrypt) of each (github.com/truvity/atoom/key/purpose). The driver finds or makes a KMS key for those names only.
//
// The region, the credentials and an endpoint of another place (AWS_ENDPOINT_URL_KMS) come from the AWS SDK's own configuration chain:
// the environment, the shared files, the role of the host. The socket is guarded
// (github.com/truvity/atoom/socket, docs/socket-guard.md): mode 0600 and the uid of the process by default, so that no other process may
// sign with the keys; --allow-uid names the callers, and a caller outside the set is refused with the reason caller. The exit status is 0
// on success, 1 on a failure, 2 on a usage error.
//
// Started by Lambda as the extension atoom-key-awskms (no argument, AWS_LAMBDA_RUNTIME_API set), it serves with the flags of
// ATOOM_KEY_AWSKMS_ARGS, a JSON array, on /tmp/atoom/key-awskms.sock unless they name --socket, registers with the Extensions API once the
// socket answers and stops on SHUTDOWN (socket.LambdaMain, record 0038).
//
// When the declaration brings key material into this process, serve first hardens it (github.com/truvity/atoom/common/harden, records
// 0049 and 0055): a ROOT purpose with decrypt or encrypt (Decrypt and GenerateDataKey answer working keys in the clear), or any purpose
// that allows agree (Ecdh is KMS DeriveSharedSecret, which answers the raw ECDH shared secret, from which the host derives its keys). It is
// non-dumpable, writes no core file, has no heap profile or debug endpoint, and keeps its memory out of swap: all of it locked, or, where
// the lock is refused for want of a limit or a privilege, a host with no swap or a cgroup that cannot swap, which a watcher keeps checking.
// A step that fails ends the main with status 1 before the AWS client is made, so a host that has swap needs RLIMIT_MEMLOCK unlimited or
// CAP_IPC_LOCK; on a system other than Linux such a declaration does not start. When the watcher finds swap, the main stops serving and
// exits with status 70. The hardening runs inside serve, after the declaration is read, so the Lambda extension, whose flags come from
// ATOOM_KEY_AWSKMS_ARGS, is hardened the same way before its socket answers. A declaration of signing keys only is not hardened, because a
// signature is not a secret, and neither is a root or an agreement key that allows no operation; version never is.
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

	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/kms"

	"github.com/truvity/atoom/common/harden"
	"github.com/truvity/atoom/key/awskms"
	"github.com/truvity/atoom/key/purpose"
	atoomsocket "github.com/truvity/atoom/socket"
)

// version is stamped at build time (-ldflags "-X main.version=..."); a build without it reports the module version.
var version = ""

// hardenProcess is the process hardening of record 0049 (github.com/truvity/atoom/common/harden). The tests of this main run the
// command in their own process, which must not be closed to dumps or locked in memory, so they replace it; the binary never does.
var hardenProcess = harden.Process

// onSwapLoss registers the hook of the watcher of a path without the lock (harden.OnSwapLoss); a test replaces it to see that the hook is
// registered before hardenProcess is called.
var onSwapLoss = harden.OnSwapLoss

// newClient makes the KMS client from the SDK's default configuration; a test replaces it.
var newClient = func(ctx context.Context) (awskms.API, error) {
	cfg, err := config.LoadDefaultConfig(ctx)
	if err != nil {
		return nil, err
	}
	return kms.NewFromConfig(cfg), nil
}

func main() {
	os.Exit(lambdaMain(os.Args, os.Stdout, os.Stderr))
}

// lambdaMain is the whole main given its command line: run, or, started by Lambda as the extension atoom-key-awskms, run with the flags
// of ATOOM_KEY_AWSKMS_ARGS (socket.LambdaMain). A test drives it as Lambda does.
func lambdaMain(argv []string, stdout, stderr io.Writer) int {
	return atoomsocket.LambdaMain(argv, []string{"serve"}, stderr, func(args []string) int { return run(args, stdout, stderr) })
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		_, _ = fmt.Fprintln(stderr, "usage: awskms serve|version")
		return 2
	}
	switch args[0] {
	case "version", "--version":
		_, _ = fmt.Fprintln(stdout, versionString())
		return 0
	case "serve":
		return serve(args[1:], stderr)
	default:
		_, _ = fmt.Fprintf(stderr, "awskms: unknown command %q (serve or version)\n", args[0])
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

func serve(args []string, stderr io.Writer) int {
	fs := flag.NewFlagSet("awskms serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var guard atoomsocket.Flags
	guard.Register(fs)
	socket := fs.String("socket", "", "the UNIX socket to serve on (required)")
	prefix := fs.String("alias-prefix", awskms.DefaultAliasPrefix, "the prefix of the aliases of the keys: alias/<prefix>/<purpose>")
	create := fs.Bool("create-keys", false, "let Ensure make the key of a purpose that has none (CreateKey, CreateAlias, tags)")
	purposes := fs.String("purposes", "", "the JSON file of the purposes the host declares (required)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *socket == "" || *purposes == "" || fs.NArg() != 0 {
		_, _ = fmt.Fprintln(stderr, "awskms serve: --socket and --purposes are required")
		return 2
	}
	decls, err := readPurposes(*purposes)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "awskms serve:", err)
		return 2
	}
	cfg, err := guard.Config(*socket)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "awskms serve:", err)
		return 2
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	// A root that decrypts or encrypts, or a purpose that agrees, puts key material in the clear through this process (Decrypt and
	// GenerateDataKey answer working keys, DeriveSharedSecret the shared secret), so the process is hardened before the client is made
	// (records 0049 and 0055). A declaration of signing keys only sees no secret, and is not hardened.
	if bringsKeyMaterial(decls) {
		// When the watcher of the no-swap path finds swap (harden.OnSwapLoss), the main says so and stops serving; the process exits
		// right after, with harden.ExitCodeSwapLoss. Registered before Process, so that no window is open without it.
		onSwapLoss(func(reason error) {
			_, _ = fmt.Fprintln(stderr, "awskms: swap found while running without a memory lock, stopping:", reason)
			stop()
		})
		r, err := hardenProcess()
		if err != nil {
			_, _ = fmt.Fprintln(stderr, "awskms serve:", err)
			return 1
		}
		_, _ = fmt.Fprintln(stderr, "awskms: process hardened:", r)
	}
	api, err := newClient(ctx)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "awskms: the AWS configuration:", err)
		return 1
	}
	host := awskms.Host{Serve: func(ctx context.Context, path string, h http.Handler) error {
		return atoomsocket.Serve(ctx, cfg, path, h)
	}}
	if err := awskms.Run(ctx, awskms.Options{KMS: api, Purposes: decls, AliasPrefix: *prefix, CreateKeys: *create}, host); err != nil {
		_, _ = fmt.Fprintln(stderr, "awskms:", err)
		if errors.Is(err, awskms.ErrAliasPrefix) {
			return 2
		}
		return 1
	}
	return 0
}

// bringsKeyMaterial says whether the declaration lets a call carry key material in the clear through this process: a ROOT purpose that
// allows decrypt or encrypt (Decrypt and GenerateDataKey answer working keys, Encrypt takes them), or any purpose that allows agree
// (Ecdh is DeriveSharedSecret, which answers the raw ECDH shared secret, from which the host derives its keys). A signature is not a
// secret, so a declaration of signing keys only brings none, and neither does a key that allows no operation.
func bringsKeyMaterial(decls []purpose.Declaration) bool {
	for _, d := range decls {
		if d.Allows(purpose.Agree) {
			return true
		}
		if d.Algorithm == purpose.ROOT && (d.Allows(purpose.Decrypt) || d.Allows(purpose.Encrypt)) {
			return true
		}
	}
	return false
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
