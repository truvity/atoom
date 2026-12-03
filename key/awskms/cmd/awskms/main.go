// Command awskms is the thin main of the AWS KMS key driver: it serves the key port over KMS keys, on a UNIX socket, and does nothing else.
// The library (github.com/truvity/atoom/key/awskms) is the driver; a program that needs the driver inside its own process (a Lambda
// function) links the library instead and needs no socket.
//
//	awskms serve --socket PATH --purposes FILE [--alias-prefix atoom] [--create-keys]
//	             [--allow-uid UID]... [--allow-any-uid] [--socket-gid GID] [--socket-mode MODE]
//	awskms version  (also --version)
//
// --purposes names the JSON file in which the host declares its purposes: a name, an algorithm (ES384, ES256, RS256 or ECDH-P384) and
// the operations (sign or agree) of each (github.com/truvity/atoom/key/purpose). The driver finds or makes a KMS key for those names only.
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

	"github.com/truvity/atoom/key/awskms"
	"github.com/truvity/atoom/key/purpose"
	atoomsocket "github.com/truvity/atoom/socket"
)

// version is stamped at build time (-ldflags "-X main.version=..."); a build without it reports the module version.
var version = ""

// newClient makes the KMS client from the SDK's default configuration; a test replaces it.
var newClient = func(ctx context.Context) (awskms.API, error) {
	cfg, err := config.LoadDefaultConfig(ctx)
	if err != nil {
		return nil, err
	}
	return kms.NewFromConfig(cfg), nil
}

func main() {
	os.Exit(atoomsocket.LambdaMain(os.Args, []string{"serve"}, os.Stderr, func(args []string) int { return run(args, os.Stdout, os.Stderr) }))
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
