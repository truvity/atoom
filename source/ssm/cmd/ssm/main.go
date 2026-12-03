// Command ssm is the thin main of the AWS Systems Manager Parameter Store driver of the source port: it serves the parameters below one path,
// SecureStrings decrypted, on a UNIX socket, and does nothing else. The library (github.com/truvity/atoom/source/ssm) is the driver; a
// program that needs the driver inside its own process (a Lambda function) links the library instead and needs no socket.
//
//	ssm serve --socket PATH [--path /HIERARCHY] [--parameter NAME=PARAMETER]...
//	          [--allow-uid UID]... [--allow-any-uid] [--socket-gid GID] [--socket-mode MODE]
//	ssm check --name NAME [--path /HIERARCHY] [--parameter NAME=PARAMETER]...
//	ssm version  (also --version)
//
// The region, the credentials and an endpoint of another place (AWS_ENDPOINT_URL_SSM) come from the AWS SDK's own configuration chain: the
// environment, the shared files, the role of the host. The socket is guarded (github.com/truvity/atoom/socket, docs/socket-guard.md): mode
// 0600 and the uid of the process by default; --allow-uid names the callers, and a caller outside the set is refused with the reason caller.
// check reads one value and says whether it can be served, with its size and label and never the value; it exits 3 when it cannot. The
// exit status is 0 on success, 1 on a failure, 2 on a usage error.
//
// Started by Lambda as the extension atoom-source-ssm (no argument, AWS_LAMBDA_RUNTIME_API set), it serves with the flags of
// ATOOM_SOURCE_SSM_ARGS, a JSON array, on /tmp/atoom/source-ssm.sock unless they name --socket, registers with the Extensions API once the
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
	"strings"
	"syscall"
	"time"

	"github.com/aws/aws-sdk-go-v2/config"
	awsssm "github.com/aws/aws-sdk-go-v2/service/ssm"

	atoomsocket "github.com/truvity/atoom/socket"
	"github.com/truvity/atoom/source/ssm"
)

// version is stamped at build time (-ldflags "-X main.version=..."); a build without it reports the module version.
var version = ""

// newClient makes the Parameter Store client from the SDK's default configuration; a test replaces it.
var newClient = func(ctx context.Context) (ssm.API, error) {
	cfg, err := config.LoadDefaultConfig(ctx)
	if err != nil {
		return nil, err
	}
	return awsssm.NewFromConfig(cfg), nil
}

func main() {
	os.Exit(atoomsocket.LambdaMain(os.Args, []string{"serve"}, os.Stderr, func(args []string) int { return run(args, os.Stdout, os.Stderr) }))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		_, _ = fmt.Fprintln(stderr, "usage: ssm serve|check|version")
		return 2
	}
	switch args[0] {
	case "version", "--version":
		_, _ = fmt.Fprintln(stdout, versionString())
		return 0
	case "serve":
		return serve(args[1:], stderr)
	case "check":
		return check(args[1:], stdout, stderr)
	default:
		_, _ = fmt.Fprintf(stderr, "ssm: unknown command %q (serve, check or version)\n", args[0])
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

// parameters is the repeatable --parameter NAME=PARAMETER.
type parameters map[string]string

func (p parameters) String() string { return "" }

func (p parameters) Set(v string) error {
	name, param, ok := strings.Cut(v, "=")
	if !ok || !ssm.ValidName(name) || param == "" {
		return errors.New("NAME=PARAMETER, with a kebab-case NAME and a non-empty PARAMETER")
	}
	if _, dup := p[name]; dup {
		return errors.New("the name is given twice")
	}
	p[name] = param
	return nil
}

// common are the flags of serve and check that say where the values are.
type common struct {
	path       string
	parameters parameters
}

func (c *common) register(fs *flag.FlagSet) {
	c.parameters = parameters{}
	fs.StringVar(&c.path, "path", "", "the parameter hierarchy the names are read below, /a/b (default: top-level parameters)")
	fs.Var(c.parameters, "parameter", "NAME=PARAMETER: the parameter (a full name or an ARN) of a name that is not <path>/<name> (repeatable)")
}

func (c *common) options(api ssm.API) ssm.Options {
	return ssm.Options{SSM: api, Path: c.path, Parameters: c.parameters}
}

func serve(args []string, stderr io.Writer) int {
	fs := flag.NewFlagSet("ssm serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var guard atoomsocket.Flags
	guard.Register(fs)
	var c common
	c.register(fs)
	socket := fs.String("socket", "", "the UNIX socket to serve on (required)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *socket == "" || fs.NArg() != 0 {
		_, _ = fmt.Fprintln(stderr, "ssm serve: --socket is required")
		return 2
	}
	cfg, err := guard.Config(*socket)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "ssm serve:", err)
		return 2
	}
	// The options are checked before the AWS configuration is read and before a socket is made.
	if _, err := ssm.New(c.options(placeholder{})); err != nil {
		_, _ = fmt.Fprintln(stderr, "ssm serve:", err)
		return 2
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	api, err := newClient(ctx)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "ssm: the AWS configuration:", err)
		return 1
	}
	host := ssm.Host{Serve: func(ctx context.Context, path string, h http.Handler) error {
		return atoomsocket.Serve(ctx, cfg, path, h)
	}}
	if err := ssm.Run(ctx, c.options(api), host); err != nil {
		_, _ = fmt.Fprintln(stderr, "ssm:", err)
		if errors.Is(err, ssm.ErrOptions) {
			return 2
		}
		return 1
	}
	return 0
}

// placeholder is a client that is never called: it lets the options be checked before the real client is made.
type placeholder struct{ ssm.API }

// check reads one value. A value that cannot be served is a refusal, not a crash: exit 3, so that a script tells it from a bad flag (1 or
// 2). It prints the size and the label, never the value.
func check(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("ssm check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var c common
	c.register(fs)
	name := fs.String("name", "", "the name to read (required)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *name == "" || fs.NArg() != 0 {
		_, _ = fmt.Fprintln(stderr, "ssm check: --name is required")
		return 2
	}
	if _, err := ssm.New(c.options(placeholder{})); err != nil {
		_, _ = fmt.Fprintln(stderr, "ssm check:", err)
		return 2
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	api, err := newClient(ctx)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "ssm: the AWS configuration:", err)
		return 1
	}
	svc, err := ssm.New(c.options(api))
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "ssm check:", err)
		return 2
	}
	v, err := svc.Value(ctx, *name)
	if err != nil {
		// The reason only: the text of Parameter Store may name resources, and goes to the log of serve, not here.
		reason := "Parameter Store failed"
		switch {
		case errors.Is(err, ssm.ErrName):
			reason = "the name is not kebab-case"
		case errors.Is(err, ssm.ErrAbsent):
			reason = "no such parameter"
		case errors.Is(err, ssm.ErrBound):
			reason = "the value is over the limit"
		}
		_, _ = fmt.Fprintln(stderr, "ssm: check failed:", reason)
		return 3
	}
	_, _ = fmt.Fprintf(stdout, "parameter ok: %d bytes, version %s\n", len(v.Data), v.Version)
	return 0
}
