// Command ssmfake serves the fake Parameter Store of the driver's tests on a loopback port, for the conformance run of the source port
// (tools/scripts/conformance-source.sh): the thin main of the driver is pointed at it with AWS_ENDPOINT_URL_SSM. It is a test program, not a
// driver, and it is not released.
//
//	ssmfake --url-file PATH --put NAME=FILE... [--type String|StringList|SecureString]
//
// Every --put writes a parameter of the full name NAME with the bytes of FILE, of the one --type (SecureString by default). It writes the URL
// it serves on to --url-file once it listens, and serves until SIGINT or SIGTERM.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/truvity/atoom/source/ssm/internal/ssmfake"
)

type puts []string

func (p *puts) String() string     { return strings.Join(*p, ",") }
func (p *puts) Set(v string) error { *p = append(*p, v); return nil }

func main() {
	urlFile := flag.String("url-file", "", "where to write the URL served on (required)")
	typ := flag.String("type", ssmfake.SecureString, "the type of every parameter: String, StringList or SecureString")
	var ps puts
	flag.Var(&ps, "put", "NAME=FILE: write the bytes of FILE as the parameter NAME (repeatable)")
	flag.Parse()
	if *urlFile == "" || len(ps) == 0 {
		_, _ = fmt.Fprintln(os.Stderr, "ssmfake: --url-file and --put are required")
		os.Exit(2)
	}
	f := ssmfake.New()
	for _, p := range ps {
		name, path, ok := strings.Cut(p, "=")
		if !ok {
			_, _ = fmt.Fprintln(os.Stderr, "ssmfake: --put is NAME=FILE")
			os.Exit(2)
		}
		data, err := os.ReadFile(path) //nolint:gosec // the path is the test's flag
		if err != nil {
			_, _ = fmt.Fprintln(os.Stderr, "ssmfake:", err)
			os.Exit(1)
		}
		f.Put(name, *typ, string(data))
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		_, _ = fmt.Fprintln(os.Stderr, "ssmfake:", err)
		os.Exit(1)
	}
	if err := os.WriteFile(*urlFile, []byte("http://"+l.Addr().String()+"\n"), 0o600); err != nil {
		_, _ = fmt.Fprintln(os.Stderr, "ssmfake:", err)
		os.Exit(1)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	srv := &http.Server{Handler: f, ReadHeaderTimeout: 10 * time.Second}
	go func() {
		<-ctx.Done()
		_ = srv.Close()
	}()
	if err := srv.Serve(l); err != nil && !errors.Is(err, http.ErrServerClosed) {
		_, _ = fmt.Fprintln(os.Stderr, "ssmfake:", err)
		os.Exit(1)
	}
}
