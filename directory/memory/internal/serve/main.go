// Command serve serves the directory port over one JSON document of the in-memory driver, on a UNIX socket, and does nothing else.
// It is what conformance.sh runs the kit against. It is not a released thin main.
//
//	serve --socket PATH --document FILE [--max-group-members N]
//
// The socket is guarded (atoom.id/socket): mode 0600 and the uid of the process.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"atoom.id/directory"
	"atoom.id/directory/memory"
	atoomsocket "atoom.id/socket"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], os.Stderr)
	stop()
	os.Exit(code)
}

func run(ctx context.Context, args []string, stderr io.Writer) int {
	usage := errors.New("usage: serve --socket PATH --document FILE [--max-group-members N]")
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	socket := fs.String("socket", "", "the UNIX socket to serve on (required)")
	document := fs.String("document", "", "the JSON document of the directory (required)")
	limit := fs.Int("max-group-members", 0, "the most members GetGroup answers; 0 is no limit")
	if fs.Parse(args) != nil || fs.NArg() != 0 || *socket == "" || *document == "" {
		_, _ = fmt.Fprintln(stderr, usage)
		return 2
	}
	if err := serve(ctx, *socket, *document, *limit); err != nil {
		_, _ = fmt.Fprintln(stderr, "serve:", err)
		return 1
	}
	return 0
}

func serve(ctx context.Context, socket, document string, limit int) error {
	raw, err := os.ReadFile(document) // #nosec G304 -- the caller names its own document
	if err != nil {
		return err
	}
	s, err := memory.Parse(raw)
	if err != nil {
		return err
	}
	d, err := memory.New(s)
	if err != nil {
		return err
	}
	path, h := directory.NewHandler(d, directory.HandlerOptions{MaxGroupMembers: limit})
	return atoomsocket.Serve(ctx, atoomsocket.Config{Socket: socket}, path, h)
}
