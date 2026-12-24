// Command directory-conformance runs the conformance kit of the directory port against a driver that listens on a UNIX socket.
//
//	directory-conformance --socket PATH
//	directory-conformance --print-document
//
// The driver under test holds the fixture that --print-document writes: a JSON document of people, groups and members, one guest
// among the people. It prints one line for each case and exits 0 when no case failed and at least one ran, 1 when a case failed or
// none ran, and 2 on a usage error. Cases that order a failure of the directory are skipped here: each driver's tests run them.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"

	"atoom.id/directory/conformance"
	"atoom.id/directory/fixture"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("directory-conformance", flag.ContinueOnError)
	fs.SetOutput(stderr)
	socket := fs.String("socket", "", "the UNIX socket of the driver")
	document := fs.Bool("print-document", false, "write the fixture the driver must hold, as JSON, and exit")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 || (*socket == "") == !*document {
		_, _ = fmt.Fprintln(stderr, "usage: directory-conformance --socket PATH | --print-document")
		return 2
	}
	if *document {
		if err := json.NewEncoder(stdout).Encode(fixture.WithGuest()); err != nil {
			_, _ = fmt.Fprintln(stderr, "directory-conformance:", err)
			return 1
		}
		return 0
	}
	client := conformance.Dial(*socket)
	passed, failed := 0, 0
	for _, r := range conformance.Run(ctx, func() (conformance.Harness, error) {
		return conformance.Harness{Client: client, Guests: true}, nil
	}) {
		switch {
		case r.Skipped:
			_, _ = fmt.Fprintln(stdout, "SKIP", r.Name)
		case r.Err != nil:
			failed++
			_, _ = fmt.Fprintf(stdout, "FAIL %s: %v\n", r.Name, r.Err)
		default:
			passed++
			_, _ = fmt.Fprintln(stdout, "PASS", r.Name)
		}
	}
	if failed > 0 || passed == 0 {
		return 1
	}
	return 0
}
