// Command directory-conformance runs the conformance kit of the directory port against a driver that listens on a UNIX socket.
//
//	directory-conformance --socket PATH [--without-everyone]
//	directory-conformance --print-document [--without-everyone]
//
// The driver under test holds the fixture that --print-document writes: a JSON document of people, groups and members, one guest
// among the people and, unless --without-everyone, one member that stands for everyone. It prints one line for each case and then
// the cases that did not run. It exits 0 when no case failed and at least one ran, 1 when a case failed or none ran, and 2 on a
// usage error.
//
// Over a socket nobody can order the directory to fail, so those cases do not run here, and a pass says nothing about a failed
// page, a throttled or a refusing directory, or a limit: each driver's tests run them in process.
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
	without := fs.Bool("without-everyone", false, "the driver's directory has no member that stands for everyone")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 || (*socket == "") == !*document {
		_, _ = fmt.Fprintln(stderr, "usage: directory-conformance --socket PATH | --print-document  [--without-everyone]")
		return 2
	}
	if *document {
		held := fixture.WithGuest()
		if !*without {
			held = fixture.WithEveryone(held)
		}
		if err := json.NewEncoder(stdout).Encode(held); err != nil {
			_, _ = fmt.Fprintln(stderr, "directory-conformance:", err)
			return 1
		}
		return 0
	}
	client := conformance.Dial(*socket)
	passed, failed := 0, 0
	var skipped []string
	for _, r := range conformance.Run(ctx, func() (conformance.Harness, error) {
		return conformance.Harness{Client: client, Guests: true, Everyone: !*without}, nil
	}) {
		switch {
		case r.Skipped:
			skipped = append(skipped, r.Name)
			_, _ = fmt.Fprintln(stdout, "SKIP", r.Name)
		case r.Err != nil:
			failed++
			_, _ = fmt.Fprintf(stdout, "FAIL %s: %v\n", r.Name, r.Err)
		default:
			passed++
			_, _ = fmt.Fprintln(stdout, "PASS", r.Name)
		}
	}
	if len(skipped) > 0 {
		_, _ = fmt.Fprintf(stdout, "\nNOT RUN: %d cases, so this run does not show that the driver holds to them:\n", len(skipped))
		for _, name := range skipped {
			_, _ = fmt.Fprintln(stdout, "  "+name)
		}
	}
	if failed > 0 || passed == 0 {
		return 1
	}
	return 0
}
