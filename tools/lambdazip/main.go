// Command lambdazip makes the Lambda extension zip of one driver (record 0038; docs/packages.md), the shape `lambda-extension`:
//
//	go run ./tools/lambdazip -name atoom-<id> -mtime <unix seconds> -o <out.zip> <executable>
//
// The zip holds exactly one entry, extensions/<name>: the executable, byte for byte, mode 0755, deflated, with the time given (the time
// of the commit, SOURCE_DATE_EPOCH) and no directory entry, no other file and no comment. Lambda unpacks a layer into /opt and starts
// every file of /opt/extensions, so the entry is the extension. The same executable and time give the same bytes (one Go toolchain,
// pinned by devbox: the release builds it with that one); tools/release/package.sh builds every zip twice and compares them.
package main

import (
	"archive/zip"
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stderr))
}

func run(args []string, stderr io.Writer) int {
	fs := flag.NewFlagSet("lambdazip", flag.ContinueOnError)
	fs.SetOutput(stderr)
	name := fs.String("name", "", "the name of the extension, atoom-<id> (required)")
	mtime := fs.Int64("mtime", -1, "the time of the entry, in Unix seconds (required: the time of the commit)")
	out := fs.String("o", "", "the zip to write (required)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *name == "" || *mtime < 0 || *out == "" || fs.NArg() != 1 {
		_, _ = fmt.Fprintln(stderr, "usage: lambdazip -name atoom-<id> -mtime SECONDS -o OUT.zip EXECUTABLE")
		return 2
	}
	exe, err := os.ReadFile(fs.Arg(0))
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "lambdazip:", err)
		return 1
	}
	var buf bytes.Buffer
	if err := Write(&buf, *name, exe, time.Unix(*mtime, 0)); err != nil {
		_, _ = fmt.Fprintln(stderr, "lambdazip:", err)
		return 1
	}
	if err := os.WriteFile(*out, buf.Bytes(), 0o644); err != nil { //nolint:gosec // a release file, readable by all
		_, _ = fmt.Fprintln(stderr, "lambdazip:", err)
		return 1
	}
	return 0
}

// Write writes the extension zip of the executable exe, named name, with the time mtime, to w.
func Write(w io.Writer, name string, exe []byte, mtime time.Time) error {
	if name == "" || strings.ContainsAny(name, "/\\") || name == "." || name == ".." {
		return fmt.Errorf("the name %q is not a file name", name)
	}
	if len(exe) == 0 {
		return errors.New("the executable is empty")
	}
	z := zip.NewWriter(w)
	h := &zip.FileHeader{Name: "extensions/" + name, Method: zip.Deflate, Modified: mtime.UTC()}
	h.SetMode(0o755)
	f, err := z.CreateHeader(h)
	if err != nil {
		return err
	}
	if _, err := f.Write(exe); err != nil {
		return err
	}
	return z.Close()
}
