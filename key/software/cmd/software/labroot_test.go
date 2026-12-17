package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/truvity/atoom/key/conformance"
	"github.com/truvity/atoom/key/purpose"
)

// rootPurposesFile is the kit's declaration with its root purposes, as `key-conformance --print-declaration --root` writes it.
func rootPurposesFile(t *testing.T) string {
	t.Helper()
	raw, err := purpose.Marshal(purpose.MustNew(append(conformance.Declaration(), conformance.RootDeclaration()...)))
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "purposes.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// root-version makes the root key set of a ROOT purpose and adds to it, printing the version; it takes no other purpose. check takes the
// root purposes only with --lab-root, as serve does.
func TestRootVersionAndCheckWithTheLabRoot(t *testing.T) {
	st := filepath.Join(t.TempDir(), "st")
	purposes := rootPurposesFile(t)
	for _, args := range [][]string{{"root-version"}, {"root-version", "--state-dir", st}, {"root-version", "--state-dir", st, "--purposes", purposes}} {
		if code := run(args, &bytes.Buffer{}, &bytes.Buffer{}); code != 2 {
			t.Errorf("run(%v) = %d, want 2", args, code)
		}
	}
	for _, want := range []string{"1", "2"} {
		var out, errb bytes.Buffer
		if code := run([]string{"root-version", "--state-dir", st, "--purposes", purposes, "--purpose", conformance.PurposeRoot}, &out, &errb); code != 0 {
			t.Fatalf("root-version: %d (%s)", code, errb.String())
		}
		if got := strings.TrimSpace(out.String()); got != want {
			t.Fatalf("root-version printed %q, want %s", got, want)
		}
	}
	var errb bytes.Buffer
	if code := run([]string{"root-version", "--state-dir", st, "--purposes", purposes, "--purpose", conformance.PurposeES384}, &bytes.Buffer{}, &errb); code != 1 {
		t.Fatalf("root-version of a signing purpose: %d (%s)", code, errb.String())
	}
	if code := run([]string{"check", "--state-dir", st, "--purposes", purposes}, &bytes.Buffer{}, &bytes.Buffer{}); code != 1 {
		t.Fatalf("check of root purposes without --lab-root: %d", code)
	}
	if code := run([]string{"check", "--state-dir", st, "--purposes", purposes, "--lab-root"}, &bytes.Buffer{}, &errb); code != 0 {
		t.Fatalf("check with --lab-root: %d (%s)", code, errb.String())
	}
}
