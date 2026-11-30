package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/truvity/atoom/source/ssm"
	"github.com/truvity/atoom/source/ssm/internal/ssmfake"
)

const path = "/example/devel"

// useFake points the main at a fake Parameter Store for the duration of the test.
func useFake(t *testing.T) *ssmfake.Fake {
	t.Helper()
	f := ssmfake.New()
	client, stop := f.Serve()
	t.Cleanup(stop)
	old := newClient
	t.Cleanup(func() { newClient = old })
	newClient = func(context.Context) (ssm.API, error) { return client, nil }
	return f
}

func TestUsage(t *testing.T) {
	base := []string{"serve", "--socket", "/x", "--path", path}
	for _, args := range [][]string{
		nil, {"nope"}, {"serve"}, {"serve", "--path", path},
		append(append([]string(nil), base...), "extra"), append(append([]string(nil), base...), "--socket-mode", "zz"),
		append(append([]string(nil), base...), "--parameter", "Bad=/x"), append(append([]string(nil), base...), "--parameter", "site="),
		append(append([]string(nil), base...), "--parameter", "site=/a", "--parameter", "site=/b"),
		{"check"}, {"check", "--path", path}, {"check", "--nope"},
	} {
		var out, errb bytes.Buffer
		if code := run(args, &out, &errb); code != 2 {
			t.Errorf("run(%v) = %d, want 2 (%s)", args, code, errb.String())
		}
	}
}

// A path Parameter Store cannot hold is a usage error, found before a socket is made and before the AWS configuration is read.
func TestABadPathIsAUsageError(t *testing.T) {
	old := newClient
	t.Cleanup(func() { newClient = old })
	newClient = func(context.Context) (ssm.API, error) {
		t.Error("the client was made for options that cannot make a driver")
		return nil, errors.New("no client")
	}
	socket := filepath.Join(t.TempDir(), "s")
	for _, args := range [][]string{
		{"serve", "--socket", socket, "--path", "relative/path"},
		{"check", "--name", "site", "--path", "/a//b"},
	} {
		var errb bytes.Buffer
		if code := run(args, &bytes.Buffer{}, &errb); code != 2 {
			t.Fatalf("run(%v) = %d, want 2 (%s)", args, code, errb.String())
		}
	}
	if _, err := os.Lstat(socket); err == nil {
		t.Fatal("a socket was made for options that cannot make a driver")
	}
}

func TestVersion(t *testing.T) {
	// `version` and `--version` say the same, and the release smoke runs the second (tools/release/smoke.sh).
	for _, arg := range []string{"version", "--version"} {
		var out bytes.Buffer
		if code := run([]string{arg}, &out, &bytes.Buffer{}); code != 0 || strings.TrimSpace(out.String()) == "" {
			t.Fatalf("%s: %d %q", arg, code, out.String())
		}
	}
}

// `check` prints the size and the label and never the value; a value that cannot be served is a refusal: exit 3, with the reason and not
// the text of Parameter Store.
func TestCheck(t *testing.T) {
	f := useFake(t)
	f.Put("/other/Secret", ssmfake.SecureString, "secret")
	var out, errb bytes.Buffer
	if code := run([]string{"check", "--path", path, "--name", "site", "--parameter", "site=/other/Secret"}, &out, &errb); code != 0 ||
		!strings.Contains(out.String(), "ok: 6 bytes, version 1.") || strings.Contains(out.String()+errb.String(), "secret") {
		t.Fatalf("check = %d %q %q", code, out.String(), errb.String())
	}
	out.Reset()
	errb.Reset()
	if code := run([]string{"check", "--path", path, "--name", "nothing"}, &out, &errb); code != 3 ||
		!strings.Contains(errb.String(), "no such parameter") {
		t.Fatalf("check of an absent value = %d %q", code, errb.String())
	}
	f.Fail("InternalServerError")
	errb.Reset()
	if code := run([]string{"check", "--path", path, "--name", "site", "--parameter", "site=/other/Secret"}, &out, &errb); code != 3 ||
		strings.Contains(errb.String(), "fake") {
		t.Fatalf("check while Parameter Store fails = %d %q", code, errb.String())
	}
}
