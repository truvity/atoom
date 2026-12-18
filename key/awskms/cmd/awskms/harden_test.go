package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/truvity/atoom/common/harden"
	"github.com/truvity/atoom/key/awskms"
	"github.com/truvity/atoom/key/purpose"
	atoomsocket "github.com/truvity/atoom/socket"
)

// spy records, in order, what the main did of what the tests watch: "hook" when it registered the swap-loss hook, "harden" when it
// called the hardening, "client" when it made the AWS client.
type spy struct{ events []string }

func (s *spy) count(event string) int {
	n := 0
	for _, e := range s.events {
		if e == event {
			n++
		}
	}
	return n
}

// stubHarden replaces harden.Process for the test (the test binary must not close itself to dumps or lock its memory), records the
// registration of the swap-loss hook and the call, and makes the AWS configuration fail, so that serve ends right after the hardening;
// a "client" event means that the main went on to make its client. With refuse, the stand-in fails the memory step as a host without a
// lock and with swap does. The hook is removed at the end of the test.
func stubHarden(t *testing.T, refuse bool) *spy {
	t.Helper()
	s := &spy{}
	oldHarden, oldHook, oldClient := hardenProcess, onSwapLoss, newClient
	t.Cleanup(func() {
		hardenProcess, onSwapLoss, newClient = oldHarden, oldHook, oldClient
		harden.OnSwapLoss(nil)
	})
	onSwapLoss = func(hook func(error)) {
		if hook != nil {
			s.events = append(s.events, "hook")
		}
		harden.OnSwapLoss(hook)
	}
	hardenProcess = func() (harden.Report, error) {
		s.events = append(s.events, "harden")
		if refuse {
			return harden.Report{}, &harden.StepError{Step: harden.StepMemoryLock, Err: errors.New("cannot allocate memory")}
		}
		return harden.Report{Steps: []string{"dumpable: set", "memory-lock: mlockall"}, MemoryPath: harden.MemoryMlocked}, nil
	}
	newClient = func(context.Context) (awskms.API, error) {
		s.events = append(s.events, "client")
		return nil, errors.New("no AWS in this test")
	}
	return s
}

// declarationFile writes a declaration as the JSON file that --purposes takes, and returns its path.
func declarationFile(t *testing.T, decls []purpose.Declaration) string {
	t.Helper()
	raw, err := purpose.Marshal(purpose.MustNew(decls))
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "purposes.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

var (
	signing    = purpose.Declaration{Name: "client-assertion", Algorithm: purpose.ES256, Operations: []purpose.Operation{purpose.Sign}}
	serverRoot = purpose.Declaration{Name: "root", Algorithm: purpose.ROOT, Operations: []purpose.Operation{purpose.Decrypt}}
)

// A declaration that holds a ROOT purpose with decrypt or encrypt puts working keys in the clear through this process (Decrypt and
// GenerateDataKey answer plaintext), so the main hardens it before it opens anything (record 0049, record 0055), and a step that fails
// ends it with status 1 before the AWS client is made.
func TestARootDeclarationThatOpensKeysHardensTheProcessFirst(t *testing.T) {
	for name, ops := range map[string][]purpose.Operation{
		"decrypt": {purpose.Decrypt}, "encrypt": {purpose.Encrypt}, "both": {purpose.Encrypt, purpose.Decrypt},
	} {
		decls := []purpose.Declaration{signing, {Name: "root", Algorithm: purpose.ROOT, Operations: ops}}
		args := []string{"serve", "--socket", filepath.Join(t.TempDir(), "s"), "--purposes", declarationFile(t, decls)}
		t.Run(name+" refused", func(t *testing.T) {
			s := stubHarden(t, true)
			var errb bytes.Buffer
			if code := run(args, &bytes.Buffer{}, &errb); code != 1 || s.count("harden") != 1 || s.count("client") != 0 || !strings.Contains(errb.String(), "memory-lock") {
				t.Fatalf("exit %d, events %v, %q; want 1, one hardening, no client and the step named", code, s.events, errb.String())
			}
		})
		t.Run(name+" applied", func(t *testing.T) {
			s := stubHarden(t, false)
			var errb bytes.Buffer
			code := run(args, &bytes.Buffer{}, &errb)
			if !slices.Equal(s.events, []string{"hook", "harden", "client"}) || !strings.Contains(errb.String(), "awskms: process hardened: dumpable: set, memory-lock: mlockall, memory path: mlocked") {
				t.Fatalf("exit %d, events %v, %q; want the hook, the hardening, then the client, and the start line", code, s.events, errb.String())
			}
		})
	}
}

// The swap-loss hook is registered before the hardening is called: the watcher of a path without the lock may look as soon as Process
// returns, and a loss before the hook is registered would exit without stopping the server.
func TestTheSwapLossHookIsRegisteredBeforeTheHardening(t *testing.T) {
	s := stubHarden(t, true)
	args := []string{"serve", "--socket", filepath.Join(t.TempDir(), "s"), "--purposes", declarationFile(t, []purpose.Declaration{serverRoot})}
	if code := run(args, &bytes.Buffer{}, &bytes.Buffer{}); code != 1 || !slices.Equal(s.events, []string{"hook", "harden"}) {
		t.Fatalf("exit %d, events %v; want 1, and the hook before the hardening", code, s.events)
	}
}

// Started by Lambda as the extension atoom-key-awskms (no argument, the Extensions API in the environment, the flags in
// ATOOM_KEY_AWSKMS_ARGS), the main hardens a declaration that decrypts before it makes its client, and a refused step ends it with
// status 1 before its socket answers, so the extension never registers. The API address is never reached (it is asked only once the
// socket answers), as in the Lambda tests of package socket.
func TestTheLambdaExtensionHardensBeforeItMakesAClient(t *testing.T) {
	for _, refuse := range []bool{true, false} {
		t.Run(map[bool]string{true: "refused", false: "applied"}[refuse], func(t *testing.T) {
			s := stubHarden(t, refuse)
			dir, err := os.MkdirTemp("", "l")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.RemoveAll(dir) })
			flags, err := json.Marshal([]string{"--socket", filepath.Join(dir, "s"), "--purposes", declarationFile(t, []purpose.Declaration{signing, serverRoot})})
			if err != nil {
				t.Fatal(err)
			}
			t.Setenv(atoomsocket.LambdaRuntimeAPIEnv, "127.0.0.1:1")
			t.Setenv(atoomsocket.LambdaArgsEnv("key-awskms"), string(flags))
			var errb bytes.Buffer
			code := lambdaMain([]string{"/opt/extensions/atoom-key-awskms"}, &bytes.Buffer{}, &errb)
			want := []string{"hook", "harden", "client"}
			if refuse {
				want = want[:2]
			}
			if code != 1 || !slices.Equal(s.events, want) {
				t.Fatalf("exit %d, events %v, %q; want 1 and %v", code, s.events, errb.String(), want)
			}
			if refuse && !strings.Contains(errb.String(), "memory-lock") {
				t.Fatalf("the refused step is not named: %q", errb.String())
			}
		})
	}
}

// A declaration with no root that opens keys (signing and agreement only, or a root with no operation) never sees a working key in the
// clear, so the main does not harden: the signing use and the darwin tarball keep working.
func TestADeclarationThatOpensNoKeyDoesNotHarden(t *testing.T) {
	for name, decls := range map[string][]purpose.Declaration{
		"signing only":             {signing, {Name: "wrapping", Algorithm: purpose.ECDHP384, Operations: []purpose.Operation{purpose.Agree}}},
		"a root with no operation": {signing, {Name: "root", Algorithm: purpose.ROOT, Operations: []purpose.Operation{}}},
	} {
		t.Run(name, func(t *testing.T) {
			s := stubHarden(t, true)
			var errb bytes.Buffer
			code := run([]string{"serve", "--socket", filepath.Join(t.TempDir(), "s"), "--purposes", declarationFile(t, decls)}, &bytes.Buffer{}, &errb)
			if !slices.Equal(s.events, []string{"client"}) || strings.Contains(errb.String(), "hardened") {
				t.Fatalf("exit %d, events %v, %q; want no hook, no hardening and the client made", code, s.events, errb.String())
			}
		})
	}
}

// The kit's signing declaration serves on the socket with a hardening that would refuse: it is never asked.
func TestASigningDriverServesWithoutHardening(t *testing.T) {
	old := hardenProcess
	t.Cleanup(func() { hardenProcess = old })
	var calls int
	hardenProcess = func() (harden.Report, error) {
		calls++
		return harden.Report{}, errors.New("refused")
	}
	_, stop := serveWith(t)
	if code := stop(); code != 0 || calls != 0 {
		t.Fatalf("exit %d, %d hardenings; want 0 and none", code, calls)
	}
}

func TestVersionNeverHardens(t *testing.T) {
	s := stubHarden(t, true)
	for _, arg := range []string{"version", "--version"} {
		if code := run([]string{arg}, &bytes.Buffer{}, &bytes.Buffer{}); code != 0 || len(s.events) != 0 {
			t.Fatalf("%s: exit %d, events %v; want 0 and none", arg, code, s.events)
		}
	}
}

// What this main links (the AWS SDK, the socket, the driver) registers no debug endpoint on the default mux, so the no-debug step of
// harden.Process passes for it.
func TestTheMainLinksNoDebugEndpoint(t *testing.T) {
	if err := harden.CheckNoDebug(http.DefaultServeMux); err != nil {
		t.Fatal(err)
	}
}
