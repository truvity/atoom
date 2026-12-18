package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/truvity/atoom/blocks/seal"
	"github.com/truvity/atoom/blocks/token"
	"github.com/truvity/atoom/blocks/token/conformance"
	"github.com/truvity/atoom/blocks/token/gen/atoom/token/v1alpha1/tokenv1alpha1connect"
	"github.com/truvity/atoom/blocks/token/internal/tokentest"
	"github.com/truvity/atoom/common/call"
	"github.com/truvity/atoom/common/harden"
	"github.com/truvity/atoom/key/gen/atoom/key/v1alpha1/keyv1alpha1connect"
	"github.com/truvity/atoom/key/purpose"
	atoomsocket "github.com/truvity/atoom/socket"
	"github.com/truvity/atoom/store/gen/atoom/store/v1alpha1/storev1alpha1connect"
)

// shortDir is a directory whose socket paths fit the 108 bytes of a UNIX socket address.
func shortDir(t *testing.T) string {
	t.Helper()
	d, err := os.MkdirTemp("/tmp", "atoom-tk")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(d) })
	return d
}

func declarationFile(t *testing.T, dir string) string {
	t.Helper()
	p := filepath.Join(dir, "purposes.json")
	if err := os.WriteFile(p, token.MarshalDeclaration(conformance.Purposes()), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestUsage(t *testing.T) {
	dir := shortDir(t)
	decl := declarationFile(t, dir)
	for _, args := range [][]string{
		{},
		{"nonsense"},
		{"serve"},
		{"serve", "--socket", dir + "/t"},
		{"serve", "--socket", dir + "/t", "--purposes", decl},
		{"serve", "--socket", dir + "/t", "--purposes", decl, "--seal-socket", "s", "--key-socket", "k"},
		{"serve", "--socket", dir + "/t", "--purposes", decl, "--key-socket", "k", "--store-socket", "s"},
		{"serve", "--socket", dir + "/t", "--purposes", dir + "/missing.json", "--seal-socket", "s"},
		{"serve", "--socket", dir + "/t", "--purposes", decl, "--seal-socket", "s", "--allow-any-uid", "--allow-uid", "1"},
		{"key-purposes"},
		{"check", "--purposes", dir + "/missing.json"},
		{"check", "--purposes", decl, "extra"},
	} {
		var out, errb bytes.Buffer
		if code := run(args, &out, &errb); code != 2 {
			t.Errorf("%q: exit %d, want 2 (%s)", args, code, errb.String())
		}
	}
	var out, errb bytes.Buffer
	if code := run([]string{"--version"}, &out, &errb); code != 0 || strings.TrimSpace(out.String()) == "" {
		t.Fatalf("--version: exit %d, %q", code, out.String())
	}
	if code := run([]string{"check", "--purposes", decl}, &out, &errb); code != 0 {
		t.Fatalf("check: exit %d: %s", code, errb.String())
	}
}

// TestTheMinterAndTheServerThatHostsItsSealBlockHardenTheProcess: a server over --key-socket opens the wrapped pairs in this process
// and a minter holds the credential that mints, so each hardens the process first (record 0049) and does not start when a step fails;
// a server over --seal-socket opens nothing here, the seal host hardens itself, and it does not.
func TestTheMinterAndTheServerThatHostsItsSealBlockHardenTheProcess(t *testing.T) {
	dir := shortDir(t)
	decl := wrappedDeclaration(t, dir)
	base := []string{"--socket", dir + "/t", "--purposes", decl, "--installation", "i", "--store-socket", dir + "/s"}
	old := hardenProcess
	t.Cleanup(func() { hardenProcess = old })
	var calls int
	attempt := func(fail bool, extra ...string) (int, string) {
		calls = 0
		hardenProcess = func() (harden.Report, error) {
			calls++
			if fail {
				return harden.Report{}, errors.New("the memory cannot be locked")
			}
			return harden.Report{Steps: []string{"dumpable: set"}}, nil
		}
		// The context is over already, so a serve that gets past the hardening ends at once.
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		var errb bytes.Buffer
		code := serve(ctx, append(slices.Clone(base), extra...), &errb)
		return code, errb.String()
	}

	code, msg := attempt(true, "--role", "server", "--key-socket", dir+"/k")
	if code != 1 || calls != 1 || !strings.Contains(msg, "the memory cannot be locked") {
		t.Fatalf("a server that hosts its seal block, a step failing: exit %d, %d calls, %q; want exit 1, 1 call and the step's error", code, calls, msg)
	}
	if _, msg := attempt(false, "--role", "server", "--key-socket", dir+"/k"); calls != 1 || !strings.Contains(msg, "process hardened: dumpable: set") {
		t.Fatalf("a server that hosts its seal block, all steps applied: %d calls, %q; want 1 call and the report in the start line", calls, msg)
	}
	if _, msg := attempt(true, "--role", "server", "--seal-socket", dir+"/q"); calls != 0 || strings.Contains(msg, "cannot be locked") {
		t.Fatalf("a server over --seal-socket hardened (%d calls, %q)", calls, msg)
	}
	// A minter holds the only credential that can mint, so it hardens too, over --key-socket or --root-socket.
	for _, root := range []string{"--key-socket", "--root-socket"} {
		code, msg := attempt(true, "--role", "minter", root, dir+"/k")
		if code != 1 || calls != 1 || !strings.Contains(msg, "the memory cannot be locked") {
			t.Fatalf("a minter over %s, a step failing: exit %d, %d calls, %q; want exit 1, 1 call and the step's error", root, code, calls, msg)
		}
		if _, msg := attempt(false, "--role", "minter", root, dir+"/k"); calls != 1 || !strings.Contains(msg, "process hardened: dumpable: set") {
			t.Fatalf("a minter over %s, all steps applied: %d calls, %q; want 1 call and the report in the start line", root, calls, msg)
		}
	}
}

// TestAProcessThatHostsASealBlockHardensItself: with --key-socket the main hosts a seal block in its own process (seal.New ensures its
// wrapping key and the block may open keys there), so it hardens the process first whatever the declaration holds, a wrapped-pair ring or
// none (record 0049, record 0056). The hook of the no-swap path is registered before the hardening, so that no window is open without it.
func TestAProcessThatHostsASealBlockHardensItself(t *testing.T) {
	dir := shortDir(t)
	decl := declarationFile(t, dir) // the kit's purposes: keys of the key port, rings of slots, no wrapped pair
	args := []string{"--socket", dir + "/t", "--purposes", decl, "--key-socket", dir + "/k", "--store-socket", dir + "/s", "--installation", "i"}
	oldHarden, oldHook := hardenProcess, onSwapLoss
	t.Cleanup(func() { hardenProcess, onSwapLoss = oldHarden, oldHook })
	var order []string
	onSwapLoss = func(func(error)) { order = append(order, "hook") }
	attempt := func(fail bool) (int, string) {
		order = nil
		hardenProcess = func() (harden.Report, error) {
			order = append(order, "harden")
			if fail {
				return harden.Report{}, errors.New("the memory cannot be locked")
			}
			return harden.Report{Steps: []string{"dumpable: set"}}, nil
		}
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		var errb bytes.Buffer
		code := serve(ctx, slices.Clone(args), &errb)
		return code, errb.String()
	}
	code, msg := attempt(true)
	if code != 1 || !slices.Equal(order, []string{"hook", "harden"}) || !strings.Contains(msg, "the memory cannot be locked") {
		t.Fatalf("a host of a seal block over --key-socket, a step failing: exit %d, order %q, %q; want exit 1, the hook and then the hardening, and the step's error", code, order, msg)
	}
	if _, msg := attempt(false); !slices.Equal(order, []string{"hook", "harden"}) || !strings.Contains(msg, "process hardened: dumpable: set") {
		t.Fatalf("a host of a seal block over --key-socket, all steps applied: order %q, %q; want the hook, the hardening and the report in the start line", order, msg)
	}
}

// wrappedDeclaration is a declaration of one working purpose with a wrapped-pair ring.
func wrappedDeclaration(t *testing.T, dir string) string {
	t.Helper()
	p := filepath.Join(dir, "wrapped.json")
	raw := token.MarshalDeclaration([]token.Purpose{{
		Name: "client-assertion", Class: token.ClassWorking, Algorithm: purpose.ES256, Types: []string{"JWT"}, Kid: token.KidThumbprint,
		Ring: &token.Ring{
			Lead: 10 * time.Minute, Retain: 20 * time.Minute, CacheMaxAge: 5 * time.Minute, TokenLifetime: 15 * time.Minute,
			Wrapped: &token.Wrapped{Root: "token-root", Scope: "scope-1"},
		},
	}})
	if err := os.WriteFile(p, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestAWrappedPairRingNeedsItsRoleAndItsRoot(t *testing.T) {
	dir := shortDir(t)
	decl := wrappedDeclaration(t, dir)
	base := []string{"serve", "--socket", dir + "/t", "--purposes", decl, "--store-socket", dir + "/s"}
	for name, extra := range map[string][]string{
		"no role":                         {"--installation", "i", "--root-socket", "r"},
		"a role that is none":             {"--role", "both", "--installation", "i", "--root-socket", "r"},
		"no installation":                 {"--role", "server", "--seal-socket", "q"},
		"a server with no seal block":     {"--role", "server", "--installation", "i"},
		"a server with a root of its own": {"--role", "server", "--installation", "i", "--seal-socket", "q", "--root-socket", "r"},
		"a minter with no root":           {"--role", "minter", "--installation", "i"},
		"a minter with no installation":   {"--role", "minter", "--root-socket", "r"},
	} {
		var out, errb bytes.Buffer
		if code := run(append(append([]string{}, base...), extra...), &out, &errb); code != 2 {
			t.Errorf("%s: exit %d, want 2 (%s)", name, code, errb.String())
		}
	}
	// A role on a declaration with no wrapped pair is a mistake too.
	var out, errb bytes.Buffer
	if code := run([]string{"serve", "--socket", dir + "/t", "--purposes", declarationFile(t, dir), "--seal-socket", "s", "--role", "server"}, &out, &errb); code != 2 {
		t.Errorf("a role with no wrapped pair: exit %d, want 2 (%s)", code, errb.String())
	}
	// The declaration checks, and a block that has no slot asks the key driver for no signing purpose of its own: the seal host that signs
	// the pairs declares the ring's root, for decrypt only (a server holds no right to encrypt).
	if code := run([]string{"check", "--purposes", decl}, &out, &errb); code != 0 {
		t.Fatalf("check: exit %d: %s", code, errb.String())
	}
	out.Reset()
	if code := run([]string{"key-purposes", "--purposes", decl}, &out, &errb); code != 0 {
		t.Fatalf("key-purposes: exit %d: %s", code, errb.String())
	}
	if strings.Contains(out.String(), "client-assertion") {
		t.Fatalf("a wrapped pair is no purpose of the key driver: %s", out.String())
	}
	set, err := purpose.Parse(strings.NewReader(out.String()))
	if err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	root, ok := set.Lookup("token-root")
	if !ok || root.Algorithm != purpose.ROOT || len(root.Operations) != 1 || root.Operations[0] != purpose.Decrypt {
		t.Fatalf("the ring's root is declared for decrypt only: %v %s", root, out.String())
	}
}

func TestKeyPurposesIsWhatTheKeyDriverTakes(t *testing.T) {
	dir := shortDir(t)
	var out, errb bytes.Buffer
	if code := run([]string{"key-purposes", "--purposes", declarationFile(t, dir)}, &out, &errb); code != 0 {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	set, err := purpose.Parse(strings.NewReader(out.String()))
	if err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	for _, name := range []string{seal.DefaultWrappingPurpose, conformance.PurposeES384, conformance.PurposeES256, conformance.PurposeRS256, conformance.SlotRingA, conformance.SlotRingB} {
		if _, ok := set.Lookup(name); !ok {
			t.Errorf("no %s in %s", name, out.String())
		}
	}
}

// serveIn runs serve in the background until the test ends, and waits for its socket.
func serveIn(t *testing.T, args ...string) tokenv1alpha1connect.TokenServiceClient {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan int, 1)
	var errb bytes.Buffer
	go func() { done <- serve(ctx, args, &errb) }()
	t.Cleanup(func() {
		cancel()
		if code := <-done; code != 0 {
			t.Errorf("serve ended with %d: %s", code, errb.String())
		}
	})
	path := args[1]
	for range 200 {
		if _, err := os.Stat(path); err == nil {
			return tokenv1alpha1connect.NewTokenServiceClient(atoomsocket.Client(path), "http://token", call.ClientOptions()...)
		}
		select {
		case code := <-done:
			done <- code
			t.Fatalf("serve ended with %d before it listened: %s", code, errb.String())
		case <-time.After(50 * time.Millisecond):
		}
	}
	t.Fatal("serve did not listen in 10 seconds")
	return nil
}

func keysAndStore(t *testing.T, dir string) (string, string) {
	t.Helper()
	sps, _ := token.SealPurposes(conformance.Purposes())
	keys := tokentest.NewKeys(seal.KeyPurposes("", sps))
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	k, s := filepath.Join(dir, "k"), filepath.Join(dir, "s")
	kp, kh := keyv1alpha1connect.NewKeyStoreServiceHandler(keys)
	sp, sh := storev1alpha1connect.NewItemServiceHandler(tokentest.NewItems())
	go func() { _ = atoomsocket.Serve(ctx, atoomsocket.Config{Socket: k}, kp, kh) }()
	go func() { _ = atoomsocket.Serve(ctx, atoomsocket.Config{Socket: s}, sp, sh) }()
	for _, p := range []string{k, s} {
		for i := 0; ; i++ {
			if _, err := os.Stat(p); err == nil {
				break
			}
			if i == 200 {
				t.Fatal("a stand-in did not listen")
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
	return k, s
}

func TestServeHostsASealBlockAndPassesTheKit(t *testing.T) {
	// The main hardens a process that hosts a seal block; the test's own process must not be closed to dumps or locked in memory.
	oldHarden, oldHook := hardenProcess, onSwapLoss
	t.Cleanup(func() { hardenProcess, onSwapLoss = oldHarden, oldHook })
	hardenProcess = func() (harden.Report, error) { return harden.Report{Steps: []string{"stubbed"}}, nil }
	onSwapLoss = func(func(error)) {}
	dir := shortDir(t)
	k, s := keysAndStore(t, dir)
	client := serveIn(t, "--socket", filepath.Join(dir, "t"), "--purposes", declarationFile(t, dir), "--key-socket", k, "--store-socket", s, "--installation", "thin-main-test")
	var out bytes.Buffer
	if err := conformance.RunCases(context.Background(), client, conformance.CasesWithoutRules(), &out); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
}

func TestServeOverASealBlockOnASocket(t *testing.T) {
	dir := shortDir(t)
	k, s := keysAndStore(t, dir)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	sps, _ := token.SealPurposes(conformance.Purposes())
	sb, err := seal.New(ctx, seal.Options{
		Keys:     keyv1alpha1connect.NewKeyStoreServiceClient(atoomsocket.Client(k), "http://key", call.ClientOptions()...),
		Items:    storev1alpha1connect.NewItemServiceClient(atoomsocket.Client(s), "http://store", call.ClientOptions()...),
		Purposes: sps, Rules: seal.AllowAll(), Installation: "thin-main-test",
	})
	if err != nil {
		t.Fatal(err)
	}
	sealSock := filepath.Join(dir, "seal")
	path, h := sb.Handler()
	go func() { _ = atoomsocket.Serve(ctx, atoomsocket.Config{Socket: sealSock}, path, h) }()
	for i := 0; ; i++ {
		if _, err := os.Stat(sealSock); err == nil {
			break
		}
		if i == 200 {
			t.Fatal("the seal block did not listen")
		}
		time.Sleep(50 * time.Millisecond)
	}
	// Without the store, a declaration with a ring is a usage error.
	var errb bytes.Buffer
	if code := serve(ctx, []string{"--socket", filepath.Join(dir, "t"), "--purposes", declarationFile(t, dir), "--seal-socket", sealSock}, &errb); code != 2 {
		t.Fatalf("a ring without --store-socket: exit %d, want 2: %s", code, errb.String())
	}
	client := serveIn(t, "--socket", filepath.Join(dir, "t"), "--purposes", declarationFile(t, dir), "--seal-socket", sealSock, "--store-socket", s, "--node", "n1")
	var out bytes.Buffer
	if err := conformance.RunCases(context.Background(), client, conformance.CasesWithoutRules(), &out); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
}

func TestServeFailsOverASealBlockThatDoesNotAnswer(t *testing.T) {
	dir := shortDir(t)
	var errb bytes.Buffer
	code := serve(context.Background(), []string{"--socket", filepath.Join(dir, "t"), "--purposes", declarationFile(t, dir), "--seal-socket", filepath.Join(dir, "none"), "--store-socket", filepath.Join(dir, "none-store")}, &errb)
	if code != 1 {
		t.Fatalf("exit %d, want 1: %s", code, errb.String())
	}
}
