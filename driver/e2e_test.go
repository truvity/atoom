package driver_test

// The end-to-end test with no AWS (record 0037, rule 8; issue 96): a host binds a key store and an item store by name, each over the UNIX
// socket of a thin main of a Go driver of this repository, the software key driver and the PostgreSQL driver, and starts with no DynamoDB
// and no KMS setting. The test builds the thin mains from the sibling modules of the workspace, starts them as processes, and holds the
// host's start to what each declares. The PostgreSQL half needs a server: ATOOM_POSTGRES_DSN, which tools/scripts/conformance-store.sh
// sets; without it that half skips and says so, and ATOOM_REQUIRE_POSTGRES=1 turns the skip into a failure.

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"connectrpc.com/connect"

	"github.com/truvity/atoom/driver"
	keyv1alpha1 "github.com/truvity/atoom/key/gen/atoom/key/v1alpha1"
	"github.com/truvity/atoom/key/gen/atoom/key/v1alpha1/keyv1alpha1connect"
	storev1alpha1 "github.com/truvity/atoom/store/gen/atoom/store/v1alpha1"
	"github.com/truvity/atoom/store/gen/atoom/store/v1alpha1/storev1alpha1connect"
)

// shortDir is a short directory: a UNIX socket path holds about 108 bytes.
func shortDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "atoom-e2e-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

// build makes the thin main of a driver of the workspace, from its own module.
func build(t *testing.T, module, pkg, out string) string {
	t.Helper()
	dir := filepath.Join("..", module)
	if _, err := os.Stat(filepath.Join(dir, "go.mod")); err != nil {
		t.Skipf("SKIP: %s is not next to this module (the test runs in the repository's workspace)", module)
	}
	bin := filepath.Join(out, filepath.Base(pkg))
	cmd := exec.Command("go", "build", "-o", bin, pkg) //nolint:gosec // the repository's own thin mains
	cmd.Dir = dir
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build %s: %v\n%s", pkg, err, b)
	}
	return bin
}

// process is a thin main that serves on a socket until the test stops it.
type process struct {
	cmd    *exec.Cmd
	socket string
	done   chan struct{}
}

func start(t *testing.T, bin, socket string, args ...string) *process {
	t.Helper()
	cmd := exec.Command(bin, args...) //nolint:gosec // a binary this test built
	var out strings.Builder
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	p := &process{cmd: cmd, socket: socket, done: make(chan struct{})}
	go func() { _ = cmd.Wait(); close(p.done) }()
	t.Cleanup(p.stop)
	for range 400 {
		if _, err := os.Stat(socket); err == nil {
			return p
		}
		select {
		case <-p.done:
			// A thin main that holds keys hardens its process first (record 0049), and its memory lock needs RLIMIT_MEMLOCK unlimited or
			// CAP_IPC_LOCK. An environment without either cannot run it: say so, and do not call it a failure of the driver.
			if strings.Contains(out.String(), "harden: memory-lock:") {
				t.Skipf("SKIP: %s cannot lock the memory of its process here (it needs RLIMIT_MEMLOCK unlimited or CAP_IPC_LOCK):\n%s", filepath.Base(bin), out.String())
			}
			t.Fatalf("%s exited before it served:\n%s", filepath.Base(bin), out.String())
		case <-time.After(25 * time.Millisecond):
		}
	}
	t.Fatalf("%s did not serve in 10 seconds:\n%s", filepath.Base(bin), out.String())
	return nil
}

func (p *process) stop() {
	_ = p.cmd.Process.Signal(syscall.SIGTERM)
	select {
	case <-p.done:
	case <-time.After(5 * time.Second):
		_ = p.cmd.Process.Kill()
		<-p.done
	}
}

// config is what a host's configuration says, as session's would: one value for each binding, `socket:PATH` or a name.
type config struct{ Store, Keys string }

// hostStart is a host's start: the registries it builds (only the socket entries: it links no driver), the two bindings opened and
// checked, and what it requires of each. It returns the clients and what closes them.
func hostStart(ctx context.Context, cfg config) (storev1alpha1connect.ItemServiceClient, keyv1alpha1connect.KeyStoreServiceClient, func(), error) {
	stores := driver.NewRegistry[storev1alpha1connect.ItemServiceClient]()
	if err := stores.Add(driver.Socket("socket", "store", storev1alpha1connect.NewItemServiceClient)); err != nil {
		return nil, nil, nil, err
	}
	keys := driver.NewRegistry[keyv1alpha1connect.KeyStoreServiceClient]()
	if err := keys.Add(driver.Socket("socket", "key", keyv1alpha1connect.NewKeyStoreServiceClient)); err != nil {
		return nil, nil, nil, err
	}
	store, closeStore, err := stores.OpenSpec(ctx, cfg.Store, nil, driver.Require{Binding: "durable", Durability: driver.DurabilityStrict, TailLog: true, Counter: true})
	if err != nil {
		return nil, nil, nil, err
	}
	key, closeKey, err := keys.OpenSpec(ctx, cfg.Keys, nil, driver.Require{Binding: "assertions", Purposes: []string{"assertion"}})
	if err != nil {
		closeStore()
		return nil, nil, nil, err
	}
	return store, key, func() { closeKey(); closeStore() }, nil
}

const purposesFile = `{"purposes":[{"name":"assertion","algorithm":"ES256","operations":["sign"]}]}`

// keySoftware builds and serves the software key driver.
func keySoftware(t *testing.T, bins, dir string) *process {
	t.Helper()
	bin := build(t, "key/software", "./cmd/software", bins)
	purposes := filepath.Join(dir, "purposes.json")
	if err := os.WriteFile(purposes, []byte(purposesFile), 0o600); err != nil {
		t.Fatal(err)
	}
	state := filepath.Join(dir, "keys")
	if err := os.Mkdir(state, 0o700); err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(dir, "k")
	return start(t, bin, sock, "serve", "--socket", sock, "--state-dir", state, "--purposes", purposes)
}

func TestAKeyStoreOverASocketToTheSoftwareThinMain(t *testing.T) {
	dir := shortDir(t)
	k := keySoftware(t, dir, dir)
	reg := driver.NewRegistry[keyv1alpha1connect.KeyStoreServiceClient]()
	if err := reg.Add(driver.Socket("socket", "key", keyv1alpha1connect.NewKeyStoreServiceClient)); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	c, closeFn, err := reg.OpenSpec(ctx, "socket:"+k.socket, nil, driver.Require{Purposes: []string{"assertion"}})
	if err != nil {
		t.Fatal(err)
	}
	defer closeFn()
	// The binding is a working one: the key is made and its public key read, through the socket.
	res, err := c.Ensure(ctx, connect.NewRequest(&keyv1alpha1.EnsureRequest{Purpose: "assertion", Algorithm: "ES256"}))
	if err != nil || len(res.Msg.GetSpkiDer()) == 0 {
		t.Fatalf("Ensure through the socket: %v %v", res, err)
	}
	// A purpose that the thin main was not started with: refused at start, naming what it declared.
	_, _, err = reg.OpenSpec(ctx, "socket:"+k.socket, nil, driver.Require{Binding: "wrapping", Purposes: []string{"wrapping"}})
	if !errors.Is(err, driver.ErrRefused) || !strings.Contains(err.Error(), "[assertion]") {
		t.Fatalf("a purpose the driver does not hold: %v", err)
	}
	// A driver that stops: the next start is refused at once, not at the first call.
	k.stop()
	_, _, err = reg.OpenSpec(ctx, "socket:"+k.socket, nil, driver.Require{})
	if !errors.Is(err, driver.ErrUnreachable) {
		t.Fatalf("a stopped driver: %v", err)
	}
}

func TestAHostStartsOnPostgreSQLAndSoftwareKeysWithNoAWSSetting(t *testing.T) {
	dsn := os.Getenv("ATOOM_POSTGRES_DSN")
	if dsn == "" {
		if os.Getenv("ATOOM_REQUIRE_POSTGRES") != "" {
			t.Fatal("ATOOM_POSTGRES_DSN is not set and the run is required to use PostgreSQL (tools/scripts/conformance-store.sh)")
		}
		t.Skip("SKIP: ATOOM_POSTGRES_DSN is not set (PostgreSQL runs in tools/scripts/conformance-store.sh)")
	}
	for _, v := range []string{"AWS_ACCESS_KEY_ID", "AWS_PROFILE", "AWS_REGION", "AWS_DEFAULT_REGION"} {
		t.Setenv(v, "") // the point of the test: nothing of AWS is there
	}
	dir := shortDir(t)
	k := keySoftware(t, dir, dir)
	pgBin := build(t, "store/postgres", "./cmd/postgres", dir)
	// The schema is the test's own; the server of conformance-store.sh is a throw-away container.
	schema := fmt.Sprintf("atoom_e2e_%d", os.Getpid())
	psock := filepath.Join(dir, "p")
	start(t, pgBin, psock, "serve", "--socket", psock, "--dsn", dsn, "--schema", schema)

	ctx := context.Background()
	store, _, closeAll, err := hostStart(ctx, config{Store: "socket:" + psock, Keys: "socket:" + k.socket})
	if err != nil {
		t.Fatalf("the host did not start: %v", err)
	}
	defer closeAll()
	caps, err := store.Capabilities(ctx, connect.NewRequest(&storev1alpha1.CapabilitiesRequest{}))
	if err != nil || caps.Msg.GetStore() != "postgres" {
		t.Fatalf("the store behind the socket: %v %v", caps, err)
	}
	if _, err := store.Transact(ctx, connect.NewRequest(&storev1alpha1.TransactRequest{Puts: []*storev1alpha1.Put{{Key: []byte("e2e/a"), Value: []byte("v")}}})); err != nil {
		t.Fatal(err)
	}
	got, err := store.Get(ctx, connect.NewRequest(&storev1alpha1.ItemGetRequest{Key: []byte("e2e/a"), Linearizable: true}))
	if err != nil || string(got.Msg.GetItem().GetValue()) != "v" {
		t.Fatalf("get: %v %v", got, err)
	}

	// The same host with a key socket that is gone: the start is refused, naming the binding, and the store it had opened is closed.
	k.stop()
	_, _, _, err = hostStart(ctx, config{Store: "socket:" + psock, Keys: "socket:" + k.socket})
	if !errors.Is(err, driver.ErrUnreachable) || !strings.Contains(err.Error(), `key "socket"`) {
		t.Fatalf("a host with a stopped key driver: %v", err)
	}
}
