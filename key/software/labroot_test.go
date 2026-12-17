package software_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"connectrpc.com/connect"

	"github.com/truvity/atoom/key/conformance"
	keyv1alpha1 "github.com/truvity/atoom/key/gen/atoom/key/v1alpha1"
	"github.com/truvity/atoom/key/gen/atoom/key/v1alpha1/keyv1alpha1connect"
	"github.com/truvity/atoom/key/purpose"
	"github.com/truvity/atoom/key/software"
)

// labPurposes is a lab host's declaration: a root that encrypts and decrypts, a minter, a server, and a signing purpose.
func labPurposes() []purpose.Declaration {
	return []purpose.Declaration{
		{Name: "root", Algorithm: purpose.ROOT, Operations: []purpose.Operation{purpose.Encrypt, purpose.Decrypt}},
		{Name: "minter", Algorithm: purpose.ROOT, Operations: []purpose.Operation{purpose.Encrypt}},
		{Name: "server", Algorithm: purpose.ROOT, Operations: []purpose.Operation{purpose.Decrypt}},
		{Name: "sign", Algorithm: purpose.ES256, Operations: []purpose.Operation{purpose.Sign}},
	}
}

// labState is a new state directory with a root key set of version 1 for each root purpose of the declaration.
func labState(t *testing.T, decls []purpose.Declaration) string {
	t.Helper()
	state := filepath.Join(shortDir(t), "state")
	for _, d := range decls {
		if d.Algorithm != purpose.ROOT {
			continue
		}
		if v, err := software.AddRootVersion(state, decls, d.Name); err != nil || v != 1 {
			t.Fatalf("AddRootVersion(%s) = %d, %v", d.Name, v, err)
		}
	}
	return state
}

// serveLab serves the driver with the lab root on over the state directory.
func serveLab(t *testing.T, state string, decls []purpose.Declaration) keyv1alpha1connect.KeyStoreServiceClient {
	t.Helper()
	svc, err := software.New(software.Options{StateDir: state, Purposes: decls, LabRoot: true})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	mux := http.NewServeMux()
	mux.Handle(svc.Handler())
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return keyv1alpha1connect.NewKeyStoreServiceClient(srv.Client(), srv.URL)
}

func labContext() *keyv1alpha1.EncryptionContext {
	return &keyv1alpha1.EncryptionContext{Domain: "d", Installation: "i", Scope: "s", Purpose: "p", Generation: 7}
}

// The kit passes with its root cases against the driver with the lab root on, in process, with the root key sets of the kit's root
// purposes made as a lab makes them; only the case that needs a store that attests is skipped.
func TestConformanceOfTheLabRoot(t *testing.T) {
	decls := append(conformance.Declaration(), conformance.RootDeclaration()...)
	c := serveLab(t, labState(t, decls), decls)
	var out bytes.Buffer
	err := conformance.Run(context.Background(), c, &out)
	t.Log("\n" + out.String())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "22 cases, 21 ok, 0 failed, 1 skipped") || !strings.Contains(out.String(), "ok   a root refuses a blob under another context, another root or a changed blob") {
		t.Fatalf("report: %s", out.String())
	}
}

// The lab root is a choice of the host: off, ROOT is not an algorithm of the store and a ROOT purpose refuses the start (the four calls are
// unimplemented: TestTheRootLayerIsNotServed); on, Capabilities lists ROOT and the root purposes.
func TestTheLabRootIsTheHostsChoice(t *testing.T) {
	decls := labPurposes()
	state := labState(t, decls)
	if _, err := software.New(software.Options{StateDir: state, Purposes: decls}); err == nil || !strings.Contains(err.Error(), "unless its lab root is on") {
		t.Fatalf("New without the lab root: %v", err)
	}
	if err := software.Check(state, decls); err == nil {
		t.Fatal("Check without the lab root took a ROOT purpose")
	}
	if err := software.CheckOptions(software.Options{StateDir: state, Purposes: decls, LabRoot: true}); err != nil {
		t.Fatalf("CheckOptions with the lab root: %v", err)
	}
	c := serveLab(t, state, decls)
	caps, err := c.Capabilities(context.Background(), connect.NewRequest(&keyv1alpha1.CapabilitiesRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(caps.Msg.GetAlgorithms(), "ROOT") {
		t.Errorf("algorithms %v, want ROOT", caps.Msg.GetAlgorithms())
	}
	plain := start(t)
	caps, err = plain.client.Capabilities(context.Background(), connect.NewRequest(&keyv1alpha1.CapabilitiesRequest{}))
	if err != nil || slices.Contains(caps.Msg.GetAlgorithms(), "ROOT") {
		t.Errorf("without the lab root the algorithms are %v (%v)", caps.Msg.GetAlgorithms(), err)
	}
}

// A lab's state directory does not start a driver that has the lab root off, even one whose declaration has no ROOT purpose: its root
// key set files are not ignored. So a state directory carried to another host, or a setting that was left out, stops the start.
func TestALabStateDoesNotStartADriverWithTheLabRootOff(t *testing.T) {
	decls := labPurposes()
	state := labState(t, decls)
	signing := decls[len(decls)-1:]
	if _, err := software.New(software.Options{StateDir: state, Purposes: signing}); err == nil {
		t.Fatal("a driver with the lab root off started over a lab's root key sets")
	}
}

// A root is found and never made: Ensure of a root that has a key set answers no public key and created false, and of one that has none
// is absent, as are the calls of the root layer; nothing is written. A root has no public key, signs nothing and agrees on nothing.
func TestALabRootIsFoundNeverMade(t *testing.T) {
	decls := labPurposes()
	state := filepath.Join(shortDir(t), "state")
	if _, err := software.AddRootVersion(state, decls, "root"); err != nil {
		t.Fatal(err)
	}
	c := serveLab(t, state, decls)
	ctx := context.Background()
	res, err := c.Ensure(ctx, connect.NewRequest(&keyv1alpha1.EnsureRequest{Purpose: "root", Algorithm: "ROOT"}))
	if err != nil || res.Msg.GetCreated() || len(res.Msg.GetSpkiDer()) != 0 {
		t.Fatalf("Ensure of a root: %v, %v", res, err)
	}
	_, err = c.Ensure(ctx, connect.NewRequest(&keyv1alpha1.EnsureRequest{Purpose: "minter", Algorithm: "ROOT"}))
	wantRefused(t, err, connect.CodeNotFound, "absent")
	_, err = c.Encrypt(ctx, connect.NewRequest(&keyv1alpha1.EncryptRequest{Purpose: "minter", Context: labContext(), Plaintext: []byte("k")}))
	wantRefused(t, err, connect.CodeNotFound, "absent")
	if _, err := os.Lstat(filepath.Join(state, "minter.root")); err == nil {
		t.Fatal("a root key set was made by a call")
	}
	_, err = c.Ensure(ctx, connect.NewRequest(&keyv1alpha1.EnsureRequest{Purpose: "sign", Algorithm: "ROOT"}))
	wantRefused(t, err, connect.CodeFailedPrecondition, "algorithm")
	_, err = c.PublicKey(ctx, connect.NewRequest(&keyv1alpha1.PublicKeyRequest{Purpose: "root"}))
	wantRefused(t, err, connect.CodeFailedPrecondition, "algorithm")
	_, err = c.Sign(ctx, connect.NewRequest(&keyv1alpha1.SignRequest{Purpose: "root", Algorithm: "ES384", Digest: make([]byte, 48)}))
	wantRefused(t, err, connect.CodeFailedPrecondition, "algorithm")
	_, err = c.Ecdh(ctx, connect.NewRequest(&keyv1alpha1.EcdhRequest{Purpose: "root", PeerPublic: make([]byte, 97)}))
	wantRefused(t, err, connect.CodeFailedPrecondition, "algorithm")
	// A signing purpose does not encrypt.
	_, err = c.Encrypt(ctx, connect.NewRequest(&keyv1alpha1.EncryptRequest{Purpose: "sign", Context: labContext(), Plaintext: []byte("k")}))
	wantRefused(t, err, connect.CodeFailedPrecondition, "algorithm")
}

// A new version of the root: a new blob is made under it, a blob made under the older one keeps opening, and the key_id of the root does not
// change (record 0048: Decrypt after a change of the root's version). The answers carry no store request id: the software store calls no
// key service.
func TestABlobMadeBeforeANewVersionStillOpens(t *testing.T) {
	decls := labPurposes()
	state := labState(t, decls)
	ctx := context.Background()
	before := serveLab(t, state, decls)
	old, err := before.Encrypt(ctx, connect.NewRequest(&keyv1alpha1.EncryptRequest{Purpose: "root", Context: labContext(), Plaintext: []byte("old key")}))
	if err != nil {
		t.Fatal(err)
	}
	if old.Msg.GetStoreRequestId() != "" {
		t.Errorf("the software store named a store request id %q", old.Msg.GetStoreRequestId())
	}
	if v, err := software.AddRootVersion(state, decls, "root"); err != nil || v != 2 {
		t.Fatalf("AddRootVersion = %d, %v", v, err)
	}
	after := serveLab(t, state, decls)
	dec, err := after.Decrypt(ctx, connect.NewRequest(&keyv1alpha1.DecryptRequest{Purpose: "root", Context: labContext(), Blob: old.Msg.GetBlob()}))
	if err != nil || string(dec.Msg.GetPlaintext()) != "old key" {
		t.Fatalf("the blob of version 1 after version 2: %v", err)
	}
	if dec.Msg.GetKeyId() != old.Msg.GetKeyId() {
		t.Errorf("the key_id changed with the version: %q, then %q", old.Msg.GetKeyId(), dec.Msg.GetKeyId())
	}
	fresh, err := after.Encrypt(ctx, connect.NewRequest(&keyv1alpha1.EncryptRequest{Purpose: "root", Context: labContext(), Plaintext: []byte("new key")}))
	if err != nil {
		t.Fatal(err)
	}
	if got := binary.BigEndian.Uint32(fresh.Msg.GetBlob()[1:5]); got != 2 {
		t.Errorf("a new blob is made under version %d, want 2", got)
	}
	// The driver that started before the new version does not know it: a blob of version 2 does not open there, and the refusal is the
	// one of any blob that does not open. A restart serves the new version.
	_, err = before.Decrypt(ctx, connect.NewRequest(&keyv1alpha1.DecryptRequest{Purpose: "root", Context: labContext(), Blob: fresh.Msg.GetBlob()}))
	wantRefused(t, err, connect.CodeInvalidArgument, "blob")
	// Another root key set (another purpose) does not open it.
	if _, err := after.Decrypt(ctx, connect.NewRequest(&keyv1alpha1.DecryptRequest{Purpose: "server", Context: labContext(), Blob: fresh.Msg.GetBlob()})); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Errorf("a blob of another root: %v", err)
	}
}

// Two that add a version at once both get one: the lock on the state directory keeps every version.
func TestVersionsAddedAtOnceAreAllKept(t *testing.T) {
	decls := labPurposes()
	state := labState(t, decls)
	var wg sync.WaitGroup
	got := make(chan uint32, 8)
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			v, err := software.AddRootVersion(state, decls, "root")
			if err != nil {
				t.Error(err)
			}
			got <- v
		}()
	}
	wg.Wait()
	close(got)
	var vs []uint32
	for v := range got {
		vs = append(vs, v)
	}
	slices.Sort(vs)
	if !slices.Equal(vs, []uint32{2, 3, 4, 5, 6, 7, 8, 9}) {
		t.Fatalf("versions %v", vs)
	}
}

// The root key set file is held to the rules of a key file, and to its own: it belongs to a declared ROOT purpose, it is mode 0600, it
// begins with its line and holds whole versions 1, 2, 3 in order. A ROOT purpose has no key file. Each is refused at the start, with a
// problem that names the purpose and never a path or a byte.
func TestALabRootFileIsHeldToTheRules(t *testing.T) {
	decls := labPurposes()
	good := labState(t, decls)
	raw, err := os.ReadFile(filepath.Join(good, "root.root")) //nolint:gosec // a file of the test's own state directory
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		file, want string
		data       []byte
		mode       os.FileMode
	}{
		"undeclared":       {"other.root", "a root key set file in the state directory: not the file of a declared purpose", raw, 0o600},
		"not a root":       {"sign.root", `root key set file of purpose "sign": the purpose is not a ROOT purpose`, raw, 0o600},
		"a key file":       {"minter.p8", `key file of purpose "minter": the purpose is a ROOT purpose`, []byte("x"), 0o600},
		"mode":             {"minter.root", `root key set file of purpose "minter": mode 0644, want 0600`, raw, 0o644},
		"not a set":        {"minter.root", `root key set file of purpose "minter": not a root key set file`, []byte("hello"), 0o600},
		"half a version":   {"minter.root", "not a whole number of versions", raw[:len(raw)-1], 0o600},
		"no version":       {"minter.root", "not a whole number of versions, or none", raw[:len(raw)-36], 0o600},
		"version 2 first":  {"minter.root", "version 1 is not where it should be", append(bytes.Clone(raw[:len(raw)-36]), append([]byte{0, 0, 0, 2}, raw[len(raw)-32:]...)...), 0o600},
		"too many version": {"minter.root", "more than 1000 versions", append(bytes.Clone(raw), make([]byte, 1000*36)...), 0o600},
	} {
		t.Run(name, func(t *testing.T) {
			state := labState(t, []purpose.Declaration{decls[0]})
			path := filepath.Join(state, tc.file)
			if err := os.WriteFile(path, tc.data, tc.mode); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(path, tc.mode); err != nil {
				t.Fatal(err)
			}
			_, err := software.New(software.Options{StateDir: state, Purposes: decls, LabRoot: true})
			var pe *software.Problems
			if !errors.As(err, &pe) || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("New: %v, want a problem %q", err, tc.want)
			}
			if strings.Contains(err.Error(), state) {
				t.Errorf("the problem names a path: %v", err)
			}
		})
	}
}

// AddRootVersion is for a ROOT purpose of the declaration only, and holds the existing set to the rules before it adds to it.
func TestAddRootVersionTakesOnlyARootOfTheDeclaration(t *testing.T) {
	decls := labPurposes()
	state := labState(t, decls)
	for _, name := range []string{"sign", "undeclared"} {
		if _, err := software.AddRootVersion(state, decls, name); err == nil {
			t.Errorf("AddRootVersion(%s) made a root", name)
		}
	}
	if err := os.Chmod(filepath.Join(state, "root.root"), 0o644); err != nil { //nolint:gosec // the point of the test
		t.Fatal(err)
	}
	var pe *software.Problems
	if _, err := software.AddRootVersion(state, decls, "root"); !errors.As(err, &pe) {
		t.Errorf("AddRootVersion over a file of the wrong mode: %v", err)
	}
}
