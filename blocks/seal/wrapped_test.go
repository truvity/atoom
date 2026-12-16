package seal_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"errors"
	"math/big"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/go-jose/go-jose/v4"

	"github.com/truvity/atoom/blocks/seal"
	"github.com/truvity/atoom/blocks/seal/conformance"
	sealv1alpha1 "github.com/truvity/atoom/blocks/seal/gen/atoom/seal/v1alpha1"
	"github.com/truvity/atoom/common/call"
	"github.com/truvity/atoom/common/refusal"
	keyv1alpha1 "github.com/truvity/atoom/key/gen/atoom/key/v1alpha1"
	"github.com/truvity/atoom/key/gen/atoom/key/v1alpha1/keyv1alpha1connect"
	"github.com/truvity/atoom/key/purpose"
	"github.com/truvity/atoom/socket"
	"github.com/truvity/atoom/store/gen/atoom/store/v1alpha1/storev1alpha1connect"
)

const (
	wsES256  = "ws-es256"
	wsES384  = "ws-es384"
	wDomain  = "token"
	wInstall = "test" // the installation that start gives the block
)

// wClock is the clock of the wrapped tests: a generation's window is a matter of the time, so the tests fix it. wGen is the generation that
// holds wClock for the default interval (a day); the purposes of wrappedPurposes let the generation before it sign too (Overlap of a day).
var (
	wClock = time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	wGen   = uint64(wClock.UnixMilli() / seal.DefaultInterval.Milliseconds())
)

// wrappedPurposes is the kit's declaration and two wrapped signing purposes of the class working, with the default interval and an
// overlap of a day, so that the generation before wGen still signs and the one before it does not.
func wrappedPurposes() []seal.Purpose {
	return append(conformance.Purposes(),
		seal.Purpose{Name: wsES256, Use: seal.UseSignWrapped, Algorithm: purpose.ES256, Class: seal.ClassWorking, Overlap: 24 * time.Hour},
		seal.Purpose{Name: wsES384, Use: seal.UseSignWrapped, Algorithm: purpose.ES384, Class: seal.ClassWorking, Overlap: 24 * time.Hour},
	)
}

// startW starts the block of the wrapped tests: the declaration of wrappedPurposes and the clock wClock, unless the setup says another.
func startW(t *testing.T, s setup) *env {
	t.Helper()
	if s.purposes == nil {
		s.purposes = wrappedPurposes()
	}
	if s.now == nil {
		s.now = func() time.Time { return wClock }
	}
	return start(t, s)
}

// pair is a signing pair of a scope and a generation, as its minter keeps it: the blob under the root, and the public key.
type pair struct {
	purpose, scope string
	generation     uint64
	blob           []byte
	pub            *ecdsa.PublicKey
	kid            string
}

// kidOf is the RFC 7638 thumbprint of the key, by go-jose and not by the block's code: an independent check of the kid.
func kidOf(t *testing.T, pub *ecdsa.PublicKey) string {
	t.Helper()
	sum, err := (&jose.JSONWebKey{Key: pub}).Thumbprint(crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(sum)
}

func (e *env) mint(t *testing.T, p, scope string, generation uint64) pair {
	t.Helper()
	spec := "P-256"
	if p == wsES384 {
		spec = "P-384"
	}
	c := &keyv1alpha1.EncryptionContext{Domain: wDomain, Installation: wInstall, Scope: scope, Purpose: p, Generation: generation}
	blob, pub := e.keys.mintPair(c, spec)
	return pair{purpose: p, scope: scope, generation: generation, blob: blob, pub: pub, kid: kidOf(t, pub)}
}

func (p pair) request(content string) *sealv1alpha1.SignWrappedRequest {
	alg := purpose.ES256
	if p.purpose == wsES384 {
		alg = purpose.ES384
	}
	return &sealv1alpha1.SignWrappedRequest{
		Purpose: p.purpose, Scope: p.scope, Domain: wDomain, Installation: wInstall, Generation: p.generation, Blob: p.blob, Kid: p.kid,
		Algorithm: alg, Content: []byte(content),
	}
}

func (e *env) signWrapped(req *sealv1alpha1.SignWrappedRequest) (*sealv1alpha1.SignWrappedResponse, error) {
	res, err := e.client.SignWrapped(context.Background(), connect.NewRequest(req))
	if err != nil {
		return nil, err
	}
	return res.Msg, nil
}

// verify checks both forms of the signature under the public key, over the digest of the algorithm.
func verify(t *testing.T, pub *ecdsa.PublicKey, alg, content string, res *sealv1alpha1.SignWrappedResponse) {
	t.Helper()
	var d []byte
	size := 32
	if alg == purpose.ES384 {
		s := sha512.Sum384([]byte(content))
		d, size = s[:], 48
	} else {
		s := sha256.Sum256([]byte(content))
		d = s[:]
	}
	if !ecdsa.VerifyASN1(pub, d, res.GetSignatureDer()) {
		t.Fatal("the DER signature does not verify under the public key")
	}
	raw := res.GetSignatureRaw()
	if len(raw) != 2*size {
		t.Fatalf("the raw signature is %d octets, want %d", len(raw), 2*size)
	}
	if !ecdsa.Verify(pub, d, new(big.Int).SetBytes(raw[:size]), new(big.Int).SetBytes(raw[size:])) {
		t.Fatal("the raw signature does not verify under the public key")
	}
	d[0] ^= 1
	if ecdsa.VerifyASN1(pub, d, res.GetSignatureDer()) {
		t.Fatal("the signature verifies over another digest")
	}
}

func wantRefusal(t *testing.T, name string, err error, code connect.Code, reason, field string) {
	t.Helper()
	if err == nil {
		t.Fatalf("%s: no refusal, want %s/%s", name, code, reason)
	}
	got, _ := refusal.Reason(err)
	path, _ := refusal.FieldPath(err)
	if connect.CodeOf(err) != code || got != reason || path != field {
		t.Fatalf("%s: %s %q at %q, want %s %q at %q (%v)", name, connect.CodeOf(err), got, path, code, reason, field, err)
	}
}

// A signing pair that the caller keeps as a blob under the root signs, for each algorithm: both forms of the signature verify under
// the pair's public key, the kid is the RFC 7638 thumbprint, the root saw the whole context once, and later calls open nothing.
func TestSignWrappedSigns(t *testing.T) {
	e := startW(t, setup{})
	for _, name := range []string{wsES256, wsES384} {
		t.Run(name, func(t *testing.T) {
			p := e.mint(t, name, "tenant-1", wGen)
			before := e.keys.root.decryptN.Load()
			for i := range 3 {
				content := "header.payload." + string(rune('a'+i))
				res, err := e.signWrapped(p.request(content))
				if err != nil {
					t.Fatal(err)
				}
				verify(t, p.pub, p.request("").GetAlgorithm(), content, res)
				if res.GetKid() != p.kid || res.GetAlgorithm() != p.request("").GetAlgorithm() {
					t.Fatalf("kid %q, algorithm %q", res.GetKid(), res.GetAlgorithm())
				}
			}
			if n := e.keys.root.decryptN.Load() - before; n != 1 {
				t.Fatalf("%d Decrypt calls for three signatures, want 1", n)
			}
			c := e.keys.decryptContexts()
			last := c[len(c)-1]
			if last.GetDomain() != wDomain || last.GetInstallation() != wInstall || last.GetScope() != "tenant-1" || last.GetPurpose() != name || last.GetGeneration() != wGen {
				t.Fatalf("the root saw the context %v", last)
			}
		})
	}
}

// The rules are asked on every call, with the operation, the purpose, the scope, the generation, the domain, the kid, the content and the
// authorization, before the root is asked: the first call finds the root unasked, the cached calls ask the rules again. A refusal of the
// rules, on a cold pair and on a cached one, makes no root call and signs nothing.
func TestSignWrappedAsksTheRulesOnEveryCallBeforeTheRoot(t *testing.T) {
	type seen struct {
		r        seal.Request
		decrypts int64
	}
	var (
		e    *env
		mu   sync.Mutex
		log  []seen
		deny atomic.Bool
	)
	rules := seal.RulesFunc(func(_ context.Context, r seal.Request) (seal.Decision, error) {
		mu.Lock()
		log = append(log, seen{r, e.keys.root.decryptN.Load()})
		mu.Unlock()
		if deny.Load() {
			return seal.Decision{}, errors.New("not you")
		}
		return seal.Decision{}, nil
	})
	e = startW(t, setup{rules: rules})
	p := e.mint(t, wsES256, "tenant-1", wGen)
	req := p.request("content")
	req.Authorization = []byte("grant")
	for range 3 {
		if _, err := e.signWrapped(req); err != nil {
			t.Fatal(err)
		}
	}
	mu.Lock()
	if len(log) != 3 {
		t.Fatalf("the rules were asked %d times for three calls", len(log))
	}
	for i, s := range log {
		want := seal.Request{
			Op: seal.OpSignWrapped, Purpose: wsES256, Scope: "tenant-1", PairGeneration: wGen, Domain: wDomain, KeyID: p.kid,
			Content: []byte("content"), Authorization: []byte("grant"),
		}
		if s.r.Op != want.Op || s.r.Purpose != want.Purpose || s.r.Scope != want.Scope || s.r.PairGeneration != want.PairGeneration || s.r.Generation != 0 ||
			s.r.Domain != want.Domain || s.r.KeyID != want.KeyID || !bytes.Equal(s.r.Content, want.Content) || !bytes.Equal(s.r.Authorization, want.Authorization) {
			t.Fatalf("call %d: the rules were asked %+v, want %+v", i, s.r, want)
		}
		if wantDecrypts := int64(min(i, 1)); s.decrypts != wantDecrypts {
			t.Fatalf("call %d: %d root calls had been made when the rules were asked, want %d", i, s.decrypts, wantDecrypts)
		}
	}
	log = nil
	mu.Unlock()

	// A refusal on the cached pair: no signature, no new root call, and the refusal is the rules'.
	deny.Store(true)
	before := e.keys.root.decryptN.Load()
	_, err := e.signWrapped(req)
	wantRefusal(t, "the rules refuse a cached pair", err, connect.CodePermissionDenied, seal.ReasonRule, "purpose")
	if e.keys.root.decryptN.Load() != before {
		t.Fatal("a refused call reached the root")
	}

	// And on a pair that was never opened: the root is not asked at all.
	q := e.mint(t, wsES256, "tenant-2", wGen)
	_, err = e.signWrapped(q.request("content"))
	wantRefusal(t, "the rules refuse a cold pair", err, connect.CodePermissionDenied, seal.ReasonRule, "purpose")
	if e.keys.root.decryptN.Load() != before {
		t.Fatal("a refused call reached the root")
	}
	mu.Lock()
	if len(log) != 2 {
		t.Fatalf("the rules were asked %d times for two refused calls", len(log))
	}
	mu.Unlock()

	// Lifted, the cached pair signs again with no root call.
	deny.Store(false)
	if _, err := e.signWrapped(req); err != nil {
		t.Fatal(err)
	}
	if e.keys.root.decryptN.Load() != before {
		t.Fatal("the cached pair was opened again")
	}
}

// The rules' own Connect error goes to the caller as it is, as for the other calls.
func TestSignWrappedRulesMayAnswerWithTheirOwnRefusal(t *testing.T) {
	own := refusal.New(connect.CodeFailedPrecondition, "grant_expired", "authorization")
	rules := seal.RulesFunc(func(context.Context, seal.Request) (seal.Decision, error) { return seal.Decision{}, own })
	e := startW(t, setup{rules: rules})
	_, err := e.signWrapped(e.mint(t, wsES256, "s", wGen).request("x"))
	wantRefusal(t, "the rules' refusal", err, connect.CodeFailedPrecondition, "grant_expired", "authorization")
	if e.keys.root.decryptN.Load() != 0 {
		t.Fatal("the root was asked")
	}
}

// Every refusal of SignWrapped, with its code, reason and field, and whether the rules and the root were asked.
func TestSignWrappedRefusals(t *testing.T) {
	var rulesCalls atomic.Int64
	rules := seal.RulesFunc(func(context.Context, seal.Request) (seal.Decision, error) {
		rulesCalls.Add(1)
		return seal.Decision{}, nil
	})
	e := startW(t, setup{rules: rules})
	const (
		pre  = 0 // refused by the form of the call: neither the rules nor the root
		open = 1 // the rules allowed it and the root was asked
	)
	other := e.mint(t, wsES256, "kid-of-another", wGen)
	for _, tc := range []struct {
		name   string
		change func(t *testing.T, r *sealv1alpha1.SignWrappedRequest, p pair)
		code   connect.Code
		reason string
		field  string
		stage  int
	}{
		{"a purpose the host did not declare", func(_ *testing.T, r *sealv1alpha1.SignWrappedRequest, _ pair) { r.Purpose = "nope" }, connect.CodeInvalidArgument, seal.ReasonPurpose, "purpose", pre},
		{"an anchor purpose, which signs by the key store", func(_ *testing.T, r *sealv1alpha1.SignWrappedRequest, _ pair) { r.Purpose = conformance.PurposeES384 }, connect.CodeInvalidArgument, seal.ReasonPurpose, "purpose", pre},
		{"a seal purpose", func(_ *testing.T, r *sealv1alpha1.SignWrappedRequest, _ pair) { r.Purpose = conformance.PurposeSeal }, connect.CodeInvalidArgument, seal.ReasonPurpose, "purpose", pre},
		{"the wrapping purpose", func(_ *testing.T, r *sealv1alpha1.SignWrappedRequest, _ pair) { r.Purpose = "wrapping" }, connect.CodeInvalidArgument, seal.ReasonPurpose, "purpose", pre},
		{"the root purpose", func(_ *testing.T, r *sealv1alpha1.SignWrappedRequest, _ pair) { r.Purpose = "root" }, connect.CodeInvalidArgument, seal.ReasonPurpose, "purpose", pre},
		{"a scope over 1024 octets", func(_ *testing.T, r *sealv1alpha1.SignWrappedRequest, _ pair) { r.Scope = strings.Repeat("s", 1025) }, connect.CodeInvalidArgument, seal.ReasonContext, "scope", pre},
		{"no scope: the context has none empty", func(_ *testing.T, r *sealv1alpha1.SignWrappedRequest, _ pair) { r.Scope = "" }, connect.CodeInvalidArgument, seal.ReasonContext, "scope", pre},
		{"no domain", func(_ *testing.T, r *sealv1alpha1.SignWrappedRequest, _ pair) { r.Domain = "" }, connect.CodeInvalidArgument, seal.ReasonContext, "domain", pre},
		{"a domain over 1024 octets", func(_ *testing.T, r *sealv1alpha1.SignWrappedRequest, _ pair) { r.Domain = strings.Repeat("d", 1025) }, connect.CodeInvalidArgument, seal.ReasonContext, "domain", pre},
		{"no installation", func(_ *testing.T, r *sealv1alpha1.SignWrappedRequest, _ pair) { r.Installation = "" }, connect.CodeInvalidArgument, seal.ReasonContext, "installation", pre},
		{"another installation", func(_ *testing.T, r *sealv1alpha1.SignWrappedRequest, _ pair) { r.Installation = "elsewhere" }, connect.CodeInvalidArgument, seal.ReasonBlob, "installation", pre},
		{"no blob", func(_ *testing.T, r *sealv1alpha1.SignWrappedRequest, _ pair) { r.Blob = nil }, connect.CodeInvalidArgument, seal.ReasonBlob, "blob", pre},
		{"a blob over 8192 octets", func(_ *testing.T, r *sealv1alpha1.SignWrappedRequest, _ pair) {
			r.Blob = make([]byte, seal.MaxWrappedBlob+1)
		}, connect.CodeInvalidArgument, seal.ReasonBlob, "blob", pre},
		{"no kid", func(_ *testing.T, r *sealv1alpha1.SignWrappedRequest, _ pair) { r.Kid = "" }, connect.CodeFailedPrecondition, seal.ReasonKey, "kid", pre},
		{"a kid that is not a thumbprint", func(_ *testing.T, r *sealv1alpha1.SignWrappedRequest, _ pair) { r.Kid = strings.Repeat("+", 43) }, connect.CodeFailedPrecondition, seal.ReasonKey, "kid", pre},
		{"RS256", func(_ *testing.T, r *sealv1alpha1.SignWrappedRequest, _ pair) { r.Algorithm = purpose.RS256 }, connect.CodeInvalidArgument, seal.ReasonAlgorithm, "algorithm", pre},
		{"an algorithm that does not exist", func(_ *testing.T, r *sealv1alpha1.SignWrappedRequest, _ pair) { r.Algorithm = "ES512" }, connect.CodeInvalidArgument, seal.ReasonAlgorithm, "algorithm", pre},
		{"no algorithm", func(_ *testing.T, r *sealv1alpha1.SignWrappedRequest, _ pair) { r.Algorithm = "" }, connect.CodeInvalidArgument, seal.ReasonAlgorithm, "algorithm", pre},
		{"ES384 for a purpose declared ES256", func(_ *testing.T, r *sealv1alpha1.SignWrappedRequest, _ pair) { r.Algorithm = purpose.ES384 }, connect.CodeInvalidArgument, seal.ReasonAlgorithm, "algorithm", pre},
		{"a content over 1 MiB", func(_ *testing.T, r *sealv1alpha1.SignWrappedRequest, _ pair) {
			r.Content = make([]byte, seal.MaxValue+1)
		}, connect.CodeInvalidArgument, seal.ReasonSize, "content", pre},
		{"a changed blob", func(_ *testing.T, r *sealv1alpha1.SignWrappedRequest, _ pair) { r.Blob[len(r.Blob)-1] ^= 1 }, connect.CodeInvalidArgument, seal.ReasonBlob, "blob", open},
		{"a blob of the previous generation, which is still in its window", func(_ *testing.T, r *sealv1alpha1.SignWrappedRequest, _ pair) { r.Generation-- }, connect.CodeInvalidArgument, seal.ReasonBlob, "blob", open},
		{"a blob of another scope", func(_ *testing.T, r *sealv1alpha1.SignWrappedRequest, _ pair) { r.Scope = "tenant-2" }, connect.CodeInvalidArgument, seal.ReasonBlob, "blob", open},
		{"a blob of another domain", func(_ *testing.T, r *sealv1alpha1.SignWrappedRequest, _ pair) { r.Domain = "other" }, connect.CodeInvalidArgument, seal.ReasonBlob, "blob", open},
		{"a blob of another purpose", func(_ *testing.T, r *sealv1alpha1.SignWrappedRequest, _ pair) {
			r.Purpose, r.Algorithm = wsES384, purpose.ES384
		}, connect.CodeInvalidArgument, seal.ReasonBlob, "blob", open},
		{"a blob that opens to what is not a key", func(_ *testing.T, r *sealv1alpha1.SignWrappedRequest, p pair) {
			c := &keyv1alpha1.EncryptionContext{Domain: wDomain, Installation: wInstall, Scope: p.scope, Purpose: p.purpose, Generation: p.generation}
			r.Blob = e.keys.root.encrypt(c, bytes.Repeat([]byte{7}, 32))
		}, connect.CodeInvalidArgument, seal.ReasonBlob, "blob", open},
		{"the kid of another key", func(_ *testing.T, r *sealv1alpha1.SignWrappedRequest, _ pair) { r.Kid = other.kid }, connect.CodeFailedPrecondition, seal.ReasonKey, "kid", open},
		{"a kid that has the form and is no key's", func(_ *testing.T, r *sealv1alpha1.SignWrappedRequest, _ pair) {
			r.Kid = base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32))
		}, connect.CodeFailedPrecondition, seal.ReasonKey, "kid", open},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := e.mint(t, wsES256, "tenant-1", wGen)
			req := p.request("content")
			tc.change(t, req, p)
			rulesBefore, rootBefore := rulesCalls.Load(), e.keys.root.decryptN.Load()
			res, err := e.signWrapped(req)
			wantRefusal(t, tc.name, err, tc.code, tc.reason, tc.field)
			if res != nil {
				t.Fatal("a refusal that carries a signature")
			}
			if n := rulesCalls.Load() - rulesBefore; n != int64(tc.stage) {
				t.Fatalf("the rules were asked %d times, want %d", n, tc.stage)
			}
			if n := e.keys.root.decryptN.Load() - rootBefore; n != int64(tc.stage) {
				t.Fatalf("the root was asked %d times, want %d", n, tc.stage)
			}
		})
	}
}

// A pair on a curve that is not the algorithm's is refused, though the kid names the key.
func TestSignWrappedRefusesACurveThatIsNotTheAlgorithms(t *testing.T) {
	e := startW(t, setup{})
	c := &keyv1alpha1.EncryptionContext{Domain: wDomain, Installation: wInstall, Scope: "s", Purpose: wsES256, Generation: wGen}
	blob, pub := e.keys.mintPair(c, "P-384")
	_, err := e.signWrapped(&sealv1alpha1.SignWrappedRequest{
		Purpose: wsES256, Scope: "s", Domain: wDomain, Installation: wInstall, Generation: wGen, Blob: blob, Kid: kidOf(t, pub), Algorithm: purpose.ES256, Content: []byte("x"),
	})
	wantRefusal(t, "a P-384 pair for ES256", err, connect.CodeFailedPrecondition, seal.ReasonAlgorithm, "algorithm")
}

// The root's answer to a refused or unavailable call is unavailable/root, and a failed open is not cached.
func TestSignWrappedRootUnavailable(t *testing.T) {
	e := startW(t, setup{})
	p := e.mint(t, wsES256, "s", wGen)
	e.keys.root.fail.Store(true)
	_, err := e.signWrapped(p.request("x"))
	wantRefusal(t, "the root is down", err, connect.CodeUnavailable, seal.ReasonRoot, "")
	e.keys.root.fail.Store(false)
	before := e.keys.root.decryptN.Load()
	if _, err := e.signWrapped(p.request("x")); err != nil {
		t.Fatalf("the root is back: %v", err)
	}
	if e.keys.root.decryptN.Load() != before+1 {
		t.Fatal("the failed open was kept")
	}
}

// The host's declaration of the key driver holds the root for decrypt only, and a key store that does not serve it is refused at the start.
func TestSignWrappedTheRootIsDeclaredAndServed(t *testing.T) {
	decl := seal.KeyPurposes("", wrappedPurposes())
	last := decl[len(decl)-1]
	if last.Name != "root" || last.Algorithm != purpose.ROOT || len(last.Operations) != 1 || last.Operations[0] != purpose.Decrypt {
		t.Fatalf("the last declaration is %+v", last)
	}
	if _, err := purpose.New(decl); err != nil {
		t.Fatal(err)
	}
	if got := seal.KeyPurposesRoot("", "my-root", wrappedPurposes()); got[len(got)-1].Name != "my-root" {
		t.Fatalf("%+v", got[len(got)-1])
	}
	for _, d := range seal.KeyPurposes("", conformance.Purposes()) {
		if d.Algorithm == purpose.ROOT {
			t.Fatal("a root is declared for a host that has no wrapped purpose")
		}
	}
	for name, tc := range map[string]struct {
		decl []purpose.Declaration
		want string
	}{
		"no root":                {without(decl, "root"), "does not serve"},
		"a root for encrypt":     {replace(decl, "root", purpose.Encrypt), "does not serve"},
		"a root of another kind": {replaceAlgorithm(decl, "root", purpose.ES384), "does not serve"},
	} {
		if err := tryNew(t, wrappedPurposes(), tc.decl, nil); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := tryNew(t, wrappedPurposes(), decl, nil); err != nil {
		t.Fatal(err)
	}
	// The root may be named by the host.
	named := wrappedPurposes()
	if err := tryNew(t, named, seal.KeyPurposesRoot("", "my-root", named), func(o *seal.Options) { o.RootPurpose = "my-root" }); err != nil {
		t.Fatal(err)
	}
}

func without(decl []purpose.Declaration, name string) []purpose.Declaration {
	var out []purpose.Declaration
	for _, d := range decl {
		if d.Name != name {
			out = append(out, d)
		}
	}
	return out
}

func replace(decl []purpose.Declaration, name string, op purpose.Operation) []purpose.Declaration {
	out := append([]purpose.Declaration(nil), decl...)
	for i := range out {
		if out[i].Name == name {
			out[i].Operations = []purpose.Operation{op}
		}
	}
	return out
}

func replaceAlgorithm(decl []purpose.Declaration, name, alg string) []purpose.Declaration {
	out := append([]purpose.Declaration(nil), decl...)
	for i := range out {
		if out[i].Name == name {
			out[i].Algorithm, out[i].Operations = alg, []purpose.Operation{purpose.Sign}
		}
	}
	return out
}

// tryNew starts a block over a fake key store that serves decl, and returns the error of seal.New.
func tryNew(t *testing.T, purposes []seal.Purpose, decl []purpose.Declaration, change func(*seal.Options)) error {
	t.Helper()
	khc, kstop := socket.InProcess(keyv1alpha1connect.NewKeyStoreServiceHandler(newFakeKeys(decl)))
	defer kstop()
	ihc, istop := socket.InProcess(storev1alpha1connect.NewItemServiceHandler(newFakeItems()))
	defer istop()
	o := seal.Options{
		Keys:         keyv1alpha1connect.NewKeyStoreServiceClient(khc, "http://key", call.ClientOptions()...),
		Items:        storev1alpha1connect.NewItemServiceClient(ihc, "http://store", call.ClientOptions()...),
		Purposes:     purposes,
		Rules:        seal.AllowAll(),
		Installation: wInstall,
	}
	if change != nil {
		change(&o)
	}
	b, err := seal.New(context.Background(), o)
	if err == nil {
		b.Close()
	}
	return err
}

// The declaration of a wrapped purpose is checked at the start: an anchor purpose refuses a wrapped-key source, a class is required,
// and nothing else of a wrapped purpose is allowed.
func TestSignWrappedDeclarationIsChecked(t *testing.T) {
	good := seal.Purpose{Name: "w", Use: seal.UseSignWrapped, Algorithm: purpose.ES256, Class: seal.ClassWorking}
	with := func(f func(*seal.Purpose)) []seal.Purpose {
		p := good
		f(&p)
		return []seal.Purpose{p}
	}
	decl := func(ps []seal.Purpose) []purpose.Declaration { return seal.KeyPurposes("", ps) }
	if err := tryNew(t, []seal.Purpose{good}, decl([]seal.Purpose{good}), nil); err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		ps   []seal.Purpose
		want string
	}{
		"an anchor purpose":     {with(func(p *seal.Purpose) { p.Class = seal.ClassAnchor }), "anchor"},
		"no class":              {with(func(p *seal.Purpose) { p.Class = "" }), "no default"},
		"a class of no kind":    {with(func(p *seal.Purpose) { p.Class = "other" }), "anchor or working"},
		"RS256":                 {with(func(p *seal.Purpose) { p.Algorithm = purpose.RS256 }), "ES384 or ES256"},
		"no algorithm":          {with(func(p *seal.Purpose) { p.Algorithm = "" }), "ES384 or ES256"},
		"a slot":                {with(func(p *seal.Purpose) { p.Slot = "9a" }), "nothing else"},
		"a code":                {with(func(p *seal.Purpose) { p.Code = 3 }), "nothing else"},
		"a class on a mac":      {[]seal.Purpose{{Name: "m", Use: seal.UseMac, Class: seal.ClassWorking}}, "no code, algorithm, slot or class"},
		"a class on a seal":     {[]seal.Purpose{{Name: "s", Use: seal.UseSeal, Code: 1, Class: seal.ClassWorking}}, "a code and nothing else"},
		"a bad class on a sign": {[]seal.Purpose{{Name: "k", Use: seal.UseSign, Algorithm: purpose.ES256, Class: "other"}}, "anchor or working"},
		"the name of the root":  {with(func(p *seal.Purpose) { p.Name = "root" }), "the root purpose"},
	} {
		err := tryNew(t, tc.ps, decl(tc.ps), nil)
		if err == nil || !strings.Contains(err.Error(), "the options") || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want %q", name, err, tc.want)
		}
	}
	if err := tryNew(t, []seal.Purpose{good}, decl([]seal.Purpose{good}), func(o *seal.Options) { o.WrappedKeyTTL = 2 * time.Hour }); err == nil || !strings.Contains(err.Error(), "WrappedKeyTTL") {
		t.Errorf("a long time to live: %v", err)
	}
	// An anchor purpose that signs by the key store is fine, and says its class.
	anchor := []seal.Purpose{{Name: "a", Use: seal.UseSign, Algorithm: purpose.ES384, Class: seal.ClassAnchor}}
	if err := tryNew(t, anchor, decl(anchor), nil); err != nil {
		t.Fatal(err)
	}
}

// The block declares its wrapped purposes and their class, and the other calls do not take them.
func TestSignWrappedPurposesInCapabilitiesAndOtherCalls(t *testing.T) {
	e := startW(t, setup{})
	caps, err := e.client.Capabilities(context.Background(), connect.NewRequest(&sealv1alpha1.CapabilitiesRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	found := 0
	for _, p := range caps.Msg.GetPurposes() {
		if p.GetName() == wsES256 || p.GetName() == wsES384 {
			found++
			if p.GetUse() != sealv1alpha1.Use_USE_SIGN_WRAPPED || p.GetClass() != seal.ClassWorking || (p.GetName() == wsES256) != (p.GetAlgorithm() == purpose.ES256) {
				t.Fatalf("%v", p)
			}
		}
	}
	if found != 2 {
		t.Fatalf("%d wrapped purposes in the capabilities", found)
	}
	_, err = e.client.Sign(context.Background(), connect.NewRequest(&sealv1alpha1.SignRequest{Purpose: wsES256, Content: []byte("x")}))
	wantRefusal(t, "Sign of a wrapped purpose", err, connect.CodeInvalidArgument, seal.ReasonPurpose, "purpose")
	_, err = e.client.PublicKey(context.Background(), connect.NewRequest(&sealv1alpha1.PublicKeyRequest{Purpose: wsES256}))
	wantRefusal(t, "PublicKey of a wrapped purpose", err, connect.CodeInvalidArgument, seal.ReasonPurpose, "purpose")
	// The key store never sees a wrapped purpose: nothing of it is made there.
	for _, d := range seal.KeyPurposes("", wrappedPurposes()) {
		if d.Name == wsES256 || d.Name == wsES384 {
			t.Fatalf("%s is declared to the key driver", d.Name)
		}
	}
}

// One opened pair is for one whole context and one blob. A call that changes any field of the context, or the blob, never meets the
// pair that another call opened: it goes to the root, which refuses it, and the cached pair is still there for its own.
func TestSignWrappedTheCacheIsPerContextAndBlob(t *testing.T) {
	e := startW(t, setup{})
	p := e.mint(t, wsES256, "tenant-1", wGen)
	if _, err := e.signWrapped(p.request("x")); err != nil {
		t.Fatal(err)
	}
	if n := e.keys.root.decryptN.Load(); n != 1 {
		t.Fatalf("%d", n)
	}
	changes := map[string]func(*sealv1alpha1.SignWrappedRequest){
		"generation": func(r *sealv1alpha1.SignWrappedRequest) { r.Generation = wGen - 1 },
		"scope":      func(r *sealv1alpha1.SignWrappedRequest) { r.Scope = "tenant-2" },
		"domain":     func(r *sealv1alpha1.SignWrappedRequest) { r.Domain = "other" },
		"purpose":    func(r *sealv1alpha1.SignWrappedRequest) { r.Purpose, r.Algorithm = wsES384, purpose.ES384 },
	}
	n := e.keys.root.decryptN.Load()
	for name, change := range changes {
		req := p.request("x")
		change(req)
		_, err := e.signWrapped(req)
		wantRefusal(t, name, err, connect.CodeInvalidArgument, seal.ReasonBlob, "blob")
		n++
		if got := e.keys.root.decryptN.Load(); got != n {
			t.Fatalf("%s: %d root calls, want %d: the call met a cached pair", name, got, n)
		}
	}
	// A refused call leaves nothing in the cache: the same refusal asks the root again.
	req := p.request("x")
	req.Generation = wGen - 1
	if _, err := e.signWrapped(req); err == nil {
		t.Fatal("a pair of another generation signed")
	}
	if got := e.keys.root.decryptN.Load(); got != n+1 {
		t.Fatal("a refused open was cached")
	}
	// The pair of the context is still cached.
	before := e.keys.root.decryptN.Load()
	if _, err := e.signWrapped(p.request("x")); err != nil {
		t.Fatal(err)
	}
	if e.keys.root.decryptN.Load() != before {
		t.Fatal("the cached pair was opened again")
	}
	// Another pair of the same context, another blob: its own entry, signed with its own key, and the first kid does not name it.
	q := e.mint(t, wsES256, "tenant-1", wGen)
	res, err := e.signWrapped(q.request("y"))
	if err != nil {
		t.Fatal(err)
	}
	verify(t, q.pub, purpose.ES256, "y", res)
	if e.keys.root.decryptN.Load() != before+1 {
		t.Fatal("a second blob met the first one's pair")
	}
	req = q.request("y")
	req.Kid = p.kid
	_, err = e.signWrapped(req)
	wantRefusal(t, "the first kid on the second blob", err, connect.CodeFailedPrecondition, seal.ReasonKey, "kid")
	// And the cached pair still checks the kid at every call: the first blob with the second kid.
	req = p.request("x")
	req.Kid = q.kid
	_, err = e.signWrapped(req)
	wantRefusal(t, "the second kid on the first blob", err, connect.CodeFailedPrecondition, seal.ReasonKey, "kid")
}

// An opened pair stays for the time to live and not longer, and Forget, Erase of its scope and Close end it at once.
func TestSignWrappedTheCacheEnds(t *testing.T) {
	var now atomic.Int64
	clock := func() time.Time { return wClock.Add(time.Duration(now.Load())) }
	e := startW(t, setup{wrappedTTL: time.Minute, now: clock})
	p := e.mint(t, wsES256, "tenant-1", wGen)
	sign := func() {
		t.Helper()
		if _, err := e.signWrapped(p.request("x")); err != nil {
			t.Fatal(err)
		}
	}
	opens := func() int64 { return e.keys.root.decryptN.Load() }

	sign()
	now.Store(int64(59 * time.Second))
	sign()
	if opens() != 1 {
		t.Fatalf("%d opens inside the time to live", opens())
	}
	now.Store(int64(61 * time.Second))
	sign()
	if opens() != 2 {
		t.Fatalf("%d opens after the time to live", opens())
	}
	e.block.Forget()
	sign()
	if opens() != 3 {
		t.Fatalf("%d opens after Forget", opens())
	}
	// Erase of another scope leaves it; Erase of its scope ends it.
	if _, err := e.client.Erase(context.Background(), connect.NewRequest(&sealv1alpha1.EraseRequest{Scope: "tenant-2"})); err != nil {
		t.Fatal(err)
	}
	sign()
	if opens() != 3 {
		t.Fatalf("%d opens after an Erase of another scope", opens())
	}
	if _, err := e.client.Erase(context.Background(), connect.NewRequest(&sealv1alpha1.EraseRequest{Scope: "tenant-1"})); err != nil {
		t.Fatal(err)
	}
	sign()
	if opens() != 4 {
		t.Fatalf("%d opens after an Erase of its scope", opens())
	}
	// After Close, no pair is kept: each call opens it, and still signs.
	e.block.Close()
	sign()
	sign()
	if opens() != 6 {
		t.Fatalf("%d opens after Close, want 6", opens())
	}
}

// Callers that need one cold pair at the same time wait for one open.
func TestSignWrappedSharesOneOpen(t *testing.T) {
	e := startW(t, setup{})
	p := e.mint(t, wsES384, "tenant-1", wGen)
	e.keys.root.delay.Store(int64(150 * time.Millisecond))
	var wg sync.WaitGroup
	errs := make(chan error, 16)
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res, err := e.signWrapped(p.request("x"))
			if err == nil && !ecdsa.VerifyASN1(p.pub, digest384("x"), res.GetSignatureDer()) {
				err = errors.New("the signature does not verify")
			}
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	if n := e.keys.root.decryptN.Load(); n != 1 {
		t.Fatalf("%d root calls for 16 concurrent signatures, want 1", n)
	}
}

func digest384(s string) []byte {
	d := sha512.Sum384([]byte(s))
	return d[:]
}

// The host observes the opening of a pair, once for its misses, and the refusals of the call with their reasons.
func TestSignWrappedFacts(t *testing.T) {
	var mu sync.Mutex
	var events []seal.Event
	e := startW(t, setup{observe: func(_ context.Context, ev seal.Event) {
		mu.Lock()
		events = append(events, ev)
		mu.Unlock()
	}})
	p := e.mint(t, wsES256, "tenant-1", wGen)
	for range 2 {
		if _, err := e.signWrapped(p.request("x")); err != nil {
			t.Fatal(err)
		}
	}
	req := p.request("x")
	req.Kid = strings.Repeat("A", 43)
	_, _ = e.signWrapped(req)
	mu.Lock()
	defer mu.Unlock()
	var opened, refused int
	for _, ev := range events {
		switch {
		case ev.Action == seal.EventOpenPair:
			opened++
			if ev.Purpose != wsES256 || ev.Scope != "tenant-1" || ev.PairGeneration != wGen {
				t.Fatalf("%+v", ev)
			}
		case ev.Action == seal.EventRefuse && ev.Op == seal.OpSignWrapped && ev.Reason == seal.ReasonKey:
			refused++
		}
	}
	if opened != 1 || refused != 1 {
		t.Fatalf("%d opens and %d refusals in %+v", opened, refused, events)
	}
}
