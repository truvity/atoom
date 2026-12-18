package token_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	"github.com/truvity/atoom/blocks/seal"
	sealv1alpha1 "github.com/truvity/atoom/blocks/seal/gen/atoom/seal/v1alpha1"
	"github.com/truvity/atoom/blocks/seal/gen/atoom/seal/v1alpha1/sealv1alpha1connect"
	"github.com/truvity/atoom/blocks/token"
	tokenv1alpha1 "github.com/truvity/atoom/blocks/token/gen/atoom/token/v1alpha1"
	"github.com/truvity/atoom/blocks/token/gen/atoom/token/v1alpha1/tokenv1alpha1connect"
	"github.com/truvity/atoom/blocks/token/internal/tokentest"
	"github.com/truvity/atoom/common/call"
	"github.com/truvity/atoom/common/refusal"
	keyv1alpha1 "github.com/truvity/atoom/key/gen/atoom/key/v1alpha1"
	"github.com/truvity/atoom/key/gen/atoom/key/v1alpha1/keyv1alpha1connect"
	"github.com/truvity/atoom/key/purpose"
	"github.com/truvity/atoom/socket"
	"github.com/truvity/atoom/store/gen/atoom/store/v1alpha1/storev1alpha1connect"
)

const (
	wrappedName  = "client-assertion"
	wrappedRoot  = "token-root"
	wrappedScope = "scope-1"
	wrappedInst  = "inst-1"
	ringItem     = "token-ring/" + wrappedName
)

// wrappedPurpose is a working purpose with a wrapped-pair ring: ES256, the thumbprint kid, a daily generation (the default), a lead of
// 10 minutes (so the minter makes a generation 20 minutes ahead) and an overlap of 2.
func wrappedPurpose() token.Purpose {
	return token.Purpose{Name: wrappedName, Class: token.ClassWorking, Algorithm: purpose.ES256, Types: []string{"JWT"}, Kid: token.KidThumbprint, Ring: &token.Ring{
		Lead: 10 * time.Minute, Retain: 20 * time.Minute, CacheMaxAge: 5 * time.Minute, TokenLifetime: 15 * time.Minute, Overlap: 2 * time.Minute,
		Wrapped: &token.Wrapped{Root: wrappedRoot, Scope: wrappedScope},
	}}
}

func rootClient(t *testing.T, r *tokentest.Root) keyv1alpha1connect.KeyStoreServiceClient {
	t.Helper()
	hc, stop := socket.InProcess(keyv1alpha1connect.NewKeyStoreServiceHandler(r))
	t.Cleanup(stop)
	return keyv1alpha1connect.NewKeyStoreServiceClient(hc, "http://root", call.ClientOptions()...)
}

func itemsClient(t *testing.T, items *tokentest.Items) storev1alpha1connect.ItemServiceClient {
	t.Helper()
	hc, stop := socket.InProcess(storev1alpha1connect.NewItemServiceHandler(items))
	t.Cleanup(stop)
	return storev1alpha1connect.NewItemServiceClient(hc, "http://items", call.ClientOptions()...)
}

// wrappedEnv is a minter and a server over one root key, one store and one clock. The minter holds the root's encrypt right; the server
// holds no root: it signs through a seal block that holds the decrypt right.
type wrappedEnv struct {
	t         *testing.T
	clock     *clock
	items     *tokentest.Items
	mintRoot  *tokentest.Root // the minter's process: encrypt, no decrypt
	serveRoot *tokentest.Root // the seal host's process: decrypt, no encrypt
	minter    tokenv1alpha1connect.TokenServiceClient
	server    tokenv1alpha1connect.TokenServiceClient
	purpose   token.Purpose
	events    []token.Event
	sealRules seal.Rules // the seal hosts of the servers' rules; seal.AllowAll when nil
}

// sealHost starts a seal block over a key port that serves the root, for the purposes the server declares: what a host that signs wrapped
// pairs for the token block runs (token.SealPurposes, and the root that token.SealRoot names).
func (e *wrappedEnv) sealHost(root *tokentest.Root, purposes []token.Purpose) (sealv1alpha1connect.SealServiceClient, error) {
	e.t.Helper()
	return e.sealHostAt(root, purposes, e.clock.now)
}

// sealHostAt is sealHost with a clock of its own: the seal block of a process whose clock is not the environment's.
func (e *wrappedEnv) sealHostAt(root *tokentest.Root, purposes []token.Purpose, now func() time.Time) (sealv1alpha1connect.SealServiceClient, error) {
	e.t.Helper()
	sps, err := token.SealPurposes(purposes)
	if err != nil {
		e.t.Fatal(err)
	}
	name, err := token.SealRoot(purposes)
	if err != nil {
		e.t.Fatal(err)
	}
	// The key port serves what the root declares for the purpose, so that a root with the wrong operations reaches the seal block as it is.
	var decl []purpose.Declaration
	for _, d := range seal.KeyPurposesRoot("", name, sps) {
		if d.Name != name {
			decl = append(decl, d)
		}
	}
	keys := tokentest.NewKeys(append(decl, root.Decl...))
	keys.Root = root
	kc := socketKeys(e.t, keys)
	shc, sstop := socket.InProcess(storev1alpha1connect.NewItemServiceHandler(tokentest.NoStore{}))
	e.t.Cleanup(sstop)
	rules := e.sealRules
	if rules == nil {
		rules = seal.AllowAll()
	}
	sb, err := seal.New(context.Background(), seal.Options{
		Keys: kc, Items: storev1alpha1connect.NewItemServiceClient(shc, "http://store", call.ClientOptions()...), Purposes: sps, Rules: rules,
		Installation: wrappedInst, RootPurpose: name, Now: now, WrappedKeyTTL: time.Hour,
	})
	if err != nil {
		return nil, err
	}
	e.t.Cleanup(sb.Close)
	hc, stop := socket.InProcess(sb.Handler())
	e.t.Cleanup(stop)
	return sealv1alpha1connect.NewSealServiceClient(hc, "http://seal", call.ClientOptions()...), nil
}

func socketKeys(t *testing.T, k *tokentest.Keys) keyv1alpha1connect.KeyStoreServiceClient {
	t.Helper()
	hc, stop := socket.InProcess(keyv1alpha1connect.NewKeyStoreServiceHandler(k))
	t.Cleanup(stop)
	return keyv1alpha1connect.NewKeyStoreServiceClient(hc, "http://key", call.ClientOptions()...)
}

// block starts another block of this environment, as another process of the host would. A minter is given the root (its key port) and a
// server is given a seal block over the root, built for the purposes the options hold when mutate has run, unless mutate set one.
func (e *wrappedEnv) block(role token.Role, root *tokentest.Root, mutate func(*token.Options)) (tokenv1alpha1connect.TokenServiceClient, error) {
	e.t.Helper()
	o := token.Options{
		Role: role, Installation: wrappedInst, Purposes: []token.Purpose{e.purpose}, Rules: token.AllowAll(),
		Items: itemsClient(e.t, e.items), Clock: e.clock.now, Observe: func(_ context.Context, ev token.Event) { e.events = append(e.events, ev) },
	}
	if role == token.RoleMinter {
		o.Keys = rootClient(e.t, root)
	}
	if mutate != nil {
		mutate(&o)
	}
	if role == token.RoleServer && o.Seal == nil {
		var err error
		if o.Seal, err = e.sealHost(root, o.Purposes); err != nil {
			return nil, err
		}
	}
	b, err := token.New(context.Background(), o)
	if err != nil {
		return nil, err
	}
	hc, stop := socket.InProcess(b.Handler())
	e.t.Cleanup(stop)
	return tokenv1alpha1connect.NewTokenServiceClient(hc, "http://token", call.ClientOptions()...), nil
}

// newWrapped starts the minter first (it makes the first generation at its start) and then the server.
func newWrapped(t *testing.T, mutate func(*token.Purpose)) *wrappedEnv {
	t.Helper()
	return newWrappedRules(t, mutate, nil)
}

// newWrappedRules is newWrapped with the rules of the servers' seal hosts.
func newWrappedRules(t *testing.T, mutate func(*token.Purpose), sealRules seal.Rules) *wrappedEnv {
	t.Helper()
	e := &wrappedEnv{t: t, clock: newClock(), items: tokentest.NewItems(), purpose: wrappedPurpose(), sealRules: sealRules}
	if mutate != nil {
		mutate(&e.purpose)
	}
	e.mintRoot = tokentest.NewRoot(tokentest.RootPurpose(wrappedRoot, purpose.Encrypt))
	e.serveRoot = e.mintRoot.Sibling(tokentest.RootPurpose(wrappedRoot, purpose.Decrypt))
	var err error
	if e.minter, err = e.block(token.RoleMinter, e.mintRoot, nil); err != nil {
		t.Fatal(err)
	}
	if e.server, err = e.block(token.RoleServer, e.serveRoot, nil); err != nil {
		t.Fatal(err)
	}
	return e
}

func (e *wrappedEnv) sign(c tokenv1alpha1connect.TokenServiceClient) (*tokenv1alpha1.SignResponse, error) {
	res, err := c.Sign(context.Background(), connect.NewRequest(&tokenv1alpha1.SignRequest{Purpose: wrappedName, Typ: "JWT", ClaimsJson: []byte(`{"sub":"s"}`)}))
	if err != nil {
		return nil, err
	}
	return res.Msg, nil
}

func (e *wrappedEnv) mustSign() *tokenv1alpha1.SignResponse {
	e.t.Helper()
	res, err := e.sign(e.server)
	if err != nil {
		e.t.Fatal(err)
	}
	return res
}

// reconcile runs the minter's loop once.
func (e *wrappedEnv) reconcile(c tokenv1alpha1connect.TokenServiceClient) *tokenv1alpha1.PurposeRing {
	e.t.Helper()
	res, err := c.Reconcile(context.Background(), connect.NewRequest(&tokenv1alpha1.ReconcileRequest{}))
	if err != nil {
		e.t.Fatal(err)
	}
	return res.Msg.GetRings()[0]
}

// states is the ring as "g<n>:state" in order, n counted from the first generation the test saw.
func (e *wrappedEnv) states(base uint64) string {
	e.t.Helper()
	res, err := e.server.Ring(context.Background(), connect.NewRequest(&tokenv1alpha1.RingRequest{}))
	if err != nil {
		e.t.Fatal(err)
	}
	var out []string
	for _, k := range res.Msg.GetRings()[0].GetKeys() {
		out = append(out, fmt.Sprintf("g%d:%s", k.GetGeneration()-base, strings.TrimPrefix(strings.ToLower(k.GetState().String()), "key_state_")))
	}
	return strings.Join(out, " ")
}

// ring is the item as the block keeps it: the blobs are in it, which the Ring call hides.
func (e *wrappedEnv) ring() *tokenv1alpha1.RingState {
	e.t.Helper()
	st := &tokenv1alpha1.RingState{}
	if err := proto.Unmarshal(e.items.Value(ringItem), st); err != nil {
		e.t.Fatal(err)
	}
	return st
}

func (e *wrappedEnv) generation() uint64 {
	return uint64(e.clock.now().UnixMilli() / (24 * time.Hour).Milliseconds()) //nolint:gosec // a time after the epoch
}

// jwks is the key set of the server, parsed by the test.
func (e *wrappedEnv) jwks() []map[string]string {
	e.t.Helper()
	res, err := e.server.KeySet(context.Background(), connect.NewRequest(&tokenv1alpha1.KeySetRequest{}))
	if err != nil {
		e.t.Fatal(err)
	}
	var doc struct {
		Keys []map[string]string `json:"keys"`
	}
	if err := json.Unmarshal(res.Msg.GetJwksJson(), &doc); err != nil {
		e.t.Fatal(err)
	}
	return doc.Keys
}

// verifyWithJWK checks a compact ES256 JWS against a JWK with the standard library only: nothing of the block is trusted.
func verifyWithJWK(t *testing.T, tok string, k map[string]string) bool {
	t.Helper()
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		t.Fatalf("not a compact JWS: %q", tok)
	}
	dec := func(s string) []byte {
		b, err := base64.RawURLEncoding.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append(append([]byte{4}, dec(k["x"])...), dec(k["y"])...))
	if err != nil {
		t.Fatal(err)
	}
	sig := dec(parts[2])
	if len(sig) != 64 {
		return false
	}
	d := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	return ecdsa.Verify(pub, d[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:]))
}

// thumbprint is the RFC 7638 thumbprint of an EC JWK, computed by the test.
func thumbprint(k map[string]string) string {
	d := sha256.Sum256([]byte(fmt.Sprintf(`{"crv":%q,"kty":%q,"x":%q,"y":%q}`, k["crv"], k["kty"], k["x"], k["y"])))
	return base64.RawURLEncoding.EncodeToString(d[:])
}

func TestAWrappedRingMintsOpensAndSignsInMemory(t *testing.T) {
	e := newWrapped(t, nil)
	base := e.generation()
	if got := e.states(base); got != "g0:active" {
		t.Fatalf("the ring after the minter's start is %q, want its first generation active (the shortcut)", got)
	}
	if e.mintRoot.Generates.Load() != 1 || e.mintRoot.Decrypts.Load() != 0 || e.serveRoot.Generates.Load() != 0 || e.serveRoot.Encrypts.Load() != 0 {
		t.Fatal("the minter made one pair and opened none, and the server made nothing")
	}

	first := e.mustSign()
	for range 10 {
		if res := e.mustSign(); res.GetKid() != first.GetKid() {
			t.Fatal("the kid changed inside one generation")
		}
	}
	if n := e.serveRoot.Decrypts.Load(); n != 1 {
		t.Fatalf("%d Decrypt calls for 11 signatures, want one: the opened pair is kept in memory", n)
	}

	// The key set: one key, its kid the RFC 7638 thumbprint that the test computes itself, and the token verifies under it with the
	// standard library only.
	keys := e.jwks()
	if len(keys) != 1 || keys[0]["kid"] != first.GetKid() || thumbprint(keys[0]) != first.GetKid() || keys[0]["alg"] != "ES256" || keys[0]["use"] != "sig" || keys[0]["kty"] != "EC" {
		t.Fatalf("the key set: %v", keys)
	}
	if !verifyWithJWK(t, first.GetToken(), keys[0]) {
		t.Fatal("the token does not verify under the published key")
	}
	if _, err := e.server.Verify(context.Background(), connect.NewRequest(&tokenv1alpha1.VerifyRequest{Token: first.GetToken()})); err != nil {
		t.Fatal(err)
	}
	// The token carries the thumbprint kid and no key_id of a driver.
	if first.GetKeyId() != "" {
		t.Fatalf("key_id %q: a wrapped pair has none", first.GetKeyId())
	}

	// The wrapped blob is in the ring's item, with the public key, the generation and the start of the generation.
	st := e.ring()
	k := st.GetKeys()[0]
	if len(st.GetKeys()) != 1 || len(k.GetWrappedBlob()) == 0 || k.GetGeneration() != base || k.GetSource() != tokenv1alpha1.KeySource_KEY_SOURCE_WRAPPED_PAIR {
		t.Fatalf("the ring item: %v", st)
	}
	// Its generation started at midnight of the day it holds.
	if nb := time.UnixMilli(k.GetNotBeforeUnixMs()).UTC(); !nb.Equal(nb.Truncate(24*time.Hour)) || nb.After(e.clock.now()) || e.clock.now().Sub(nb) >= 24*time.Hour {
		t.Fatalf("the generation starts at %v", nb)
	}
	// The Ring call shows no blob.
	res, err := e.server.Ring(context.Background(), connect.NewRequest(&tokenv1alpha1.RingRequest{}))
	if err != nil || len(res.Msg.GetRings()[0].GetKeys()[0].GetWrappedBlob()) != 0 || res.Msg.GetRings()[0].GetSigningKid() != first.GetKid() {
		t.Fatalf("the Ring call: %v %v", res, err)
	}

	// The encryption context of the pair: the five fields of record 0048.
	c := <-e.mintRoot.Contexts
	if c.GetDomain() != token.RootDomain || c.GetInstallation() != wrappedInst || c.GetScope() != wrappedScope || c.GetPurpose() != wrappedName || c.GetGeneration() != base {
		t.Fatalf("the context of the mint: %v", c)
	}
	c = <-e.serveRoot.Contexts
	if c.GetDomain() != token.RootDomain || c.GetInstallation() != wrappedInst || c.GetScope() != wrappedScope || c.GetPurpose() != wrappedName || c.GetGeneration() != base {
		t.Fatalf("the context of the Decrypt: %v", c)
	}

	// What the host's Capabilities shows.
	caps, err := e.server.Capabilities(context.Background(), connect.NewRequest(&tokenv1alpha1.CapabilitiesRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	p := caps.Msg.GetPurposes()[0]
	w := p.GetRing().GetWrapped()
	if p.GetClass() != tokenv1alpha1.Class_CLASS_WORKING || p.GetKid() != tokenv1alpha1.Kid_KID_THUMBPRINT || p.GetRing().GetSource() != tokenv1alpha1.KeySource_KEY_SOURCE_WRAPPED_PAIR ||
		w.GetRoot() != wrappedRoot || w.GetScope() != wrappedScope || w.GetIntervalSeconds() != 86400 || w.GetMintAheadSeconds() != 1200 || w.GetRole() != "server" || len(p.GetRing().GetSlots()) != 0 {
		t.Fatalf("the capabilities: %v", p)
	}
}

func TestTheRingMintsTheNextGenerationAheadAndRotatesAtItsStart(t *testing.T) {
	e := newWrapped(t, nil)
	base := e.generation()
	a := e.mustSign()

	// Noon: nothing is made ahead yet.
	e.reconcile(e.minter)
	if got := e.states(base); got != "g0:active" || e.mintRoot.Generates.Load() != 1 {
		t.Fatalf("at noon the ring is %q after %d pairs", got, e.mintRoot.Generates.Load())
	}

	// 23:39:59: the minter's time (20 minutes before the next generation) has not come.
	e.clock.add(11*time.Hour + 39*time.Minute + 59*time.Second)
	e.reconcile(e.minter)
	if e.mintRoot.Generates.Load() != 1 {
		t.Fatal("the minter made a pair before its published time")
	}
	// 23:40: it makes the next one. The new key is published at once and does not sign.
	e.clock.add(time.Second)
	e.reconcile(e.minter)
	if got := e.states(base); got != "g0:active g1:pre_published" || e.mintRoot.Generates.Load() != 2 {
		t.Fatalf("at 23:40 the ring is %q after %d pairs", got, e.mintRoot.Generates.Load())
	}
	keys := e.jwks()
	if len(keys) != 2 || keys[0]["kid"] != a.GetKid() {
		t.Fatalf("the key set holds %d keys: the next generation is published before it signs, after the key that signs", len(keys))
	}
	next := keys[1]["kid"]
	// Several minter runs make no second pair for the same generation.
	e.reconcile(e.minter)
	if e.mintRoot.Generates.Load() != 2 {
		t.Fatal("a second pair for one generation")
	}
	// 23:59:59: still the old generation, and the published lead (10 minutes) is long over.
	e.clock.add(19*time.Minute + 59*time.Second)
	if res := e.mustSign(); res.GetKid() != a.GetKid() {
		t.Fatal("the new generation signed before its start")
	}

	// Midnight: the new generation signs. The old key is still active for the overlap (2 minutes) and still verifies.
	e.clock.add(time.Second)
	b := e.mustSign()
	if b.GetKid() != next || b.GetKid() == a.GetKid() {
		t.Fatalf("at midnight the kid is %q, want the new generation's %q", b.GetKid(), next)
	}
	if got := e.states(base); got != "g0:active g1:active" {
		t.Fatalf("at midnight the ring is %q", got)
	}
	for _, tok := range []string{a.GetToken(), b.GetToken()} {
		if _, err := e.server.Verify(context.Background(), connect.NewRequest(&tokenv1alpha1.VerifyRequest{Token: tok})); err != nil {
			t.Fatal(err)
		}
	}
	// The old generation never signs again, even while it is active.
	for range 3 {
		if e.mustSign().GetKid() != next {
			t.Fatal("the old generation signed after its end")
		}
	}

	// After the overlap the old key retires: it leaves the signing and keeps verifying; its blob leaves the item.
	e.clock.add(2 * time.Minute)
	if got := e.states(base); got != "g0:active g1:active" {
		t.Fatalf("the states are applied by a call that reads the ring: %q", got)
	}
	e.reconcile(e.server)
	if got := e.states(base); got != "g0:retiring g1:active" {
		t.Fatalf("after the overlap the ring is %q", got)
	}
	st := e.ring()
	if len(st.GetKeys()[0].GetWrappedBlob()) != 0 || len(st.GetKeys()[1].GetWrappedBlob()) == 0 {
		t.Fatal("a retiring pair keeps its blob, or the active pair lost it")
	}
	if _, err := e.server.Verify(context.Background(), connect.NewRequest(&tokenv1alpha1.VerifyRequest{Token: a.GetToken()})); err != nil {
		t.Fatalf("a token of the retiring key: %v", err)
	}
	if keys := e.jwks(); len(keys) != 2 {
		t.Fatalf("the retiring key leaves the key set early: %d keys", len(keys))
	}

	// After the retention it is dropped: a tombstone, no key, and its tokens no longer verify.
	e.clock.add(20 * time.Minute)
	e.reconcile(e.server)
	if got := e.states(base); got != "g0:dropped g1:active" {
		t.Fatalf("after the retention the ring is %q", got)
	}
	if len(e.ring().GetKeys()[0].GetSpkiDer()) != 0 {
		t.Fatal("a dropped pair keeps its public key")
	}
	_, err := e.server.Verify(context.Background(), connect.NewRequest(&tokenv1alpha1.VerifyRequest{Token: a.GetToken()}))
	wantRefusal(t, err, connect.CodePermissionDenied, token.ReasonToken)
	if keys := e.jwks(); len(keys) != 1 || keys[0]["kid"] != next {
		t.Fatalf("the key set after the drop: %v", keys)
	}
	// The rotation never restarted anything. The seal block opened the first generation's pair at noon and again at 23:59:59 (it keeps an
	// opened pair for an hour at most, the TTL of this test's seal host), and the second generation's once: three Decrypt calls, none by
	// the token block, which holds no root.
	if n := e.serveRoot.Decrypts.Load(); n != 3 {
		t.Fatalf("%d Decrypt calls, want 3", n)
	}
}

func TestAServerWithNoMinterSignsNothingPastItsGeneration(t *testing.T) {
	e := newWrapped(t, nil)
	e.mustSign()
	// Past midnight, with no run of the minter between: the pair's generation is over, and the token block signs with nothing.
	e.clock.add(12 * time.Hour)
	_, err := e.sign(e.server)
	wantRefusal(t, err, connect.CodeUnavailable, token.ReasonNotActive)
	if e.serveRoot.Generates.Load() != 0 || e.serveRoot.Encrypts.Load() != 0 {
		t.Fatal("the server made a key")
	}
	// The minter's next run makes the current generation, and it signs at once (no pair could sign: the shortcut).
	e.reconcile(e.minter)
	base := e.generation() - 1
	got := e.states(base)
	if !strings.HasSuffix(got, "g1:active") {
		t.Fatalf("the ring is %q", got)
	}
	e.mustSign()
}

// Two servers share one ring item, and one's clock is ahead of the other's by less than token.SealOverlap. At the turn of the generation
// the server that is ahead activates the next pair, and with an Overlap of 0 it would retire the earlier one at once. The server that is
// behind keeps signing with the earlier generation until its own clock reaches the start of the next one, and never hands its seal block
// a generation that has not started there; the earlier pair retires once its seal window has ended on the clock of the node that moves it.
func TestAServerWhoseClockIsBehindSignsWithTheGenerationThatHoldsOnItsClock(t *testing.T) {
	e := newWrapped(t, func(p *token.Purpose) { p.Ring.Overlap = 0 })
	const skew = 2 * time.Second
	ahead := func() time.Time { return e.clock.now().Add(skew) }
	host, err := e.sealHostAt(e.serveRoot, []token.Purpose{e.purpose}, ahead)
	if err != nil {
		t.Fatal(err)
	}
	early, err := e.block(token.RoleServer, e.serveRoot, func(o *token.Options) { o.Clock, o.Seal = ahead, host })
	if err != nil {
		t.Fatal(err)
	}
	base := e.generation()
	first := e.mustSign()
	if res := mustSignAs(t, early); res.GetKid() != first.GetKid() {
		t.Fatal("the two servers sign with two pairs inside one generation")
	}

	// 23:40: the minter makes the next generation.
	e.clock.add(11*time.Hour + 40*time.Minute)
	e.reconcile(e.minter)
	// The server that is ahead reaches midnight: it activates the next pair and signs with it.
	e.clock.add(20*time.Minute - skew)
	next := mustSignAs(t, early)
	if next.GetKid() == first.GetKid() {
		t.Fatal("the server that is ahead did not move to the next generation at its midnight")
	}
	// The server that is behind is at 23:59:58: it signs, with the earlier generation, whose window its seal block holds.
	res, err := e.sign(e.server)
	if err != nil {
		t.Fatalf("the server that is behind, %v before its midnight: %v", skew, err)
	}
	if res.GetKid() != first.GetKid() {
		t.Fatal("the server that is behind signed with a generation that has not started on its clock")
	}
	// At its own midnight it moves to the next generation.
	e.clock.add(skew)
	if res := e.mustSign(); res.GetKid() != next.GetKid() {
		t.Fatal("the server that is behind did not move to the next generation at its midnight")
	}
	if got := e.states(base); got != "g0:active g1:active" {
		t.Fatalf("at midnight the ring is %q, want the earlier generation still active for the seal overlap", got)
	}
	// Once the earlier generation's seal window has ended, it retires.
	e.clock.add(token.SealOverlap)
	e.reconcile(e.server)
	if got := e.states(base); got != "g0:retiring g1:active" {
		t.Fatalf("after the seal overlap the ring is %q", got)
	}
}

// A server over --seal-socket picks the next pair at its own start of the generation, and a seal host whose clock is behind refuses that
// generation (failed_precondition, reason generation) until its own clock reaches the start. Inside token.SealOverlap of the start the
// server signs with the earlier pair instead, which is still active and inside its seal window; once the seal host's clock reaches the
// start, the next pair signs.
func TestAServerWhoseSealHostIsBehindSignsWithTheEarlierPairAtTheTurn(t *testing.T) {
	e := newWrapped(t, func(p *token.Purpose) { p.Ring.Overlap = 0 })
	const skew = 2 * time.Second
	behind := func() time.Time { return e.clock.now().Add(-skew) }
	host, err := e.sealHostAt(e.serveRoot, []token.Purpose{e.purpose}, behind)
	if err != nil {
		t.Fatal(err)
	}
	late, err := e.block(token.RoleServer, e.serveRoot, func(o *token.Options) { o.Seal = host })
	if err != nil {
		t.Fatal(err)
	}
	first := mustSignAs(t, late)
	normal := e.lastSignFact()
	if normal.Kid != first.GetKid() || normal.Reason != "" || normal.RefusedGeneration != 0 {
		t.Fatalf("a sign inside the seal host's window made the fact %+v, want no fallback", normal)
	}

	// 23:40: the minter makes the next generation. Midnight on the server's clock, 23:59:58 on its seal host's.
	e.clock.add(11*time.Hour + 40*time.Minute)
	e.reconcile(e.minter)
	e.clock.add(20 * time.Minute)
	res, err := e.sign(late)
	if err != nil {
		t.Fatalf("the server whose seal host is %v behind, at its midnight: %v", skew, err)
	}
	if res.GetKid() != first.GetKid() {
		t.Fatal("the server signed with the next pair, which its seal host refuses")
	}
	// The fallback is a fact of its own: the earlier generation that signed and the newer one that the seal host refused.
	fallback := e.lastSignFact()
	if fallback.Kid != first.GetKid() || fallback.Reason != token.ReasonFallback || fallback.Generation != normal.Generation ||
		fallback.RefusedGeneration != normal.Generation+1 {
		t.Fatalf("the fallback made the fact %+v, want reason %q, generation %d and refused generation %d", fallback, token.ReasonFallback,
			normal.Generation, normal.Generation+1)
	}
	if _, err := late.Verify(context.Background(), connect.NewRequest(&tokenv1alpha1.VerifyRequest{Token: res.GetToken()})); err != nil {
		t.Fatalf("the token of the earlier pair at the turn: %v", err)
	}
	// Once the seal host's clock reaches midnight, the next pair signs, and the fact is a sign with no fallback.
	e.clock.add(skew)
	next := mustSignAs(t, late)
	if next.GetKid() == first.GetKid() {
		t.Fatal("the server did not move to the next pair once its seal host reached the start")
	}
	if ev := e.lastSignFact(); ev.Kid != next.GetKid() || ev.Reason != "" || ev.RefusedGeneration != 0 || ev.Generation != fallback.RefusedGeneration {
		t.Fatalf("the sign by the next pair made the fact %+v, want generation %d and no fallback", ev, fallback.RefusedGeneration)
	}
}

// lastSignFact is the last token.sign fact of the environment's blocks.
func (e *wrappedEnv) lastSignFact() token.Event {
	e.t.Helper()
	for i := len(e.events) - 1; i >= 0; i-- {
		if e.events[i].Action == token.EventSign {
			return e.events[i]
		}
	}
	e.t.Fatal("no token.sign fact")
	return token.Event{}
}

// A seal host further behind than token.SealOverlap is not covered: past the allowance the server does not fall back, and the refusal of
// the seal block reaches the caller as the seal block's (unavailable, reason seal).
func TestAServerDoesNotFallBackPastTheSealOverlap(t *testing.T) {
	e := newWrapped(t, func(p *token.Purpose) { p.Ring.Overlap = 0 })
	skew := token.SealOverlap + time.Second
	host, err := e.sealHostAt(e.serveRoot, []token.Purpose{e.purpose}, func() time.Time { return e.clock.now().Add(-skew) })
	if err != nil {
		t.Fatal(err)
	}
	late, err := e.block(token.RoleServer, e.serveRoot, func(o *token.Options) { o.Seal = host })
	if err != nil {
		t.Fatal(err)
	}
	mustSignAs(t, late)
	e.clock.add(11*time.Hour + 40*time.Minute)
	e.reconcile(e.minter)
	e.clock.add(20*time.Minute + token.SealOverlap)
	_, err = e.sign(late)
	wantRefusal(t, err, connect.CodeUnavailable, token.ReasonSeal)
}

func TestRevokingAWrappedPairStopsEveryNextSignature(t *testing.T) {
	e := newWrapped(t, nil)
	tok := e.mustSign()
	opened := e.serveRoot.Decrypts.Load()
	if opened != 1 {
		t.Fatal("the server did not open its pair")
	}
	// A second server instance holds the same pair opened.
	other, err := e.block(token.RoleServer, e.serveRoot, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res, err := e.sign(other); err != nil || res.GetKid() != tok.GetKid() {
		t.Fatalf("%v %v", res, err)
	}

	if _, err := e.server.Revoke(context.Background(), connect.NewRequest(&tokenv1alpha1.RevokeRequest{Purpose: wrappedName, Kid: tok.GetKid()})); err != nil {
		t.Fatal(err)
	}
	// Every instance's next signature is refused, though the other instance's seal block still holds the opened pair: the ring is read at
	// every call, so the revoked kid is never named to the seal block again (and the seal block's own refusal is in
	// wrapped_revoke_test.go).
	for name, c := range map[string]tokenv1alpha1connect.TokenServiceClient{"the one that revoked": e.server, "the other instance": other} {
		_, err := e.sign(c)
		if r, _ := refusal.Reason(err); err == nil || r != token.ReasonNotActive {
			t.Fatalf("%s signed after the revocation: %v", name, err)
		}
	}
	if len(e.ring().GetKeys()[0].GetWrappedBlob()) != 0 || len(e.ring().GetKeys()[0].GetSpkiDer()) != 0 {
		t.Fatal("a revoked pair keeps its blob or its public key")
	}
	_, err = e.server.Verify(context.Background(), connect.NewRequest(&tokenv1alpha1.VerifyRequest{Token: tok.GetToken()}))
	wantRefusal(t, err, connect.CodePermissionDenied, token.ReasonToken)
	if keys := e.jwks(); len(keys) != 0 {
		t.Fatalf("the key set of a ring with only a revoked key: %v", keys)
	}

	// The minter's next run makes a replacement under the same generation; it signs at once, with another key, opened by Decrypt.
	e.reconcile(e.minter)
	res := e.mustSign()
	if res.GetKid() == tok.GetKid() {
		t.Fatal("the revoked kid signs again")
	}
	if e.mintRoot.Generates.Load() != 2 || e.serveRoot.Decrypts.Load() <= opened {
		t.Fatal("no replacement was made, or it was not opened")
	}
	// A kid revoked before the ring has seen it never joins: the replacement of a recorded kid is another key anyway.
	if _, err := e.server.Revoke(context.Background(), connect.NewRequest(&tokenv1alpha1.RevokeRequest{Purpose: wrappedName, Kid: "never-seen"})); err != nil {
		t.Fatal(err)
	}
}

func TestTheRolesSplitTheRoot(t *testing.T) {
	e := newWrapped(t, nil)
	// A minter signs nothing, whatever its ring holds.
	_, err := e.sign(e.minter)
	wantRefusal(t, err, connect.CodeFailedPrecondition, token.ReasonRole)
	if e.mintRoot.Decrypts.Load() != 0 {
		t.Fatal("the minter opened a pair")
	}
	// A server only moves the states: an empty ring stays empty, and it signs nothing.
	empty := tokentest.NewItems()
	sroot := e.mintRoot.Sibling(tokentest.RootPurpose(wrappedRoot, purpose.Decrypt))
	e3 := &wrappedEnv{t: t, clock: e.clock, items: empty, purpose: e.purpose}
	c, err := e3.block(token.RoleServer, sroot, nil)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		e3.reconcile(c)
	}
	_, err = e3.sign(c)
	wantRefusal(t, err, connect.CodeUnavailable, token.ReasonNotActive)
	if sroot.Generates.Load() != 0 || sroot.Encrypts.Load() != 0 || empty.Value(ringItem) != nil {
		t.Fatal("a server made a key, or wrote an empty ring")
	}

	// The root of each role is declared with its own operations: the minter's block checks its own at the start, and the seal block that a
	// server signs through checks the root it opens under (it refuses one that it could encrypt under, or cannot decrypt under).
	both := tokentest.RootPurpose(wrappedRoot, purpose.Encrypt, purpose.Decrypt)
	for name, tc := range map[string]struct {
		role token.Role
		decl []purpose.Declaration
	}{
		"a server whose root also encrypts":  {token.RoleServer, []purpose.Declaration{both}},
		"a minter whose root also decrypts":  {token.RoleMinter, []purpose.Declaration{both}},
		"a server whose root cannot decrypt": {token.RoleServer, []purpose.Declaration{tokentest.RootPurpose(wrappedRoot, purpose.Encrypt)}},
		"a minter whose root cannot encrypt": {token.RoleMinter, []purpose.Declaration{tokentest.RootPurpose(wrappedRoot, purpose.Decrypt)}},
		"no such root purpose":               {token.RoleServer, []purpose.Declaration{tokentest.RootPurpose("other", purpose.Decrypt)}},
		"a root that is no ROOT":             {token.RoleServer, []purpose.Declaration{{Name: wrappedRoot, Algorithm: purpose.ES256, Operations: []purpose.Operation{purpose.Sign}}}},
	} {
		if _, err := e.block(tc.role, tokentest.NewRoot(tc.decl...), nil); err == nil {
			t.Errorf("%s: New took it", name)
		}
	}
	// The options of each role: a minter holds the key port and a server holds a seal block and no key port.
	longOverlap := wrappedPurpose()
	longOverlap.Ring.Overlap = 25 * time.Hour
	for _, tc := range []struct {
		name   string
		role   token.Role
		mutate func(*token.Options)
		want   string // a word of the refusal
	}{
		{"no role", token.RoleServer, func(o *token.Options) { o.Role = "" }, "Role"},
		{"a role of none", token.RoleServer, func(o *token.Options) { o.Role = "both" }, "Role"},
		{"a server with a key port", token.RoleServer, func(o *token.Options) { o.Keys = rootClient(t, e.serveRoot) }, "Keys"},
		{"a minter with no key port", token.RoleMinter, func(o *token.Options) { o.Keys = nil }, "Keys"},
		{"no installation", token.RoleServer, func(o *token.Options) { o.Installation = "" }, "Installation"},
		{"an installation too long", token.RoleMinter, func(o *token.Options) { o.Installation = strings.Repeat("i", 1025) }, "Installation"},
		{"no store", token.RoleServer, func(o *token.Options) { o.Items = nil }, "Items"},
		{"an overlap longer than the interval", token.RoleMinter, func(o *token.Options) { o.Purposes = []token.Purpose{longOverlap} }, "Overlap"},
	} {
		_, err := e.block(tc.role, e.mintRootFor(tc.role), tc.mutate)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
	// A server with no seal block at all (the block of this environment gives one when the options hold none).
	_, err = token.New(context.Background(), token.Options{
		Role: token.RoleServer, Installation: wrappedInst, Purposes: []token.Purpose{e.purpose}, Rules: token.AllowAll(), Items: itemsClient(t, e.items), Clock: e.clock.now,
	})
	if err == nil || !strings.Contains(err.Error(), "Seal") {
		t.Errorf("a server with no seal block: %v", err)
	}
}

// mintRootFor is the root that a process of the role is given in this environment: the minter's own, and the seal host's for a server.
func (e *wrappedEnv) mintRootFor(role token.Role) *tokentest.Root {
	if role == token.RoleMinter {
		return e.mintRoot
	}
	return e.serveRoot
}

func TestAWrappedPairThatDoesNotOpenIsRefused(t *testing.T) {
	e := newWrapped(t, nil)
	e.mustSign()
	base := e.generation()

	rewrite := func(f func(*tokenv1alpha1.RingKey)) {
		st := e.ring()
		f(st.GetKeys()[0])
		raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(st)
		if err != nil {
			t.Fatal(err)
		}
		e.items.Put(ringItem, raw)
	}
	original := e.ring().GetKeys()[0].GetWrappedBlob()

	// A blob that was changed, read by an instance that has not opened it yet.
	rewrite(func(k *tokenv1alpha1.RingKey) { k.WrappedBlob = tokentest.Tamper(original) })
	fresh, err := e.block(token.RoleServer, e.serveRoot, nil)
	if err != nil {
		t.Fatal(err)
	}
	opened := e.serveRoot.Decrypts.Load()
	_, err = e.sign(fresh)
	wantRefusal(t, err, connect.CodeInternal, token.ReasonKey)
	if e.serveRoot.Decrypts.Load() != opened+1 {
		t.Fatal("the root was not asked")
	}
	// The instance that kept the opened pair does not read the blob again: its pair is the one it opened from the blob it had, and it
	// opens again only when the blob in the ring changes (here it did, so it asks and is refused as well).
	_, err = e.sign(e.server)
	wantRefusal(t, err, connect.CodeInternal, token.ReasonKey)

	// A blob that opens, under the right context, to another pair than the ring's public key: refused too.
	other := e.mintRoot.Sibling(tokentest.RootPurpose(wrappedRoot, purpose.Encrypt))
	cl := rootClient(t, other)
	pair, err := cl.GenerateDataKeyPairWithoutPlaintext(context.Background(), connect.NewRequest(&keyv1alpha1.GenerateDataKeyPairWithoutPlaintextRequest{
		Purpose: wrappedRoot, Spec: "P-256",
		Context: &keyv1alpha1.EncryptionContext{Domain: token.RootDomain, Installation: wrappedInst, Scope: wrappedScope, Purpose: wrappedName, Generation: base},
	}))
	if err != nil {
		t.Fatal(err)
	}
	rewrite(func(k *tokenv1alpha1.RingKey) { k.WrappedBlob = pair.Msg.GetPrivateBlob() })
	_, err = e.sign(e.server)
	wantRefusal(t, err, connect.CodeInternal, token.ReasonKey)

	// A blob made for another generation, another scope, or another installation does not open under this pair's context.
	for name, ctx := range map[string]*keyv1alpha1.EncryptionContext{
		"another generation":   {Domain: token.RootDomain, Installation: wrappedInst, Scope: wrappedScope, Purpose: wrappedName, Generation: base + 1},
		"another scope":        {Domain: token.RootDomain, Installation: wrappedInst, Scope: "scope-2", Purpose: wrappedName, Generation: base},
		"another installation": {Domain: token.RootDomain, Installation: "inst-2", Scope: wrappedScope, Purpose: wrappedName, Generation: base},
		"another purpose":      {Domain: token.RootDomain, Installation: wrappedInst, Scope: wrappedScope, Purpose: "other", Generation: base},
	} {
		p, err := cl.GenerateDataKeyPairWithoutPlaintext(context.Background(), connect.NewRequest(&keyv1alpha1.GenerateDataKeyPairWithoutPlaintextRequest{Purpose: wrappedRoot, Spec: "P-256", Context: ctx}))
		if err != nil {
			t.Fatal(err)
		}
		rewrite(func(k *tokenv1alpha1.RingKey) { k.WrappedBlob = p.Msg.GetPrivateBlob() })
		if _, err := e.sign(e.server); err == nil {
			t.Errorf("%s: signed", name)
		}
	}

	// A server configured with another installation or another scope cannot open the real blob.
	rewrite(func(k *tokenv1alpha1.RingKey) { k.WrappedBlob = original })
	if _, err := e.sign(e.server); err != nil {
		t.Fatalf("the original blob does not open: %v", err)
	}
	wrongInst, err := e.block(token.RoleServer, e.serveRoot, func(o *token.Options) { o.Installation = "inst-2" })
	if err != nil {
		t.Fatal(err)
	}
	_, err = e.sign(wrongInst)
	wantRefusal(t, err, connect.CodeInternal, token.ReasonKey)
	e.purpose.Ring.Wrapped = &token.Wrapped{Root: wrappedRoot, Scope: "scope-2"}
	wrongScope, err := e.block(token.RoleServer, e.serveRoot, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, err = e.sign(wrongScope)
	wantRefusal(t, err, connect.CodeInternal, token.ReasonKey)

	// A root that is down is another refusal: unavailable, reason root.
	e.purpose = wrappedPurpose()
	down, err := e.block(token.RoleServer, e.serveRoot, nil)
	if err != nil {
		t.Fatal(err)
	}
	e.serveRoot.Fail.Store(true)
	_, err = e.sign(down)
	wantRefusal(t, err, connect.CodeUnavailable, token.ReasonRoot)
}

func TestTheClassIsDeclaredAndAnAnchorRefusesAWrappedPair(t *testing.T) {
	e := newWrapped(t, nil)
	with := func(f func(*token.Purpose)) func(*token.Options) {
		return func(o *token.Options) {
			p := wrappedPurpose()
			f(&p)
			o.Purposes = []token.Purpose{p}
		}
	}
	for name, mutate := range map[string]func(*token.Purpose){
		"no class":                     func(p *token.Purpose) { p.Class = 0 },
		"a class that is none":         func(p *token.Purpose) { p.Class = 9 },
		"an anchor with a wrapped key": func(p *token.Purpose) { p.Class = token.ClassAnchor },
	} {
		_, err := e.block(token.RoleMinter, e.mintRoot, with(mutate))
		if err == nil {
			t.Errorf("%s: New took it", name)
			continue
		}
		if !strings.Contains(err.Error(), "Class") {
			t.Errorf("%s: the refusal does not name the class: %v", name, err)
		}
	}
	// A purpose of a key store has no class either, whatever it signs with.
	sealed := newStack(t, stackOptions{purposes: []token.Purpose{{Name: "plain", Class: token.ClassAnchor, Algorithm: purpose.ES256, Types: []string{"JWT"}}}})
	for _, class := range []token.Class{0, 9} {
		_, err := token.New(context.Background(), token.Options{Seal: sealed.seal, Rules: token.AllowAll(),
			Purposes: []token.Purpose{{Name: "plain", Class: class, Algorithm: purpose.ES256, Types: []string{"JWT"}}}})
		if err == nil || !strings.Contains(err.Error(), "Class") {
			t.Errorf("a key-store purpose of class %d: %v", class, err)
		}
	}
	// The class is on the wire.
	caps, err := sealed.client.Capabilities(context.Background(), connect.NewRequest(&tokenv1alpha1.CapabilitiesRequest{}))
	if err != nil || caps.Msg.GetPurposes()[0].GetClass() != tokenv1alpha1.Class_CLASS_ANCHOR {
		t.Fatalf("the class of a purpose in Capabilities: %v %v", caps, err)
	}
}

func TestAHostMixesAnchorKeysOfTheKeyPortAndWrappedPairs(t *testing.T) {
	ctx := context.Background()
	anchor := ringPurpose("ring-a", "ring-a", "ring-b") // a slot ring of two key-port keys, an anchor
	e := newWrapped(t, nil)
	// One seal block serves both: the anchor's slots (sign, by keys of the key port) and the wrapped purpose (sign_wrapped, under the root).
	s := newStack(t, stackOptions{
		purposes: []token.Purpose{anchor, e.purpose}, items: e.items, clock: e.clock.now, root: e.serveRoot, role: token.RoleServer, installation: wrappedInst,
	})
	c := s.client
	a, err := c.Sign(ctx, connect.NewRequest(&tokenv1alpha1.SignRequest{Purpose: ringName, Typ: "JWT", ClaimsJson: []byte(`{}`)}))
	if err != nil {
		t.Fatal(err)
	}
	w, err := c.Sign(ctx, connect.NewRequest(&tokenv1alpha1.SignRequest{Purpose: wrappedName, Typ: "JWT", ClaimsJson: []byte(`{}`)}))
	if err != nil {
		t.Fatal(err)
	}
	if a.Msg.GetKeyId() == "" || w.Msg.GetKeyId() != "" || a.Msg.GetKid() == w.Msg.GetKid() {
		t.Fatalf("the anchor's key is the key port's (key_id %q), the wrapped pair has none (%q)", a.Msg.GetKeyId(), w.Msg.GetKeyId())
	}
	set, err := c.KeySet(ctx, connect.NewRequest(&tokenv1alpha1.KeySetRequest{}))
	if err != nil || len(set.Msg.GetKeys()) != 2 {
		t.Fatalf("the key set of both: %v %v", set, err)
	}
	// The key port signed the anchor's token once, and the wrapped token was signed in memory: the key port's Sign was not called for it.
	signs := s.keys.Signs.Load()
	if _, err := c.Sign(ctx, connect.NewRequest(&tokenv1alpha1.SignRequest{Purpose: wrappedName, Typ: "JWT", ClaimsJson: []byte(`{}`)})); err != nil {
		t.Fatal(err)
	}
	if s.keys.Signs.Load() != signs {
		t.Fatal("a wrapped pair was signed with by the key port")
	}
	// Each verifies, whichever key set it is in.
	for _, tok := range []string{a.Msg.GetToken(), w.Msg.GetToken()} {
		if _, err := c.Verify(ctx, connect.NewRequest(&tokenv1alpha1.VerifyRequest{Token: tok})); err != nil {
			t.Fatal(err)
		}
	}
}

func TestTheWrappedOptions(t *testing.T) {
	e := newWrapped(t, nil)
	for what, f := range map[string]func(*token.Purpose){
		"an interval not longer than the token":  func(p *token.Purpose) { p.Ring.Wrapped.Interval = p.Ring.TokenLifetime },
		"an interval of half a second":           func(p *token.Purpose) { p.Ring.Wrapped.Interval = 1500 * time.Millisecond },
		"a mint-ahead below the lead":            func(p *token.Purpose) { p.Ring.Wrapped.MintAhead = p.Ring.Lead - time.Second },
		"a mint-ahead of the whole interval":     func(p *token.Purpose) { p.Ring.Wrapped.MintAhead = 24 * time.Hour },
		"slots":                                  func(p *token.Purpose) { p.Ring.Slots = []string{"a"} },
		"a current slot":                         func(p *token.Purpose) { p.Ring.Current = "a" },
		"AtOnce":                                 func(p *token.Purpose) { p.Ring.AtOnce = true },
		"Confirm":                                func(p *token.Purpose) { p.Ring.Confirm = true },
		"Bootstrap":                              func(p *token.Purpose) { p.Ring.Bootstrap = time.Minute },
		"the key_id kid rule":                    func(p *token.Purpose) { p.Kid = token.KidKeyID },
		"RS256":                                  func(p *token.Purpose) { p.Algorithm = purpose.RS256 },
		"no algorithm":                           func(p *token.Purpose) { p.Algorithm = "" },
		"no root":                                func(p *token.Purpose) { p.Ring.Wrapped.Root = "" },
		"no scope":                               func(p *token.Purpose) { p.Ring.Wrapped.Scope = "" },
		"a lead below the cache":                 func(p *token.Purpose) { p.Ring.Lead = p.Ring.CacheMaxAge - time.Second },
		"a retention below the longest token":    func(p *token.Purpose) { p.Ring.Retain = p.Ring.TokenLifetime - time.Second },
		"a longest token of none":                func(p *token.Purpose) { p.Ring.TokenLifetime = 0 },
		"a scope longer than the context allows": func(p *token.Purpose) { p.Ring.Wrapped.Scope = strings.Repeat("s", 1025) },
		"a negative overlap":                     func(p *token.Purpose) { p.Ring.Overlap = -time.Second },
		"a slot named like the purpose":          func(p *token.Purpose) { p.Ring.Slots = []string{wrappedName} },
	} {
		p := wrappedPurpose()
		f(&p)
		if _, err := e.block(token.RoleMinter, e.mintRoot, func(o *token.Options) { o.Purposes = []token.Purpose{p} }); err == nil {
			t.Errorf("%s: New took it", what)
		}
	}
	// Daily is the default, and a shorter interval is the host's, over a ring of its own (an existing ring keeps its interval).
	p := wrappedPurpose()
	p.Ring.Wrapped.Interval, p.Ring.Wrapped.MintAhead = time.Hour, 30*time.Minute
	if _, err := e.block(token.RoleServer, e.serveRoot, func(o *token.Options) {
		o.Purposes, o.Items = []token.Purpose{p}, itemsClient(t, tokentest.NewItems())
	}); err != nil {
		t.Fatal(err)
	}
}

func TestTheDeclarationFileCarriesTheClassAndTheWrappedSource(t *testing.T) {
	p := wrappedPurpose()
	p.Ring.Wrapped.Interval, p.Ring.Wrapped.MintAhead = 12*time.Hour, 25*time.Minute
	anchor := token.Purpose{Name: "issuer", Class: token.ClassAnchor, Algorithm: purpose.ES384, Types: []string{"JWT"}, Kid: token.KidThumbprint}
	raw := token.MarshalDeclaration([]token.Purpose{p, anchor})
	got, err := token.ParseDeclaration(strings.NewReader(string(raw)))
	if err != nil {
		t.Fatalf("%v\n%s", err, raw)
	}
	w := got[0].Ring.Wrapped
	if got[0].Class != token.ClassWorking || got[1].Class != token.ClassAnchor || w == nil || w.Root != wrappedRoot || w.Scope != wrappedScope ||
		w.Interval != 12*time.Hour || w.MintAhead != 25*time.Minute || len(got[0].Ring.Slots) != 0 {
		t.Fatalf("the declaration did not come back: %+v\n%s", got[0], raw)
	}
	for name, doc := range map[string]string{
		"an anchor with a wrapped source": strings.Replace(string(raw), `"class": "working"`, `"class": "anchor"`, 1),
		"a wrapped source of no root":     strings.Replace(string(raw), `"root": "`+wrappedRoot+`"`, `"root": ""`, 1),
		"an interval that is no duration": strings.Replace(string(raw), `"interval": "12h0m0s"`, `"interval": "daily"`, 1),
		"an unknown member of the source": strings.Replace(string(raw), `"scope": "`+wrappedScope+`"`, `"scope": "`+wrappedScope+`", "role": "server"`, 1),
	} {
		if doc == string(raw) {
			t.Fatalf("%s: the test did not change the document", name)
		}
		if _, err := token.ParseDeclaration(strings.NewReader(doc)); err == nil {
			t.Errorf("%s: parsed", name)
		}
	}
}

// rewriteRing changes the ring item as another writer of the store would.
func (e *wrappedEnv) rewriteRing(f func(*tokenv1alpha1.RingState)) {
	e.t.Helper()
	st := e.ring()
	f(st)
	raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(st)
	if err != nil {
		e.t.Fatal(err)
	}
	e.items.Put(ringItem, raw)
}

// anchorOfTheWrappedName is the working purpose of the wrapped tests declared again as an anchor with a ring of slots (its own name).
func anchorOfTheWrappedName() token.Purpose {
	return token.Purpose{Name: wrappedName, Class: token.ClassAnchor, Algorithm: purpose.ES256, Types: []string{"JWT"}, Ring: &token.Ring{
		Lead: 10 * time.Minute, Retain: 20 * time.Minute, CacheMaxAge: 5 * time.Minute, TokenLifetime: 15 * time.Minute,
	}}
}

func TestAPurposeReclassedToAnAnchorNeverKeepsAWrappedPairActive(t *testing.T) {
	ctx := context.Background()
	e := newWrapped(t, nil)
	tok := e.mustSign()
	kid := tok.GetKid()
	anchor := anchorOfTheWrappedName()

	// The host redeploys the purpose as an anchor with a ring of slots over the same ring item, three days later. Its ring still holds
	// the wrapped pair, active: the block refuses to start on it, with a message that names the pair.
	e.clock.add(72 * time.Hour)
	s := newStack(t, stackOptions{purposes: []token.Purpose{anchor}, clock: e.clock.now})
	start := func() (tokenv1alpha1connect.TokenServiceClient, error) {
		b, err := token.New(ctx, token.Options{Seal: s.seal, Purposes: []token.Purpose{anchor}, Rules: token.AllowAll(), Items: itemsClient(t, e.items), Clock: e.clock.now})
		if err != nil {
			return nil, err
		}
		hc, stop := socket.InProcess(b.Handler())
		t.Cleanup(stop)
		return tokenv1alpha1connect.NewTokenServiceClient(hc, "http://token", call.ClientOptions()...), nil
	}
	_, err := start()
	if err == nil {
		t.Fatal("an anchor started over a ring that holds an active wrapped pair")
	}
	if !strings.Contains(err.Error(), "wrapped pair") || !strings.Contains(err.Error(), kid) {
		t.Fatalf("the refusal does not name the wrapped pair and its kid: %v", err)
	}

	// The old working declaration revokes the pair; the anchor then starts, and the pair is in neither its key set nor its verification.
	if _, err := e.server.Revoke(ctx, connect.NewRequest(&tokenv1alpha1.RevokeRequest{Purpose: wrappedName, Kid: kid})); err != nil {
		t.Fatal(err)
	}
	c, err := start()
	if err != nil {
		t.Fatalf("an anchor over a ring whose pairs are revoked: %v", err)
	}
	set, err := c.KeySet(ctx, connect.NewRequest(&tokenv1alpha1.KeySetRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range set.Msg.GetKeys() {
		if k.GetKid() == kid {
			t.Fatal("the revoked wrapped pair is in the anchor's key set")
		}
	}
	_, err = c.Verify(ctx, connect.NewRequest(&tokenv1alpha1.VerifyRequest{Token: tok.GetToken()}))
	wantRefusal(t, err, connect.CodePermissionDenied, token.ReasonToken)
}

func TestAnAnchorThatIsAlreadyRunningRefusesAWrappedPairThatAnOlderInstanceWrote(t *testing.T) {
	ctx := context.Background()
	e := newWrapped(t, nil)
	tok := e.mustSign()
	pair := e.ring().GetKeys()[0]

	// A rolling deploy: the anchor's block started on an empty ring of its own, and a working instance that is not yet replaced then
	// makes its pair in the same item.
	items := tokentest.NewItems()
	s := newStack(t, stackOptions{purposes: []token.Purpose{anchorOfTheWrappedName()}, items: items, clock: e.clock.now})
	if _, err := s.client.Sign(ctx, connect.NewRequest(&tokenv1alpha1.SignRequest{Purpose: wrappedName, Typ: "JWT", ClaimsJson: []byte(`{}`)})); err != nil {
		t.Fatal(err)
	}
	st := &tokenv1alpha1.RingState{}
	if err := proto.Unmarshal(items.Value(ringItem), st); err != nil {
		t.Fatal(err)
	}
	st.Keys = append(st.Keys, pair)
	raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(st)
	if err != nil {
		t.Fatal(err)
	}
	items.Put(ringItem, raw)

	_, err = s.client.Sign(ctx, connect.NewRequest(&tokenv1alpha1.SignRequest{Purpose: wrappedName, Typ: "JWT", ClaimsJson: []byte(`{}`)}))
	wantRefusal(t, err, connect.CodeInternal, token.ReasonKey)
	_, err = s.client.KeySet(ctx, connect.NewRequest(&tokenv1alpha1.KeySetRequest{}))
	wantRefusal(t, err, connect.CodeInternal, token.ReasonKey)
	_, err = s.client.Verify(ctx, connect.NewRequest(&tokenv1alpha1.VerifyRequest{Token: tok.GetToken()}))
	wantRefusal(t, err, connect.CodeInternal, token.ReasonKey)
}

func TestAPurposeMovedFromSlotsToAWrappedRingNeverKeepsASlotKeyActive(t *testing.T) {
	ctx := context.Background()
	clk := newClock()
	items := tokentest.NewItems()
	s := newStack(t, stackOptions{purposes: []token.Purpose{anchorOfTheWrappedName()}, items: items, clock: clk.now})
	slot := mustSignAs(t, s.client)

	// The host redeploys the purpose with a wrapped-pair ring over the same item: its ring holds the slot key, active, and neither a
	// minter nor a server starts on it. The message names the key.
	e := &wrappedEnv{t: t, clock: clk, items: items, purpose: wrappedPurpose()}
	e.mintRoot = tokentest.NewRoot(tokentest.RootPurpose(wrappedRoot, purpose.Encrypt))
	e.serveRoot = e.mintRoot.Sibling(tokentest.RootPurpose(wrappedRoot, purpose.Decrypt))
	for role, root := range map[token.Role]*tokentest.Root{token.RoleMinter: e.mintRoot, token.RoleServer: e.serveRoot} {
		_, err := e.block(role, root, nil)
		if err == nil || !strings.Contains(err.Error(), "slot key") || !strings.Contains(err.Error(), slot.GetKid()) {
			t.Errorf("the %s started over a ring that holds an active slot key, or its message does not name the key: %v", role, err)
		}
	}

	// The old slot ring revokes the key; the wrapped ring then starts, and the slot key is in neither its key set nor its verification.
	if _, err := s.client.Revoke(ctx, connect.NewRequest(&tokenv1alpha1.RevokeRequest{Purpose: wrappedName, Kid: slot.GetKid()})); err != nil {
		t.Fatal(err)
	}
	var err error
	if e.minter, err = e.block(token.RoleMinter, e.mintRoot, nil); err != nil {
		t.Fatalf("a wrapped ring over a ring whose slot keys are revoked: %v", err)
	}
	if e.server, err = e.block(token.RoleServer, e.serveRoot, nil); err != nil {
		t.Fatal(err)
	}
	tok := e.mustSign()
	for _, k := range e.jwks() {
		if k["kid"] == slot.GetKid() {
			t.Fatal("the revoked slot key is in the wrapped ring's key set")
		}
	}
	_, err = e.server.Verify(ctx, connect.NewRequest(&tokenv1alpha1.VerifyRequest{Token: slot.GetToken()}))
	wantRefusal(t, err, connect.CodePermissionDenied, token.ReasonToken)
	if _, err := e.server.Verify(ctx, connect.NewRequest(&tokenv1alpha1.VerifyRequest{Token: tok.GetToken()})); err != nil {
		t.Fatal(err)
	}
}

func TestAWrappedRingThatIsAlreadyRunningRefusesASlotKeyThatAnOlderInstanceWrote(t *testing.T) {
	ctx := context.Background()
	e := newWrapped(t, nil)
	e.mustSign()
	items := tokentest.NewItems()
	s := newStack(t, stackOptions{purposes: []token.Purpose{anchorOfTheWrappedName()}, items: items, clock: e.clock.now})
	mustSignAs(t, s.client)
	old := &tokenv1alpha1.RingState{}
	if err := proto.Unmarshal(items.Value(ringItem), old); err != nil {
		t.Fatal(err)
	}
	e.rewriteRing(func(st *tokenv1alpha1.RingState) { st.Keys = append(st.Keys, old.GetKeys()[0]) })

	_, err := e.sign(e.server)
	wantRefusal(t, err, connect.CodeInternal, token.ReasonKey)
	_, err = e.server.KeySet(ctx, connect.NewRequest(&tokenv1alpha1.KeySetRequest{}))
	wantRefusal(t, err, connect.CodeInternal, token.ReasonKey)
	// A retiring slot key is no obstacle.
	e.rewriteRing(func(st *tokenv1alpha1.RingState) {
		st.Keys[len(st.Keys)-1].State = tokenv1alpha1.KeyState_KEY_STATE_RETIRING
	})
	e.mustSign()
}

func mustSignAs(t *testing.T, c tokenv1alpha1connect.TokenServiceClient) *tokenv1alpha1.SignResponse {
	t.Helper()
	res, err := c.Sign(context.Background(), connect.NewRequest(&tokenv1alpha1.SignRequest{Purpose: wrappedName, Typ: "JWT", ClaimsJson: []byte(`{}`)}))
	if err != nil {
		t.Fatal(err)
	}
	return res.Msg
}

func TestAPairWhoseNotBeforeWasChangedInTheItemSignsNothing(t *testing.T) {
	e := newWrapped(t, nil)
	first := e.mustSign()

	// The generation is over (the minter did not run, so no other pair is made). The item is written back with a not_before of now: the
	// window is the generation's, which the encryption context binds, so the pair stays out of use and is retired.
	e.clock.add(13 * time.Hour)
	_, err := e.sign(e.server)
	wantRefusal(t, err, connect.CodeUnavailable, token.ReasonNotActive)
	e.rewriteRing(func(st *tokenv1alpha1.RingState) { st.Keys[0].NotBeforeUnixMs = e.clock.now().UnixMilli() })
	_, err = e.sign(e.server)
	wantRefusal(t, err, connect.CodeUnavailable, token.ReasonNotActive)
	got := e.ring().GetKeys()[0]
	if got.GetKid() != first.GetKid() || got.GetState() != tokenv1alpha1.KeyState_KEY_STATE_RETIRING || len(got.GetWrappedBlob()) != 0 {
		t.Fatalf("the pair with a changed window is %v with %d octets of blob, want retiring with none", got.GetState(), len(got.GetWrappedBlob()))
	}
	// A fresh server refuses too, and the minter replaces the pair under the generation that holds now.
	fresh, err := e.block(token.RoleServer, e.serveRoot, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, err = e.sign(fresh)
	wantRefusal(t, err, connect.CodeUnavailable, token.ReasonNotActive)
	e.reconcile(e.minter)
	if second := e.mustSign(); second.GetKid() == first.GetKid() {
		t.Fatal("the pair that was changed signed again")
	}
}

func TestAPairWhoseNotBeforeWasMovedEarlierDoesNotSignBeforeItsGeneration(t *testing.T) {
	e := newWrapped(t, nil)
	first := e.mustSign()

	// Twenty minutes before the end of the generation the minter makes the next one (pre-published). Its not_before is moved a day back,
	// so that it would be active after its lead, ten minutes before its generation: it is retired, and the first pair keeps signing.
	e.clock.add(11*time.Hour + 40*time.Minute)
	e.reconcile(e.minter)
	if len(e.ring().GetKeys()) != 2 {
		t.Fatalf("the ring holds %d keys, want the next generation made", len(e.ring().GetKeys()))
	}
	e.rewriteRing(func(st *tokenv1alpha1.RingState) { st.Keys[1].NotBeforeUnixMs -= (24 * time.Hour).Milliseconds() })
	e.clock.add(11 * time.Minute)
	if got := e.mustSign(); got.GetKid() != first.GetKid() {
		t.Fatal("the next generation's pair signed before its generation started")
	}
	if got := e.ring().GetKeys()[1].GetState(); got != tokenv1alpha1.KeyState_KEY_STATE_RETIRING {
		t.Fatalf("the pair with a changed window is %v, want retiring", got)
	}
}

func TestAnIntervalThatChangedIsRefusedAtTheStart(t *testing.T) {
	e := newWrapped(t, func(p *token.Purpose) { p.Ring.Wrapped.Interval = time.Hour })
	e.mustSign()

	// The host declares a day instead of an hour over the same ring: both roles refuse to start on it.
	changed := e.purpose
	r := *e.purpose.Ring
	w := *r.Wrapped
	w.Interval = 24 * time.Hour
	r.Wrapped = &w
	changed.Ring = &r
	for role, root := range map[token.Role]*tokentest.Root{token.RoleMinter: e.mintRoot, token.RoleServer: e.serveRoot} {
		_, err := e.block(role, root, func(o *token.Options) { o.Purposes = []token.Purpose{changed} })
		if err == nil || !strings.Contains(err.Error(), "interval") {
			t.Errorf("the %s of another interval started: %v", role, err)
		}
	}
	// The ring is as it was: the same interval starts, and the pair signs.
	if _, err := e.block(token.RoleServer, e.serveRoot, nil); err != nil {
		t.Fatal(err)
	}
	e.mustSign()
	if got := e.ring().GetWrappedIntervalSeconds(); got != 3600 {
		t.Fatalf("the ring records an interval of %d s, want 3600", got)
	}
}

func TestTwoMintersMakeOnePairForAGeneration(t *testing.T) {
	e := newWrapped(t, nil)
	second := e.mintRoot.Sibling(tokentest.RootPurpose(wrappedRoot, purpose.Encrypt))
	c, err := e.block(token.RoleMinter, second, nil)
	if err != nil {
		t.Fatal(err)
	}
	e.reconcile(c)
	if second.Generates.Load() != 0 || len(e.ring().GetKeys()) != 1 {
		t.Fatalf("the second minter made %d pairs, the ring holds %d keys", second.Generates.Load(), len(e.ring().GetKeys()))
	}
	// A race: another minter writes the ring between this one's read and its write; the loser reads again and makes none.
	e.clock.add(11*time.Hour + 40*time.Minute)
	raced := false
	e.items.BeforeWrite = func() {
		if raced {
			return
		}
		raced = true
		e.items.BeforeWrite = nil
		e.reconcile(e.minter) // the winner
	}
	e.reconcile(c)
	if got := len(e.ring().GetKeys()); got != 2 {
		t.Fatalf("the ring holds %d keys after the race, want one for each generation", got)
	}
}

func TestTheRingsFactsNameTheWrappedPair(t *testing.T) {
	e := newWrapped(t, nil)
	var joined, activated int
	for _, ev := range e.events {
		if ev.Action == token.EventRing && ev.Purpose == wrappedName {
			switch ev.Change {
			case token.ChangeJoined:
				joined++
			case token.ChangeActivated:
				activated++
				if ev.Reason != token.ReasonShortcut {
					t.Fatalf("the first generation became active with the reason %q, want the shortcut", ev.Reason)
				}
			}
		}
	}
	if joined != 1 || activated != 1 {
		t.Fatalf("%d joins and %d activations", joined, activated)
	}
	tok := e.mustSign()
	last := e.events[len(e.events)-1]
	if last.Action != token.EventSign || last.Kid != tok.GetKid() {
		t.Fatalf("the last fact: %+v", last)
	}
}

// signRules is the rules of a seal host that record what they are asked and refuse when told to.
type signRules struct {
	mu   sync.Mutex
	reqs []seal.Request
	deny error
}

func (r *signRules) Decide(_ context.Context, q seal.Request) (seal.Decision, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.reqs = append(r.reqs, q)
	return seal.Decision{}, r.deny
}

func (r *signRules) wrapped() []seal.Request {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []seal.Request
	for _, q := range r.reqs {
		if q.Op == seal.OpSignWrapped {
			out = append(out, q)
		}
	}
	return out
}

// A server asks the seal block's SignWrapped for each signature, with the five fields of the pair's context, the kid of the ring's key and
// the signing input, and hands on the caller's authorization. The seal host's rules decide, and its refusals reach the caller as they are.
func TestAServerSignsThroughTheSealBlocksSignWrapped(t *testing.T) {
	rules := &signRules{}
	e := newWrappedRules(t, nil, rules)
	base := e.generation()
	res, err := e.server.Sign(context.Background(), connect.NewRequest(&tokenv1alpha1.SignRequest{
		Purpose: wrappedName, Typ: "JWT", ClaimsJson: []byte(`{"sub":"s"}`), Authorization: []byte("proof"),
	}))
	if err != nil {
		t.Fatal(err)
	}
	asked := rules.wrapped()
	if len(asked) != 1 {
		t.Fatalf("the seal host's rules were asked %d times for a SignWrapped, want 1", len(asked))
	}
	q := asked[0]
	parts := strings.Split(res.Msg.GetToken(), ".")
	if q.Purpose != wrappedName || q.Scope != wrappedScope || q.Domain != token.RootDomain || q.PairGeneration != base || q.KeyID != res.Msg.GetKid() ||
		string(q.Authorization) != "proof" || string(q.Content) != parts[0]+"."+parts[1] {
		t.Fatalf("what the seal host's rules were asked: %+v", q)
	}
	// The server calls no key port: its token block has none (Options.Keys is refused for a server), and the minter's root made one pair.
	if e.mintRoot.Decrypts.Load() != 0 || e.serveRoot.Decrypts.Load() != 1 {
		t.Fatalf("%d Decrypt calls of the minter's root and %d of the seal host's, want 0 and 1", e.mintRoot.Decrypts.Load(), e.serveRoot.Decrypts.Load())
	}

	// A refusal of the seal host's rules is the caller's, as the seal block made it, and nothing is signed.
	rules.mu.Lock()
	rules.deny = errors.New("not this time")
	rules.mu.Unlock()
	_, err = e.sign(e.server)
	wantRefusal(t, err, connect.CodePermissionDenied, seal.ReasonRule)
}

// capsOverride is a seal client whose Capabilities a test edits: a seal block declared otherwise than the ring says.
type capsOverride struct {
	sealv1alpha1connect.SealServiceClient
	edit func(*sealv1alpha1.CapabilitiesResponse)
}

func (c capsOverride) Capabilities(ctx context.Context, req *connect.Request[sealv1alpha1.CapabilitiesRequest]) (*connect.Response[sealv1alpha1.CapabilitiesResponse], error) {
	res, err := c.SealServiceClient.Capabilities(ctx, req)
	if err != nil {
		return nil, err
	}
	c.edit(res.Msg)
	return res, nil
}

// A server reads the seal block's declaration of each wrapped purpose at the start and refuses one that does not fit the ring.
func TestAServerRefusesASealBlockThatDoesNotFitTheRing(t *testing.T) {
	e := newWrapped(t, nil)
	host, err := e.sealHost(e.serveRoot, []token.Purpose{e.purpose})
	if err != nil {
		t.Fatal(err)
	}
	of := func(edit func(*sealv1alpha1.PurposeInfo)) func(*sealv1alpha1.CapabilitiesResponse) {
		return func(r *sealv1alpha1.CapabilitiesResponse) {
			for _, p := range r.GetPurposes() {
				if p.GetName() == wrappedName {
					edit(p)
				}
			}
		}
	}
	start := func(edit func(*sealv1alpha1.CapabilitiesResponse)) error {
		_, err := e.block(token.RoleServer, e.serveRoot, func(o *token.Options) { o.Seal = capsOverride{SealServiceClient: host, edit: edit} })
		return err
	}
	for _, tc := range []struct {
		name string
		edit func(*sealv1alpha1.CapabilitiesResponse)
	}{
		{"a purpose the seal block does not serve", func(r *sealv1alpha1.CapabilitiesResponse) { r.Purposes = nil }},
		{"a purpose that is another use", of(func(p *sealv1alpha1.PurposeInfo) { p.Use = sealv1alpha1.Use_USE_SIGN })},
		{"a purpose of the class anchor", of(func(p *sealv1alpha1.PurposeInfo) { p.Class = "anchor" })},
		{"a purpose of no class", of(func(p *sealv1alpha1.PurposeInfo) { p.Class = "" })},
		{"another algorithm", of(func(p *sealv1alpha1.PurposeInfo) { p.Algorithm = purpose.ES384 })},
		{"another interval", of(func(p *sealv1alpha1.PurposeInfo) { p.IntervalSeconds = 3600 })},
		{"an overlap a second over the allowance for clock skew", of(func(p *sealv1alpha1.PurposeInfo) { p.OverlapSeconds = uint32(token.SealOverlap/time.Second) + 1 })},
		// The ring's own overlap (two minutes here) is longer than the allowance: the ring signs after its generation ends only within the
		// allowance, so the seal block's window must not run on for it.
		{"an overlap of the ring's own, longer than the allowance", of(func(p *sealv1alpha1.PurposeInfo) { p.OverlapSeconds = 120 })},
		{"an overlap of a day", of(func(p *sealv1alpha1.PurposeInfo) { p.OverlapSeconds = 86400 })},
	} {
		err := start(tc.edit)
		r, _ := refusal.Reason(err)
		if err == nil || connect.CodeOf(err) != connect.CodeFailedPrecondition || r != token.ReasonSealPurpose || !strings.Contains(err.Error(), wrappedName) {
			t.Errorf("%s: %v (%s)", tc.name, err, r)
		}
	}
	// What SealPurposes declares is taken, and so is any overlap up to the allowance, none included.
	if err := start(func(*sealv1alpha1.CapabilitiesResponse) {}); err != nil {
		t.Fatalf("a seal block that fits: %v", err)
	}
	if err := start(of(func(p *sealv1alpha1.PurposeInfo) { p.OverlapSeconds = uint32(token.SealOverlap / time.Second) })); err != nil {
		t.Fatalf("a seal block with the largest overlap allowed: %v", err)
	}
	if err := start(of(func(p *sealv1alpha1.PurposeInfo) { p.OverlapSeconds = 0 })); err != nil {
		t.Fatalf("a seal block with no overlap: %v", err)
	}
}

// SealPurposes declares a wrapped purpose to the seal block with the ring's interval and the clock-skew allowance as its overlap (not the
// ring's own), and SealRoot names the root that it opens under.
func TestSealPurposesDeclareTheWrappedPurposes(t *testing.T) {
	p := wrappedPurpose()
	p.Ring.Overlap = 90*time.Second + 500*time.Millisecond
	anchor := ringPurpose("ring-a", "ring-a", "ring-b")
	sps, err := token.SealPurposes([]token.Purpose{anchor, p})
	if err != nil {
		t.Fatal(err)
	}
	if len(sps) != 3 || sps[0].Name != "ring-a" || sps[0].Use != seal.UseSign || sps[1].Name != "ring-b" || sps[1].Use != seal.UseSign {
		t.Fatalf("the anchor's slots: %+v", sps)
	}
	w := sps[2]
	if w.Name != wrappedName || w.Use != seal.UseSignWrapped || w.Algorithm != purpose.ES256 || w.Class != seal.ClassWorking || w.Interval != 24*time.Hour || w.Overlap != token.SealOverlap {
		t.Fatalf("the wrapped purpose: %+v", w)
	}
	if root, err := token.SealRoot([]token.Purpose{anchor, p}); err != nil || root != wrappedRoot {
		t.Fatalf("the root: %q, %v", root, err)
	}
	if root, err := token.SealRoot([]token.Purpose{anchor}); err != nil || root != "" {
		t.Fatalf("the root of a host with no wrapped purpose: %q, %v", root, err)
	}
	other := wrappedPurpose()
	other.Name = "other-assertion"
	other.Ring.Wrapped.Root = "another-root"
	if _, err := token.SealRoot([]token.Purpose{p, other}); err == nil {
		t.Fatal("two roots in one seal block")
	}
	// The one rule of the context: 1024 octets of scope are taken, 1025 are not.
	long := wrappedPurpose()
	long.Ring.Wrapped.Scope = strings.Repeat("s", 1024)
	e := newWrapped(t, nil)
	fresh := func(o *token.Options) {
		o.Purposes, o.Items = []token.Purpose{long}, itemsClient(t, tokentest.NewItems())
	}
	if _, err := e.block(token.RoleMinter, e.mintRoot, fresh); err != nil {
		t.Fatalf("a scope of 1024 octets: %v", err)
	}
	if _, err := e.block(token.RoleServer, e.serveRoot, fresh); err != nil {
		t.Fatalf("a scope of 1024 octets, a server: %v", err)
	}
	long.Ring.Wrapped.Scope += "s"
	if _, err := e.block(token.RoleMinter, e.mintRoot, fresh); err == nil {
		t.Fatal("a scope of 1025 octets")
	}
}
