package token_test

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"

	"github.com/truvity/atoom/blocks/seal"
	sealv1alpha1 "github.com/truvity/atoom/blocks/seal/gen/atoom/seal/v1alpha1"
	"github.com/truvity/atoom/blocks/seal/gen/atoom/seal/v1alpha1/sealv1alpha1connect"
	"github.com/truvity/atoom/blocks/token"
	tokenv1alpha1 "github.com/truvity/atoom/blocks/token/gen/atoom/token/v1alpha1"
	"github.com/truvity/atoom/blocks/token/gen/atoom/token/v1alpha1/tokenv1alpha1connect"
	"github.com/truvity/atoom/key/purpose"
)

// revokes are the RevokeWrapped calls that the seal hosts' rules were asked for.
func (r *signRules) revokes() []seal.Request {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []seal.Request
	for _, q := range r.reqs {
		if q.Op == seal.OpRevokeWrapped {
			out = append(out, q)
		}
	}
	return out
}

// serverOn starts another server over a seal block of its own, so that a test can reach that seal block directly, as a holder of a blob
// would.
func (e *wrappedEnv) serverOn() (tokenv1alpha1connect.TokenServiceClient, sealv1alpha1connect.SealServiceClient) {
	e.t.Helper()
	host, err := e.sealHost(e.serveRoot, []token.Purpose{e.purpose})
	if err != nil {
		e.t.Fatal(err)
	}
	srv, err := e.block(token.RoleServer, e.serveRoot, func(o *token.Options) { o.Seal = host })
	if err != nil {
		e.t.Fatal(err)
	}
	return srv, host
}

// signAround asks the seal block to sign with the pair of a ring key, as a holder of its blob does, without the token block.
func signAround(host sealv1alpha1connect.SealServiceClient, k *tokenv1alpha1.RingKey) error {
	_, err := host.SignWrapped(context.Background(), connect.NewRequest(&sealv1alpha1.SignWrappedRequest{
		Purpose: wrappedName, Scope: wrappedScope, Domain: token.RootDomain, Installation: wrappedInst, Generation: k.GetGeneration(),
		Blob: k.GetWrappedBlob(), Kid: k.GetKid(), Algorithm: purpose.ES256, Content: []byte("x"),
	}))
	return err
}

func (e *wrappedEnv) revoke(c tokenv1alpha1connect.TokenServiceClient, kid string) error {
	_, err := c.Revoke(context.Background(), connect.NewRequest(&tokenv1alpha1.RevokeRequest{Purpose: wrappedName, Kid: kid}))
	return err
}

// A Revoke of a wrapped pair reaches the seal block: the pair is dropped from its memory and refused, so a holder of the blob that asks the
// seal block to sign is refused with no Decrypt, on the instance that was told and on another that learns of it from the ring.
func TestRevokeOfAWrappedPairReachesTheSealBlock(t *testing.T) {
	rules := &signRules{}
	e := newWrappedRules(t, nil, rules)
	pair := e.ring().GetKeys()[0] // as the minter made it, with its blob
	srv, host := e.serverOn()
	other, otherHost := e.serverOn()
	for _, c := range []tokenv1alpha1connect.TokenServiceClient{srv, other} {
		if _, err := e.sign(c); err != nil {
			t.Fatal(err)
		}
	}
	for _, h := range []sealv1alpha1connect.SealServiceClient{host, otherHost} {
		if err := signAround(h, pair); err != nil {
			t.Fatalf("a holder of the blob before the revocation: %v", err)
		}
	}
	opened := e.serveRoot.Decrypts.Load()

	if err := e.revoke(srv, pair.GetKid()); err != nil {
		t.Fatal(err)
	}
	asked := rules.revokes()
	if len(asked) != 1 {
		t.Fatalf("the seal host's rules were asked %d times for a RevokeWrapped, want 1", len(asked))
	}
	if q := asked[0]; q.Purpose != wrappedName || q.Scope != wrappedScope || q.PairGeneration != pair.GetGeneration() || q.KeyID != pair.GetKid() {
		t.Fatalf("what the seal host's rules were asked: %+v", q)
	}
	var told bool
	for _, ev := range e.events {
		told = told || (ev.Action == token.EventSealRevoke && ev.Kid == pair.GetKid() && ev.Reason == "")
	}
	if !told {
		t.Fatal("no fact of the call to the seal block")
	}

	// The token block names the pair no more, and the seal block refuses it whoever asks: no Decrypt for it.
	_, err := e.sign(srv)
	wantRefusal(t, err, connect.CodeUnavailable, token.ReasonNotActive)
	err = signAround(host, pair)
	wantRefusal(t, err, connect.CodeFailedPrecondition, seal.ReasonRevoked)
	if n := e.serveRoot.Decrypts.Load() - opened; n != 0 {
		t.Fatalf("%d Decrypt calls after the revocation, want 0", n)
	}

	// The other instance holds the pair opened and was not called. Its next read of the ring finds the pair revoked and tells its seal
	// block, once.
	if err := signAround(otherHost, pair); err != nil {
		t.Fatalf("the instance that was not told, before it reads the ring: %v", err)
	}
	e.reconcile(other)
	e.reconcile(other)
	if n := len(rules.revokes()); n != 2 {
		t.Fatalf("%d RevokeWrapped calls in all, want 2: one for each seal block", n)
	}
	err = signAround(otherHost, pair)
	wantRefusal(t, err, connect.CodeFailedPrecondition, seal.ReasonRevoked)
	if n := e.serveRoot.Decrypts.Load() - opened; n != 0 {
		t.Fatalf("%d Decrypt calls after the revocation, want 0", n)
	}
}

// A retirement reaches the seal block too: a server that reads the ring and finds a pair retiring tells its seal block, once, and a pair
// whose window in the seal block has ended is left alone.
func TestRetiringAWrappedPairReachesTheSealBlock(t *testing.T) {
	rules := &signRules{}
	// An overlap shorter than the seal block's own, so that the pair retires inside the seal block's window.
	e := newWrappedRules(t, func(p *token.Purpose) { p.Ring.Overlap = time.Second }, rules)
	old := e.ring().GetKeys()[0]
	srv, host := e.serverOn()
	if _, err := e.sign(srv); err != nil {
		t.Fatal(err)
	}
	// Midnight: the next generation, made ahead, is active; the old pair is still inside the ring's overlap and the seal block's window.
	e.clock.add(11*time.Hour + 40*time.Minute)
	e.reconcile(e.minter)
	e.clock.add(20 * time.Minute)
	e.reconcile(srv)
	if got := e.states(old.GetGeneration()); got != "g0:active g1:active" {
		t.Fatalf("at midnight the ring is %q", got)
	}
	if err := signAround(host, old); err != nil {
		t.Fatalf("an active pair is not refused: %v", err)
	}
	if n := len(rules.revokes()); n != 0 {
		t.Fatalf("%d RevokeWrapped calls for a pair that is active", n)
	}
	opened := e.serveRoot.Decrypts.Load()

	// The overlap ends: the pair retires, and the server that reads the ring tells the seal block.
	e.clock.add(time.Second)
	e.reconcile(srv)
	if got := e.states(old.GetGeneration()); got != "g0:retiring g1:active" {
		t.Fatalf("after the overlap the ring is %q", got)
	}
	asked := rules.revokes()
	if len(asked) != 1 || asked[0].KeyID != old.GetKid() || asked[0].PairGeneration != old.GetGeneration() || asked[0].Purpose != wrappedName {
		t.Fatalf("the seal host's rules were asked %+v, want one RevokeWrapped for the retired pair", asked)
	}
	err := signAround(host, old)
	wantRefusal(t, err, connect.CodeFailedPrecondition, seal.ReasonRevoked)
	if n := e.serveRoot.Decrypts.Load() - opened; n != 0 {
		t.Fatalf("%d Decrypt calls for a retired pair, want 0", n)
	}
	for range 3 {
		e.reconcile(srv)
		if _, err := e.sign(srv); err != nil {
			t.Fatal(err)
		}
	}
	if n := len(rules.revokes()); n != 1 {
		t.Fatalf("%d RevokeWrapped calls after more reads of the ring, want 1: once for each pair in a process", n)
	}

	// A server that starts after the seal block's window of the pair ended finds it retiring and asks nothing: the seal block refuses a
	// generation outside its window already.
	e.clock.add(time.Minute)
	e.serverOn()
	if n := len(rules.revokes()); n != 1 {
		t.Fatalf("%d RevokeWrapped calls for a pair whose window had ended, want 1", n)
	}
}

// A seal block that does not take the RevokeWrapped fails the Revoke: the ring has the revocation, and the call is not a success until
// the seal block has it. A Revoke made again, when the seal block allows it, takes.
func TestASealRefusalOfRevokeWrappedFailsTheRevoke(t *testing.T) {
	var deny atomic.Bool
	rules := seal.RulesFunc(func(_ context.Context, r seal.Request) (seal.Decision, error) {
		if r.Op == seal.OpRevokeWrapped && deny.Load() {
			return seal.Decision{}, errors.New("not you")
		}
		return seal.Decision{}, nil
	})
	e := newWrappedRules(t, nil, rules)
	pair := e.ring().GetKeys()[0]
	srv, host := e.serverOn()
	if _, err := e.sign(srv); err != nil {
		t.Fatal(err)
	}

	deny.Store(true)
	err := e.revoke(srv, pair.GetKid())
	wantRefusal(t, err, connect.CodePermissionDenied, seal.ReasonRule)
	var failed bool
	for _, ev := range e.events {
		failed = failed || (ev.Action == token.EventSealRevoke && ev.Kid == pair.GetKid() && ev.Reason == seal.ReasonRule)
	}
	if !failed {
		t.Fatal("no fact of the call that the seal block refused")
	}
	// The ring has it revoked, and the token block signs with it no more; the seal block, which did not take the call, still signs.
	if got := e.states(pair.GetGeneration()); got != "g0:revoked" {
		t.Fatalf("the ring is %q", got)
	}
	if err := signAround(host, pair); err != nil {
		t.Fatalf("the seal block that did not take the call: %v", err)
	}

	deny.Store(false)
	if err := e.revoke(srv, pair.GetKid()); err != nil {
		t.Fatalf("the Revoke made again: %v", err)
	}
	err = signAround(host, pair)
	wantRefusal(t, err, connect.CodeFailedPrecondition, seal.ReasonRevoked)
}
