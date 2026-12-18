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

// A retirement reaches the seal block too: a server that reads the ring and finds a pair retiring inside its seal window (here, a pair
// whose not_before was changed in the item, which retires at once) tells its seal block, once, and a pair whose window in the seal block
// has ended is left alone. A pair that retires at the turn of the generation does so only once its seal window has ended (it is held
// active for token.SealOverlap after its end, for a node whose clock is behind), so the seal block refuses its generation already and no
// call is made for it.
func TestRetiringAWrappedPairReachesTheSealBlock(t *testing.T) {
	rules := &signRules{}
	e := newWrappedRules(t, func(p *token.Purpose) { p.Ring.Overlap = time.Second }, rules)
	old := e.ring().GetKeys()[0]
	srv, host := e.serverOn()
	if _, err := e.sign(srv); err != nil {
		t.Fatal(err)
	}
	if err := signAround(host, old); err != nil {
		t.Fatalf("an active pair is not refused: %v", err)
	}
	if n := len(rules.revokes()); n != 0 {
		t.Fatalf("%d RevokeWrapped calls for a pair that is active", n)
	}
	opened := e.serveRoot.Decrypts.Load()

	// The pair's not_before is changed in the item: it retires at once, inside its generation, and the server that reads the ring tells
	// the seal block.
	e.rewriteRing(func(st *tokenv1alpha1.RingState) { st.Keys[0].NotBeforeUnixMs++ })
	e.reconcile(srv)
	if got := e.states(old.GetGeneration()); got != "g0:retiring" {
		t.Fatalf("after the change the ring is %q", got)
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
	// The minter replaces the pair under the same generation.
	e.reconcile(e.minter)
	for range 3 {
		e.reconcile(srv)
		if _, err := e.sign(srv); err != nil {
			t.Fatal(err)
		}
	}
	if n := len(rules.revokes()); n != 1 {
		t.Fatalf("%d RevokeWrapped calls after more reads of the ring, want 1: once for each pair in a process", n)
	}

	// The turn of the generation: the replacement stays active past the ring's overlap of a second, until its seal window ends, and then
	// retires with no call to the seal block, which refuses its generation already.
	e.clock.add(11*time.Hour + 40*time.Minute)
	e.reconcile(e.minter)
	e.clock.add(20*time.Minute + time.Second)
	e.reconcile(srv)
	if got := e.states(old.GetGeneration()); got != "g0:dropped g0:active g1:active" {
		t.Fatalf("a second after midnight the ring is %q, want the replacement still active", got)
	}
	e.clock.add(token.SealOverlap)
	e.reconcile(srv)
	if got := e.states(old.GetGeneration()); got != "g0:dropped g0:retiring g1:active" {
		t.Fatalf("after the seal overlap the ring is %q", got)
	}
	if n := len(rules.revokes()); n != 1 {
		t.Fatalf("%d RevokeWrapped calls for a pair that retired at the end of its seal window, want 1", n)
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

// A Revoke whose write of the ring fails still tells the seal block to refuse the pair, and then fails with the ring's error: a holder of
// the blob is refused at once, and the Revoke made again when the store writes records it in the ring.
func TestARevokeWhoseRingWriteFailsStillReachesTheSealBlock(t *testing.T) {
	rules := &signRules{}
	e := newWrappedRules(t, nil, rules)
	pair := e.ring().GetKeys()[0]
	srv, host := e.serverOn()
	if _, err := e.sign(srv); err != nil {
		t.Fatal(err)
	}
	opened := e.serveRoot.Decrypts.Load()

	e.items.FailWrites.Store(true)
	err := e.revoke(srv, pair.GetKid())
	wantRefusal(t, err, connect.CodeUnavailable, token.ReasonRing)
	if n := len(rules.revokes()); n != 1 {
		t.Fatalf("%d RevokeWrapped calls for a Revoke whose ring write failed, want 1", n)
	}
	wantRefusal(t, signAround(host, pair), connect.CodeFailedPrecondition, seal.ReasonRevoked)
	if n := e.serveRoot.Decrypts.Load() - opened; n != 0 {
		t.Fatalf("%d Decrypt calls after the revocation, want 0", n)
	}
	if got := e.states(pair.GetGeneration()); got != "g0:active" {
		t.Fatalf("the ring is %q: the write failed, so it does not have the revocation yet", got)
	}

	// The store writes again: the Revoke made again records the revocation.
	e.items.FailWrites.Store(false)
	if err := e.revoke(srv, pair.GetKid()); err != nil {
		t.Fatal(err)
	}
	if got := e.states(pair.GetGeneration()); got != "g0:revoked" {
		t.Fatalf("the ring is %q after the Revoke made again", got)
	}
}

// sealRevokeReasons are the reasons of the facts of the calls to the seal block's RevokeWrapped for a kid, in order: "" is a call that the
// seal block took.
func (e *wrappedEnv) sealRevokeReasons(kid string) []string {
	var out []string
	for _, ev := range e.events {
		if ev.Action == token.EventSealRevoke && ev.Kid == kid {
			out = append(out, ev.Reason)
		}
	}
	return out
}

// A retirement that the seal host's rules keep refusing is asked again with a wait that doubles from a second to a minute, by the block's
// clock, and not at every read of the ring; the fact is made at the first failure and when the wait reaches the minute, once, and not for
// a read that the wait skips. When the rules let it through the call is made, the pair is refused, and nothing is asked again.
func TestAPersistentDenialOfARetirementIsAskedAgainWithABackoff(t *testing.T) {
	var asked atomic.Int64
	var deny atomic.Bool
	deny.Store(true)
	rules := seal.RulesFunc(func(_ context.Context, r seal.Request) (seal.Decision, error) {
		if r.Op == seal.OpRevokeWrapped {
			asked.Add(1)
			if deny.Load() {
				return seal.Decision{}, errors.New("not you")
			}
		}
		return seal.Decision{}, nil
	})
	e := newWrappedRules(t, nil, rules)
	pair := e.ring().GetKeys()[0]
	srv, host := e.serverOn()
	if _, err := e.sign(srv); err != nil {
		t.Fatal(err)
	}
	// The minter revokes the pair: it has no seal block, so the call to the seal block is the server's, at its next read of the ring.
	if err := e.revoke(e.minter, pair.GetKid()); err != nil {
		t.Fatal(err)
	}
	wantCalls := func(what string, want int64) {
		t.Helper()
		if got := asked.Load(); got != want {
			t.Fatalf("%s: the seal host's rules were asked %d times for a RevokeWrapped, want %d", what, got, want)
		}
	}

	// The first read after the revocation makes the call, and the reads of the same moment make none.
	e.reconcile(srv)
	wantCalls("the first read", 1)
	for range 5 {
		e.reconcile(srv)
		_, _ = e.sign(srv) // a Sign reads the ring as well
	}
	wantCalls("five more reads at the same moment", 1)

	// The wait doubles: 1, 2, 4, 8, 16, 32 seconds and then 60 for as long as the rules refuse. A read a millisecond short of it makes no
	// call, and one at it makes the next.
	calls := int64(1)
	for _, wait := range []time.Duration{1, 2, 4, 8, 16, 32, 60, 60, 60} {
		wait *= time.Second
		e.clock.add(wait - time.Millisecond)
		e.reconcile(srv)
		wantCalls("a read a millisecond before the wait ends", calls)
		e.clock.add(time.Millisecond)
		e.reconcile(srv)
		calls++
		wantCalls("a read when the wait ends", calls)
	}
	// One fact for the first failure and one for the failure that brought the wait to the cap, with the seal host's reason: none for the
	// failures between, and none for a read that the wait skipped.
	if got := e.sealRevokeReasons(pair.GetKid()); len(got) != 2 || got[0] != seal.ReasonRule || got[1] != seal.ReasonRule {
		t.Fatalf("the facts of the calls to the seal block are %q, want two refusals by the rules", got)
	}
	// The pair is not refused in the seal block, which was never told.
	if err := signAround(host, pair); err != nil {
		t.Fatalf("a seal block that was never told: %v", err)
	}

	// The rules let the call through: the next call after the wait takes, the fact has no reason, and the pair is refused.
	deny.Store(false)
	e.clock.add(time.Minute - time.Millisecond)
	e.reconcile(srv)
	wantCalls("a read before the wait ends", calls)
	e.clock.add(time.Millisecond)
	e.reconcile(srv)
	calls++
	wantCalls("the read that takes", calls)
	if got := e.sealRevokeReasons(pair.GetKid()); len(got) != 3 || got[2] != "" {
		t.Fatalf("the facts of the calls to the seal block are %q, want a third with no reason", got)
	}
	wantRefusal(t, signAround(host, pair), connect.CodeFailedPrecondition, seal.ReasonRevoked)

	// Nothing is asked again, however long the pair stays in the ring.
	for range 3 {
		e.clock.add(time.Minute)
		e.reconcile(srv)
	}
	wantCalls("reads after the call took", calls)
	if got := len(e.sealRevokeReasons(pair.GetKid())); got != 3 {
		t.Fatalf("%d facts, want 3", got)
	}
}
