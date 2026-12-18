package seal_test

import (
	"context"
	"errors"
	"math"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"

	"github.com/truvity/atoom/blocks/seal"
	"github.com/truvity/atoom/blocks/seal/conformance"
	sealv1alpha1 "github.com/truvity/atoom/blocks/seal/gen/atoom/seal/v1alpha1"
	"github.com/truvity/atoom/common/refusal"
	"github.com/truvity/atoom/key/purpose"
)

func (p pair) revokeRequest() *sealv1alpha1.RevokeWrappedRequest {
	return &sealv1alpha1.RevokeWrappedRequest{Purpose: p.purpose, Scope: p.scope, Generation: p.generation, Kid: p.kid}
}

func (e *env) revokeWrapped(req *sealv1alpha1.RevokeWrappedRequest) error {
	_, err := e.client.RevokeWrapped(context.Background(), connect.NewRequest(req))
	return err
}

// A revoked pair is refused before the rules and the root are asked, whether or not it was open, and every other pair of the same purpose
// and scope still signs. The pair that was open is dropped from memory.
func TestRevokeWrappedRefusesThePairBeforeTheRulesAndTheRoot(t *testing.T) {
	rules := &countingRules{}
	e := startW(t, setup{purposes: wrappedOnly(nil), rules: rules})
	opened := e.mint(t, wsES256, "tenant-1", wGen)
	cold := e.mint(t, wsES256, "tenant-1", wGen)
	other := e.mint(t, wsES256, "tenant-1", wGen)
	if _, err := e.signWrapped(opened.request("x")); err != nil {
		t.Fatal(err)
	}
	if n := e.block.CachedPairs(); n != 1 {
		t.Fatalf("%d pairs cached, want 1", n)
	}

	if err := e.revokeWrapped(opened.revokeRequest()); err != nil {
		t.Fatal(err)
	}
	if err := e.revokeWrapped(cold.revokeRequest()); err != nil { // a pair that was never opened is refused too
		t.Fatal(err)
	}
	if n := e.block.CachedPairs(); n != 0 {
		t.Fatalf("%d pairs cached after the revocation, want 0", n)
	}
	opensBefore, rulesBefore := e.keys.root.decryptN.Load(), rules.n.Load()
	for name, p := range map[string]pair{"the pair that was open": opened, "the pair that was not": cold} {
		for range 2 {
			res, err := e.signWrapped(p.request("x"))
			wantRefusal(t, name, err, connect.CodeFailedPrecondition, seal.ReasonRevoked, "kid")
			if res != nil {
				t.Fatal("a refusal that carries a signature")
			}
		}
	}
	if n := e.keys.root.decryptN.Load() - opensBefore; n != 0 {
		t.Fatalf("%d Decrypt calls for a revoked pair, want 0", n)
	}
	if n := rules.n.Load() - rulesBefore; n != 0 {
		t.Fatalf("the rules were asked %d times for a revoked pair, want 0", n)
	}

	// Another kid of the same purpose, scope and generation signs, and so does the same scope of another purpose.
	res, err := e.signWrapped(other.request("x"))
	if err != nil {
		t.Fatal(err)
	}
	verify(t, other.pub, purpose.ES256, "x", res)
	// The pair that was revoked is the pair of that scope: the same kid named under another scope is another pair, and is refused by the
	// blob (it opens only under its own context), not by the set.
	moved := opened
	moved.scope = "tenant-2"
	_, err = e.signWrapped(moved.request("x"))
	if r, _ := refusal.Reason(err); r == seal.ReasonRevoked {
		t.Fatalf("a kid under another scope is refused as revoked: %v", err)
	}
}

// The rules are asked for the operation revoke_wrapped with the purpose, the scope, the generation and the kid, and a refusal of theirs
// refuses the call with nothing dropped and nothing stored.
func TestRevokeWrappedAsksTheRules(t *testing.T) {
	var mu sync.Mutex
	var asked []seal.Request
	var deny atomic.Bool
	rules := seal.RulesFunc(func(_ context.Context, r seal.Request) (seal.Decision, error) {
		if r.Op == seal.OpRevokeWrapped {
			mu.Lock()
			asked = append(asked, r)
			mu.Unlock()
			if deny.Load() {
				return seal.Decision{}, errors.New("not you")
			}
		}
		return seal.Decision{}, nil
	})
	e := startW(t, setup{purposes: wrappedOnly(nil), rules: rules})
	p := e.mint(t, wsES256, "tenant-1", wGen)
	if _, err := e.signWrapped(p.request("x")); err != nil {
		t.Fatal(err)
	}

	deny.Store(true)
	req := p.revokeRequest()
	req.Authorization = []byte("proof")
	wantRefusal(t, "the rules refuse", e.revokeWrapped(req), connect.CodePermissionDenied, seal.ReasonRule, "purpose")
	if n := e.block.CachedPairs(); n != 1 {
		t.Fatalf("%d pairs cached after a refused revocation, want 1: nothing is dropped", n)
	}
	if n := e.block.RevokedCount(); n != 0 {
		t.Fatalf("%d pairs in the set after a refused revocation, want 0", n)
	}
	if _, err := e.signWrapped(p.request("x")); err != nil {
		t.Fatalf("the pair after a refused revocation: %v", err)
	}
	if n := e.keys.root.decryptN.Load(); n != 1 {
		t.Fatalf("%d opens, want 1: the pair stayed cached", n)
	}

	deny.Store(false)
	if err := e.revokeWrapped(req); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(asked) != 2 {
		t.Fatalf("the rules were asked %d times, want 2", len(asked))
	}
	q := asked[1]
	if string(q.Op) != "revoke_wrapped" || q.Purpose != wsES256 || q.Scope != "tenant-1" || q.PairGeneration != wGen || q.KeyID != p.kid ||
		string(q.Authorization) != "proof" {
		t.Fatalf("what the rules were asked: %+v", q)
	}
}

// The form of the call is checked before the rules are asked, by the rules of SignWrapped.
func TestRevokeWrappedRefusals(t *testing.T) {
	rules := &countingRules{}
	e := startW(t, setup{rules: rules})
	p := e.mint(t, wsES256, "tenant-1", wGen)
	with := func(edit func(*sealv1alpha1.RevokeWrappedRequest)) error {
		r := p.revokeRequest()
		edit(r)
		return e.revokeWrapped(r)
	}
	wantRefusal(t, "no purpose", with(func(r *sealv1alpha1.RevokeWrappedRequest) { r.Purpose = "" }), connect.CodeInvalidArgument, seal.ReasonPurpose, "purpose")
	wantRefusal(t, "not a wrapped purpose", with(func(r *sealv1alpha1.RevokeWrappedRequest) { r.Purpose = conformance.PurposeSeal }), connect.CodeInvalidArgument, seal.ReasonPurpose, "purpose")
	wantRefusal(t, "no scope", with(func(r *sealv1alpha1.RevokeWrappedRequest) { r.Scope = "" }), connect.CodeInvalidArgument, seal.ReasonContext, "scope")
	wantRefusal(t, "a scope over 1024 octets", with(func(r *sealv1alpha1.RevokeWrappedRequest) { r.Scope = strings.Repeat("a", 1025) }), connect.CodeInvalidArgument, seal.ReasonContext, "scope")
	wantRefusal(t, "a kid of no form", with(func(r *sealv1alpha1.RevokeWrappedRequest) { r.Kid = "short" }), connect.CodeFailedPrecondition, seal.ReasonKey, "kid")
	wantRefusal(t, "a generation of no window", with(func(r *sealv1alpha1.RevokeWrappedRequest) { r.Generation = math.MaxUint64 }), connect.CodeFailedPrecondition, seal.ReasonGeneration, "generation")
	if n := rules.n.Load(); n != 0 {
		t.Fatalf("the rules were asked %d times for calls of no form", n)
	}
	if n := e.block.RevokedCount(); n != 0 {
		t.Fatalf("%d pairs in the set after refusals", n)
	}
}

// A generation further ahead than the next one (and the purpose's overlap, a clock-skew allowance) is refused as a generation and stores
// nothing: a ring makes its pairs at most one generation ahead, and a far-future generation's window would keep its entry in the set for
// as long as that window lasts, so that the set grew with every such call.
func TestRevokeWrappedRefusesAGenerationBeyondTheNext(t *testing.T) {
	rules := &countingRules{}
	e := startW(t, setup{purposes: wrappedOnly(func(p *seal.Purpose) { p.Overlap = 0 }), rules: rules})
	p := e.mint(t, wsES256, "tenant-1", wGen)
	with := func(gen uint64) error {
		r := p.revokeRequest()
		r.Generation = gen
		return e.revokeWrapped(r)
	}
	for name, gen := range map[string]uint64{
		"two generations ahead":     wGen + 2,
		"a generation near the end": uint64(math.MaxInt64 / seal.DefaultInterval.Milliseconds()), //nolint:gosec // a positive quotient
		"a generation of 1e11":      100_000_000_000,
	} {
		wantRefusal(t, name, with(gen), connect.CodeFailedPrecondition, seal.ReasonGeneration, "generation")
	}
	if n := rules.n.Load(); n != 0 {
		t.Fatalf("the rules were asked %d times for a generation beyond the next", n)
	}
	if n := e.block.RevokedCount(); n != 0 {
		t.Fatalf("%d pairs in the set after refusals, want 0", n)
	}
	// The current generation and the next one (made ahead) are taken.
	for _, gen := range []uint64{wGen, wGen + 1} {
		if err := with(gen); err != nil {
			t.Fatalf("generation %d: %v", gen-wGen, err)
		}
	}
	if n := e.block.RevokedCount(); n != 2 {
		t.Fatalf("%d pairs in the set, want 2", n)
	}
}

// A refusal ends where its generation's window ends, which is where SignWrapped's own refusal begins, so the set holds only the windows
// that are open: an entry whose window has ended goes at the next revocation, with no job. A revocation of a generation whose window has
// ended is accepted and keeps nothing, and one of a generation that has not started is kept.
func TestRevokeWrappedRefusalEndsWithTheWindow(t *testing.T) {
	var offset atomic.Int64
	at := func(t time.Time) { offset.Store(int64(t.Sub(wClock))) }
	e := startW(t, setup{purposes: wrappedOnly(nil), now: func() time.Time { return wClock.Add(time.Duration(offset.Load())) }})
	day := seal.DefaultInterval
	// The window of wGen is its day and the overlap of a day.
	end := time.UnixMilli(int64(wGen) * day.Milliseconds()).Add(2 * day) //nolint:gosec // a day number of 2026
	cur := e.mint(t, wsES256, "tenant-1", wGen)
	ahead := e.mint(t, wsES256, "tenant-1", wGen+1) // made ahead: not started
	if err := e.revokeWrapped(cur.revokeRequest()); err != nil {
		t.Fatal(err)
	}
	if err := e.revokeWrapped(ahead.revokeRequest()); err != nil {
		t.Fatalf("a generation that has not started: %v", err)
	}
	if n := e.block.RevokedCount(); n != 2 {
		t.Fatalf("%d pairs in the set, want 2", n)
	}

	at(end.Add(-time.Millisecond))
	_, err := e.signWrapped(cur.request("x"))
	wantRefusal(t, "a millisecond before the end of the window", err, connect.CodeFailedPrecondition, seal.ReasonRevoked, "kid")

	at(end)
	_, err = e.signWrapped(cur.request("x"))
	wantRefusal(t, "at the end of the window", err, connect.CodeFailedPrecondition, seal.ReasonGeneration, "generation")
	if n := e.block.RevokedCount(); n != 2 {
		t.Fatalf("%d pairs in the set, want 2: nothing cleans it but the next revocation", n)
	}
	// The next revocation removes the entry whose window ended and keeps the one that is open.
	later := e.mint(t, wsES256, "tenant-1", wGen+1)
	if err := e.revokeWrapped(later.revokeRequest()); err != nil {
		t.Fatal(err)
	}
	if n := e.block.RevokedCount(); n != 2 {
		t.Fatalf("%d pairs in the set, want 2 (the pair of the generation that ended is gone)", n)
	}
	// A revocation of a generation whose window has ended is accepted, and keeps nothing.
	if err := e.revokeWrapped(cur.revokeRequest()); err != nil {
		t.Fatalf("a generation whose window has ended: %v", err)
	}
	if n := e.block.RevokedCount(); n != 2 {
		t.Fatalf("%d pairs in the set, want 2: an ended window keeps nothing", n)
	}
	// The pair of the generation that started is still refused.
	_, err = e.signWrapped(ahead.request("x"))
	wantRefusal(t, "the revoked pair of the generation that started", err, connect.CodeFailedPrecondition, seal.ReasonRevoked, "kid")
}

// A RevokeWrapped that lands while the pair is being opened keeps the pair out of the cache: the call that was opening it is refused as
// stale, nothing is cached, and the next call is refused as revoked with no further open. A revocation of another pair leaves the open
// alone.
func TestRevokeWrappedKeepsNothingFromAnOpenThatIsUnderWay(t *testing.T) {
	for _, tc := range []struct {
		name  string
		other bool // revoke another pair of the scope
	}{
		{"the pair that is being opened", false},
		{"another pair", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := startW(t, setup{purposes: wrappedOnly(nil)})
			p := e.mint(t, wsES256, "tenant-1", wGen)
			victim := p
			if tc.other {
				victim = e.mint(t, wsES256, "tenant-1", wGen)
			}
			entered, release := e.keys.root.hold()
			t.Cleanup(release)
			done := make(chan error, 1)
			go func() {
				_, err := e.signWrapped(p.request("x"))
				done <- err
			}()
			select {
			case <-entered:
			case <-time.After(10 * time.Second):
				t.Fatal("the open did not reach the root")
			}
			if err := e.revokeWrapped(victim.revokeRequest()); err != nil {
				t.Fatal(err)
			}
			release()
			var err error
			select {
			case err = <-done:
			case <-time.After(10 * time.Second):
				t.Fatal("the call did not end")
			}
			if tc.other {
				if err != nil {
					t.Fatal(err)
				}
				if n := e.block.CachedPairs(); n != 1 {
					t.Fatalf("%d pairs cached, want 1: the revocation of another pair left the open alone", n)
				}
				return
			}
			wantRefusal(t, "the open that was overtaken", err, connect.CodeUnavailable, seal.ReasonStale, "")
			if n := e.block.CachedPairs(); n != 0 {
				t.Fatalf("%d pairs cached after the revocation of the pair that was being opened, want 0", n)
			}
			opens := e.keys.root.decryptN.Load()
			_, err = e.signWrapped(p.request("x"))
			wantRefusal(t, "the next call", err, connect.CodeFailedPrecondition, seal.ReasonRevoked, "kid")
			if n := e.keys.root.decryptN.Load(); n != opens {
				t.Fatalf("%d more opens after the revocation, want 0", n-opens)
			}
		})
	}
}

// A revocation also lands between the lookup of the cache and the use of the entry: the call goes round again and is refused.
func TestRevokeWrappedBetweenTheLookupAndTheUse(t *testing.T) {
	e := startW(t, setup{purposes: wrappedOnly(nil)})
	p := e.mint(t, wsES256, "tenant-1", wGen)
	if _, err := e.signWrapped(p.request("x")); err != nil {
		t.Fatal(err)
	}
	var once sync.Once
	e.block.SetAfterGet(func() {
		once.Do(func() {
			if err := e.revokeWrapped(p.revokeRequest()); err != nil {
				t.Error(err)
			}
		})
	})
	_, err := e.signWrapped(p.request("x"))
	wantRefusal(t, "a revocation between the lookup and the use", err, connect.CodeFailedPrecondition, seal.ReasonRevoked, "kid")
	if n := e.keys.root.decryptN.Load(); n != 1 {
		t.Fatalf("%d opens, want 1", n)
	}
}

// The order the two calls rely on is pinned from both sides. SignWrapped reads the wipe epoch before it checks the set of the revoked, and
// RevokeWrapped puts the pair in the set before it moves the epoch: a sign that read the epoch after the move then sees the set, and one
// that read it before is made stale by the move. Either order reversed leaves a sign that no check catches. The tests land the other call
// exactly between the two steps, which no ordinary run does.

// A RevokeWrapped that lands between the read of the epoch and the check of the set is seen by the check. With the check first, the sign
// would pass it, read the epoch after the revocation moved it, and sign with a pair that the revocation had already refused.
func TestRevokeWrappedBetweenTheEpochAndTheSetCheckIsSeen(t *testing.T) {
	e := startW(t, setup{purposes: wrappedOnly(nil)})
	p := e.mint(t, wsES256, "tenant-1", wGen)
	var once sync.Once
	e.block.SetAfterEpoch(func() {
		once.Do(func() {
			if err := e.revokeWrapped(p.revokeRequest()); err != nil {
				t.Error(err)
			}
		})
	})
	res, err := e.signWrapped(p.request("x"))
	wantRefusal(t, "a revocation between the epoch and the set check", err, connect.CodeFailedPrecondition, seal.ReasonRevoked, "kid")
	if res != nil {
		t.Fatal("a refusal that carries a signature")
	}
	if n := e.keys.root.decryptN.Load(); n != 0 {
		t.Fatalf("%d opens, want 0: the pair was refused before the root was asked", n)
	}
	if n := e.block.CachedPairs(); n != 0 {
		t.Fatalf("%d pairs cached, want 0", n)
	}
}

// A SignWrapped that runs between the put in the set and the move of the epoch is refused by the set. With the epoch moved first, the sign
// would read the new epoch, find the set empty, open the pair and keep it, and no later step of the revocation would make it stale.
func TestSignWrappedBetweenTheSetAndTheEpochMoveIsRefused(t *testing.T) {
	e := startW(t, setup{purposes: wrappedOnly(nil)})
	p := e.mint(t, wsES256, "tenant-1", wGen)
	type outcome struct {
		res *sealv1alpha1.SignWrappedResponse
		err error
	}
	got := make(chan outcome, 1) // the seam runs on the server's goroutine: the channel carries the result back
	var once sync.Once
	e.block.SetBetweenRevoke(func() {
		once.Do(func() {
			res, err := e.signWrapped(p.request("x"))
			got <- outcome{res, err}
		})
	})
	if err := e.revokeWrapped(p.revokeRequest()); err != nil {
		t.Fatal(err)
	}
	var o outcome
	select {
	case o = <-got:
	default:
		t.Fatal("the seam between the two steps of the revocation was not reached")
	}
	wantRefusal(t, "a sign between the set and the epoch move", o.err, connect.CodeFailedPrecondition, seal.ReasonRevoked, "kid")
	if o.res != nil {
		t.Fatal("a refusal that carries a signature")
	}
	if n := e.block.CachedPairs(); n != 0 {
		t.Fatalf("%d pairs cached, want 0", n)
	}
}

// The call is on the wire: Capabilities of a host with no wrapped purpose still serves it, and it refuses every purpose that is not a
// wrapped one.
func TestRevokeWrappedIsRefusedOnAHostWithNoWrappedPurpose(t *testing.T) {
	e := start(t, setup{})
	err := e.revokeWrapped(&sealv1alpha1.RevokeWrappedRequest{Purpose: "ws", Scope: "s", Generation: 1, Kid: strings.Repeat("A", 43)})
	wantRefusal(t, "no wrapped purpose declared", err, connect.CodeInvalidArgument, seal.ReasonPurpose, "purpose")
}
