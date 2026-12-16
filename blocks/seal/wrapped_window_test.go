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
	keyv1alpha1 "github.com/truvity/atoom/key/gen/atoom/key/v1alpha1"
	"github.com/truvity/atoom/key/purpose"
)

// countingRules counts the calls it is asked for and refuses those that deny names, with an error of its own.
type countingRules struct {
	n    atomic.Int64
	deny func(r seal.Request) error
}

func (c *countingRules) Decide(_ context.Context, r seal.Request) (seal.Decision, error) {
	c.n.Add(1)
	if c.deny != nil {
		if err := c.deny(r); err != nil {
			return seal.Decision{}, err
		}
	}
	return seal.Decision{}, nil
}

// wrappedOnly declares one wrapped purpose, wsES256, and nothing else: no seal or mac purpose, so that an Erase has no wrap to find. The
// default has an overlap of a day, as wrappedPurposes; change may set another.
func wrappedOnly(change func(*seal.Purpose)) []seal.Purpose {
	p := seal.Purpose{Name: wsES256, Use: seal.UseSignWrapped, Algorithm: purpose.ES256, Class: seal.ClassWorking, Overlap: 24 * time.Hour}
	if change != nil {
		change(&p)
	}
	return []seal.Purpose{p}
}

func (e *env) eraseScope(t *testing.T, scope string, purposes ...string) error {
	t.Helper()
	_, err := e.client.Erase(context.Background(), connect.NewRequest(&sealv1alpha1.EraseRequest{Scope: scope, Purposes: purposes}))
	return err
}

// A pair signs only inside the window of its generation, which the generation and the purpose's interval and overlap fix and nothing the
// caller says: from the start of the generation to its end plus the overlap. Outside it the call is refused before the rules and the root.
func TestSignWrappedSignsOnlyInsideTheWindowOfItsGeneration(t *testing.T) {
	rules := &countingRules{}
	e := startW(t, setup{rules: rules})
	for _, tc := range []struct {
		name string
		gen  uint64
		ok   bool
	}{
		{"the current generation", wGen, true},
		{"the one before it, inside its overlap", wGen - 1, true},
		{"the one before that, retired", wGen - 2, false},
		{"generation 0", 0, false},
		{"the next one, not started", wGen + 1, false},
		{"one far ahead", wGen + 1000, false},
		{"the largest generation", math.MaxUint64, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := e.mint(t, wsES256, "tenant-1", tc.gen)
			rulesBefore, opensBefore := rules.n.Load(), e.keys.root.decryptN.Load()
			res, err := e.signWrapped(p.request("x"))
			if tc.ok {
				if err != nil {
					t.Fatal(err)
				}
				verify(t, p.pub, purpose.ES256, "x", res)
				return
			}
			wantRefusal(t, tc.name, err, connect.CodeFailedPrecondition, seal.ReasonGeneration, "generation")
			if res != nil {
				t.Fatal("a refusal that carries a signature")
			}
			if n := rules.n.Load() - rulesBefore; n != 0 {
				t.Fatalf("the rules were asked %d times", n)
			}
			if n := e.keys.root.decryptN.Load() - opensBefore; n != 0 {
				t.Fatalf("the root was asked %d times", n)
			}
		})
	}
}

// With no overlap, the generation before the current one is retired at once; with one, it signs until the overlap ends.
func TestSignWrappedHasNoOverlapUnlessThePurposeSaysSo(t *testing.T) {
	e := startW(t, setup{purposes: wrappedOnly(func(p *seal.Purpose) { p.Overlap = 0 })})
	if _, err := e.signWrapped(e.mint(t, wsES256, "tenant-1", wGen).request("x")); err != nil {
		t.Fatal(err)
	}
	_, err := e.signWrapped(e.mint(t, wsES256, "tenant-1", wGen-1).request("x"))
	wantRefusal(t, "the previous generation without an overlap", err, connect.CodeFailedPrecondition, seal.ReasonGeneration, "generation")
	if n := e.keys.root.decryptN.Load(); n != 1 {
		t.Fatalf("%d root calls, want 1", n)
	}
}

// The window ends at the second, whatever the cache holds: a pair that is open and is inside its time to live stops signing when its
// generation's window ends, and the next generation starts signing when it starts. The rules and the root are not asked past the end.
func TestSignWrappedStopsAtTheEndOfTheWindowEvenForAnOpenPair(t *testing.T) {
	var offset atomic.Int64 // nanoseconds after wClock
	at := func(t time.Time) { offset.Store(int64(t.Sub(wClock))) }
	rules := &countingRules{}
	e := startW(t, setup{rules: rules, wrappedTTL: time.Hour, now: func() time.Time { return wClock.Add(time.Duration(offset.Load())) }})
	// The window of wGen-1 is its day and the overlap of a day: it ends where wGen+1 starts.
	day := seal.DefaultInterval.Milliseconds()
	next := time.UnixMilli((wClock.UnixMilli()/day + 1) * day)
	old := e.mint(t, wsES256, "tenant-1", wGen-1)
	fresh := e.mint(t, wsES256, "tenant-1", wGen+1)

	at(next.Add(-30 * time.Minute))
	if _, err := e.signWrapped(old.request("x")); err != nil {
		t.Fatal(err)
	}
	at(next.Add(-time.Millisecond))
	if _, err := e.signWrapped(old.request("x")); err != nil {
		t.Fatalf("a millisecond before the end: %v", err)
	}
	if n := e.keys.root.decryptN.Load(); n != 1 {
		t.Fatalf("%d opens, want 1: the pair is cached", n)
	}
	_, err := e.signWrapped(fresh.request("x"))
	wantRefusal(t, "a generation a millisecond before its start", err, connect.CodeFailedPrecondition, seal.ReasonGeneration, "generation")

	rulesBefore, opensBefore := rules.n.Load(), e.keys.root.decryptN.Load()
	at(next)
	_, err = e.signWrapped(old.request("x"))
	wantRefusal(t, "the retired generation, its pair still cached", err, connect.CodeFailedPrecondition, seal.ReasonGeneration, "generation")
	if rules.n.Load() != rulesBefore || e.keys.root.decryptN.Load() != opensBefore {
		t.Fatal("the rules or the root were asked for a retired generation")
	}
	if _, err := e.signWrapped(fresh.request("x")); err != nil {
		t.Fatalf("the generation at its start: %v", err)
	}
}

// A generation is a uint64, as the key port's context has it: one past 2^32 goes to the root as it is, for a purpose with a short
// interval, and the window follows the interval.
func TestSignWrappedTakesAGenerationOfAnyIntervalAndPassesAllOfIt(t *testing.T) {
	clock := time.Date(2200, 1, 1, 0, 0, 0, 0, time.UTC)
	gen := uint64(clock.UnixMilli() / 1000) // an interval of one second
	if gen <= math.MaxUint32 {
		t.Fatalf("the generation %d fits in 32 bits", gen)
	}
	e := startW(t, setup{
		purposes: wrappedOnly(func(p *seal.Purpose) { p.Interval, p.Overlap = time.Second, 0 }),
		now:      func() time.Time { return clock },
	})
	p := e.mint(t, wsES256, "tenant-1", gen)
	res, err := e.signWrapped(p.request("x"))
	if err != nil {
		t.Fatal(err)
	}
	verify(t, p.pub, purpose.ES256, "x", res)
	c := e.keys.decryptContexts()
	if len(c) != 1 || c[0].GetGeneration() != gen {
		t.Fatalf("the root saw %v, want the generation %d", c, gen)
	}
	for name, g := range map[string]uint64{"the second before": gen - 1, "the second after": gen + 1} {
		_, err := e.signWrapped(e.mint(t, wsES256, "tenant-1", g).request("x"))
		wantRefusal(t, name, err, connect.CodeFailedPrecondition, seal.ReasonGeneration, "generation")
	}
}

// The scope and the other fields are the key port's context, with its one rule: 1 to 1024 octets, whatever they are. A scope that the
// token block takes (any text of that length) is a scope of SignWrapped too.
func TestSignWrappedTakesAnyScopeThatTheKeyPortTakes(t *testing.T) {
	e := startW(t, setup{})
	for name, scope := range map[string]string{
		"one octet":                    "-",
		"a path, a space and a letter": "tenant/ü 1",
		"1024 octets":                  strings.Repeat("é", 512),
	} {
		p := e.mint(t, wsES256, scope, wGen)
		res, err := e.signWrapped(p.request("x"))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		verify(t, p.pub, purpose.ES256, "x", res)
		c := e.keys.decryptContexts()
		if got := c[len(c)-1].GetScope(); got != scope {
			t.Fatalf("%s: the root saw the scope %q", name, got)
		}
	}
}

// Erase names every purpose it drops to the rules, the wrapped ones too, and one refusal refuses the call: with only wrapped purposes
// declared, a refusing rule leaves the opened pair where it is.
func TestEraseAsksTheRulesForTheWrappedPurposesToo(t *testing.T) {
	var deny atomic.Bool
	var mu sync.Mutex
	var asked []string
	rules := seal.RulesFunc(func(_ context.Context, r seal.Request) (seal.Decision, error) {
		if r.Op != seal.OpErase {
			return seal.Decision{}, nil
		}
		mu.Lock()
		asked = append(asked, r.Purpose)
		mu.Unlock()
		if deny.Load() {
			return seal.Decision{}, errors.New("not you")
		}
		return seal.Decision{}, nil
	})
	e := startW(t, setup{purposes: wrappedOnly(nil), rules: rules})
	p := e.mint(t, wsES256, "tenant-1", wGen)
	sign := func(wantOpens int64) {
		t.Helper()
		if _, err := e.signWrapped(p.request("x")); err != nil {
			t.Fatal(err)
		}
		if n := e.keys.root.decryptN.Load(); n != wantOpens {
			t.Fatalf("%d opens, want %d", n, wantOpens)
		}
	}
	sign(1)

	deny.Store(true)
	for name, purposes := range map[string][]string{"no purpose named": nil, "the purpose named": {wsES256}} {
		wantRefusal(t, name, e.eraseScope(t, "tenant-1", purposes...), connect.CodePermissionDenied, seal.ReasonRule, "purposes")
		sign(1) // the pair is still open: the refused Erase dropped nothing
	}
	mu.Lock()
	if len(asked) != 2 || asked[0] != wsES256 || asked[1] != wsES256 {
		t.Fatalf("the rules were asked about %v, want the wrapped purpose twice", asked)
	}
	mu.Unlock()

	deny.Store(false)
	if err := e.eraseScope(t, "tenant-1"); err != nil {
		t.Fatal(err)
	}
	sign(2) // an Erase that the rules allow drops the pair
}

// An open that is under way when a Forget, an Erase of its scope or a Close happens is not kept: the call is refused as stale (unavailable)
// and the pair is opened again by the next one. An Erase of another scope leaves the open alone.
func TestSignWrappedDoesNotKeepAPairThatWasBeingOpenedAcrossAWipe(t *testing.T) {
	for _, tc := range []struct {
		name  string
		wipe  func(t *testing.T, e *env)
		stale bool
		again bool // the pair is kept, or opened again, after: false for Close, which keeps nothing
	}{
		{"Forget", func(_ *testing.T, e *env) { e.block.Forget() }, true, true},
		{"Erase of its scope", func(t *testing.T, e *env) {
			if err := e.eraseScope(t, "tenant-1"); err != nil {
				t.Fatal(err)
			}
		}, true, true},
		{"Erase of another scope", func(t *testing.T, e *env) {
			if err := e.eraseScope(t, "tenant-2"); err != nil {
				t.Fatal(err)
			}
		}, false, true},
		{"Close", func(_ *testing.T, e *env) { e.block.Close() }, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rules := &countingRules{}
			e := startW(t, setup{purposes: wrappedOnly(nil), rules: rules})
			p := e.mint(t, wsES256, "tenant-1", wGen)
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
			tc.wipe(t, e)
			release()
			var err error
			select {
			case err = <-done:
			case <-time.After(10 * time.Second):
				t.Fatal("the call did not end")
			}
			if tc.stale {
				wantRefusal(t, tc.name, err, connect.CodeUnavailable, seal.ReasonStale, "")
			} else if err != nil {
				t.Fatal(err)
			}
			if !tc.again {
				return
			}
			want := int64(2)
			if !tc.stale {
				want = 1 // the open was kept: nothing to open again
			}
			for range 2 {
				if _, err := e.signWrapped(p.request("x")); err != nil {
					t.Fatal(err)
				}
			}
			if n := e.keys.root.decryptN.Load(); n != want {
				t.Fatalf("%d opens, want %d", n, want)
			}
		})
	}
}

// A call that finds its pair gone between the lookup and the use goes round again, and asks the window and the rules again: the retry is
// a new decision. Here a Forget lands exactly there.
func TestSignWrappedAsksTheRulesAgainOnEveryRetry(t *testing.T) {
	t.Run("allowed", func(t *testing.T) {
		rules := &countingRules{}
		e := startW(t, setup{purposes: wrappedOnly(nil), rules: rules})
		p := e.mint(t, wsES256, "tenant-1", wGen)
		if _, err := e.signWrapped(p.request("x")); err != nil {
			t.Fatal(err)
		}
		var once sync.Once
		e.block.SetAfterGet(func() { once.Do(e.block.Forget) })
		res, err := e.signWrapped(p.request("x"))
		if err != nil {
			t.Fatal(err)
		}
		verify(t, p.pub, purpose.ES256, "x", res)
		if n := rules.n.Load(); n != 3 {
			t.Fatalf("the rules were asked %d times, want 3: one call and a call with a retry", n)
		}
		if n := e.keys.root.decryptN.Load(); n != 2 {
			t.Fatalf("%d opens, want 2", n)
		}
	})
	t.Run("refused on the retry", func(t *testing.T) {
		rules := &countingRules{}
		rules.deny = func(seal.Request) error {
			if rules.n.Load() >= 3 {
				return errors.New("not any more")
			}
			return nil
		}
		e := startW(t, setup{purposes: wrappedOnly(nil), rules: rules})
		p := e.mint(t, wsES256, "tenant-1", wGen)
		if _, err := e.signWrapped(p.request("x")); err != nil {
			t.Fatal(err)
		}
		var once sync.Once
		e.block.SetAfterGet(func() { once.Do(e.block.Forget) })
		_, err := e.signWrapped(p.request("x"))
		wantRefusal(t, "the rules refuse the retry", err, connect.CodePermissionDenied, seal.ReasonRule, "purpose")
		if n := e.keys.root.decryptN.Load(); n != 1 {
			t.Fatalf("%d opens, want 1: the retry was refused before the root", n)
		}
	})
}

// A Forget or an Erase that lands after a call began, and before its open starts, finds no open to mark and nothing in the cache to drop:
// the call must still not keep the pair it opens after the wipe. The wipe here is made by the rules, which the call asks after it has
// read the wipe epoch and before the cache lookup, so the pair is neither cached when the wipe runs nor in an open that could be marked.
func TestSignWrappedDoesNotKeepAPairThatAWipeOvertookBeforeItsOpenStarted(t *testing.T) {
	for _, tc := range []struct {
		name string
		wipe func(e *env) error
	}{
		{"a Forget", func(e *env) error { e.block.Forget(); return nil }},
		{"an Erase of its scope and purpose", func(e *env) error { return e.eraseScope(t, "tenant-1", wsES256) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var e *env
			var once sync.Once
			var wipeErr error
			rules := &countingRules{}
			rules.deny = func(r seal.Request) error {
				if r.Op == seal.OpSignWrapped {
					once.Do(func() { wipeErr = tc.wipe(e) })
				}
				return nil
			}
			e = startW(t, setup{purposes: wrappedOnly(nil), rules: rules})
			p := e.mint(t, wsES256, "tenant-1", wGen)

			// The wipe lands in the first call, before its open starts: the call is refused as stale, and the pair is not kept.
			_, err := e.signWrapped(p.request("x"))
			if wipeErr != nil {
				t.Fatal(wipeErr)
			}
			wantRefusal(t, tc.name+" before the open", err, connect.CodeUnavailable, seal.ReasonStale, "")
			if n := e.keys.root.decryptN.Load(); n > 1 {
				t.Fatalf("%d opens in the refused call, want at most 1", n)
			}
			// The next call opens the pair again (nothing was kept) and keeps it, so a third one opens nothing.
			opened := e.keys.root.decryptN.Load()
			for range 2 {
				res, err := e.signWrapped(p.request("x"))
				if err != nil {
					t.Fatal(err)
				}
				verify(t, p.pub, purpose.ES256, "x", res)
			}
			if n := e.keys.root.decryptN.Load() - opened; n != 1 {
				t.Fatalf("%d opens in two calls after the wipe, want 1: the pair opened in the call that the wipe overtook was kept", n)
			}
		})
	}
}

// The root answers with the key id of its key, and the block holds it to the one it was told (Options.RootKeyID) or, when it was told
// none, the first it saw. Another key's answer is refused, and its pair is not kept.
func TestSignWrappedRefusesAnotherRootKey(t *testing.T) {
	t.Run("declared", func(t *testing.T) {
		e := startW(t, setup{purposes: wrappedOnly(nil), rootKeyID: "root-a"})
		p := e.mint(t, wsES256, "tenant-1", wGen)
		_, err := e.signWrapped(p.request("x"))
		wantRefusal(t, "another key than the declared", err, connect.CodeFailedPrecondition, seal.ReasonRoot, "")
		e.keys.root.setKeyID("root-a")
		for range 2 {
			if _, err := e.signWrapped(p.request("x")); err != nil {
				t.Fatal(err)
			}
		}
		if n := e.keys.root.decryptN.Load(); n != 2 {
			t.Fatalf("%d opens, want 2: the refused open was not kept, the next one was", n)
		}
	})
	t.Run("first seen", func(t *testing.T) {
		e := startW(t, setup{purposes: wrappedOnly(nil)})
		p := e.mint(t, wsES256, "tenant-1", wGen)
		q := e.mint(t, wsES256, "tenant-2", wGen)
		if _, err := e.signWrapped(p.request("x")); err != nil {
			t.Fatal(err)
		}
		e.keys.root.setKeyID("another-root")
		_, err := e.signWrapped(q.request("x"))
		wantRefusal(t, "another key than the first", err, connect.CodeFailedPrecondition, seal.ReasonRoot, "")
		e.keys.root.setKeyID("fake-root")
		if _, err := e.signWrapped(q.request("x")); err != nil {
			t.Fatalf("the first key again: %v", err)
		}
	})
}

// The block opens blobs and never makes a key: a key store that lets it encrypt under the root is refused at the start.
func TestNewRefusesARootThatTheBlockCouldEncryptUnder(t *testing.T) {
	decl := seal.KeyPurposes("", wrappedPurposes())
	both := append([]purpose.Declaration(nil), decl...)
	for i := range both {
		if both[i].Name == "root" {
			both[i].Operations = []purpose.Operation{purpose.Decrypt, purpose.Encrypt}
		}
	}
	err := tryNew(t, wrappedPurposes(), both, nil)
	if err == nil || !strings.Contains(err.Error(), "encrypt under the root") {
		t.Fatalf("a root that allows encrypt: %v", err)
	}
	if err := tryNew(t, wrappedPurposes(), decl, nil); err != nil {
		t.Fatalf("a root for decrypt only: %v", err)
	}
}

// A pair that fails the kid check or the curve check is wiped and never kept: the next call opens it again.
func TestSignWrappedNeverKeepsAPairThatFailedAKidOrCurveCheck(t *testing.T) {
	t.Run("kid", func(t *testing.T) {
		e := startW(t, setup{purposes: wrappedOnly(nil)})
		p := e.mint(t, wsES256, "tenant-1", wGen)
		other := e.mint(t, wsES256, "tenant-2", wGen)
		req := p.request("x")
		req.Kid = other.kid
		_, err := e.signWrapped(req)
		wantRefusal(t, "the kid of another key", err, connect.CodeFailedPrecondition, seal.ReasonKey, "kid")
		for range 2 {
			if _, err := e.signWrapped(p.request("x")); err != nil {
				t.Fatal(err)
			}
		}
		if n := e.keys.root.decryptN.Load(); n != 2 {
			t.Fatalf("%d opens, want 2: the first one failed the check and kept nothing", n)
		}
	})
	t.Run("curve", func(t *testing.T) {
		e := startW(t, setup{purposes: wrappedOnly(nil)})
		ctx := &keyv1alpha1.EncryptionContext{Domain: wDomain, Installation: wInstall, Scope: "s", Purpose: wsES256, Generation: wGen}
		blob, pub := e.keys.mintPair(ctx, "P-384")
		req := &sealv1alpha1.SignWrappedRequest{
			Purpose: wsES256, Scope: "s", Domain: wDomain, Installation: wInstall, Generation: wGen, Blob: blob, Kid: kidOf(t, pub),
			Algorithm: purpose.ES256, Content: []byte("x"),
		}
		for range 2 {
			_, err := e.signWrapped(req)
			wantRefusal(t, "a P-384 pair for ES256", err, connect.CodeFailedPrecondition, seal.ReasonAlgorithm, "algorithm")
		}
		if n := e.keys.root.decryptN.Load(); n != 2 {
			t.Fatalf("%d opens, want 2: a pair on the wrong curve is not kept", n)
		}
	})
}

// The interval and the overlap of a wrapped purpose are checked at the start, and are no part of any other purpose.
func TestSignWrappedIntervalAndOverlapAreChecked(t *testing.T) {
	decl := func(ps []seal.Purpose) []purpose.Declaration { return seal.KeyPurposes("", ps) }
	w := func(interval, overlap time.Duration) []seal.Purpose {
		return []seal.Purpose{{Name: "w", Use: seal.UseSignWrapped, Algorithm: purpose.ES256, Class: seal.ClassWorking, Interval: interval, Overlap: overlap}}
	}
	for name, ps := range map[string][]seal.Purpose{
		"none":                       w(0, 0),
		"an hour and ten minutes":    w(time.Hour, 10*time.Minute),
		"a second":                   w(time.Second, 0),
		"the largest, all overlap":   w(seal.MaxInterval, seal.MaxInterval),
		"an overlap of the default":  w(0, seal.DefaultInterval),
		"an overlap of no length":    w(time.Hour, 0),
		"an overlap of the interval": w(time.Hour, time.Hour),
	} {
		if err := tryNew(t, ps, decl(ps), nil); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, tc := range map[string]struct {
		ps   []seal.Purpose
		want string
	}{
		"a negative interval":           {w(-time.Second, 0), "Interval"},
		"a part of a second":            {w(1500*time.Millisecond, 0), "Interval"},
		"an interval over the maximum":  {w(seal.MaxInterval+time.Second, 0), "Interval"},
		"a negative overlap":            {w(time.Hour, -time.Second), "Overlap"},
		"an overlap over the interval":  {w(time.Hour, 2*time.Hour), "Overlap"},
		"a part of a second of overlap": {w(time.Hour, 1500*time.Millisecond), "Overlap"},
		"an overlap over the default":   {w(0, 25*time.Hour), "Overlap"},
		"an interval on a sign purpose": {
			[]seal.Purpose{{Name: "k", Use: seal.UseSign, Algorithm: purpose.ES256, Class: seal.ClassAnchor, Interval: time.Hour}}, "only a wrapped sign purpose",
		},
		"an overlap on a mac": {[]seal.Purpose{{Name: "m", Use: seal.UseMac, Overlap: time.Hour}}, "only a wrapped sign purpose"},
	} {
		err := tryNew(t, tc.ps, decl(tc.ps), nil)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want %q", name, err, tc.want)
		}
	}
	// The default interval is the block's: the host's slice is not written.
	host := w(0, 0)
	if err := tryNew(t, host, decl(host), nil); err != nil {
		t.Fatal(err)
	}
	if host[0].Interval != 0 {
		t.Fatalf("the block wrote the interval %s into the host's purposes", host[0].Interval)
	}
}

// Capabilities says the interval and the overlap of each wrapped purpose, in seconds, with the default interval filled in.
func TestSignWrappedCapabilitiesSayTheWindow(t *testing.T) {
	ps := append(wrappedOnly(nil), seal.Purpose{
		Name: wsES384, Use: seal.UseSignWrapped, Algorithm: purpose.ES384, Class: seal.ClassWorking, Interval: time.Hour, Overlap: 15 * time.Minute,
	})
	e := startW(t, setup{purposes: ps})
	caps, err := e.client.Capabilities(context.Background(), connect.NewRequest(&sealv1alpha1.CapabilitiesRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string][2]uint32{wsES256: {24 * 3600, 24 * 3600}, wsES384: {3600, 900}}
	for _, p := range caps.Msg.GetPurposes() {
		w, ok := want[p.GetName()]
		if !ok {
			continue
		}
		delete(want, p.GetName())
		if p.GetIntervalSeconds() != w[0] || p.GetOverlapSeconds() != w[1] {
			t.Fatalf("%s: interval %d and overlap %d seconds, want %v", p.GetName(), p.GetIntervalSeconds(), p.GetOverlapSeconds(), w)
		}
	}
	if len(want) != 0 {
		t.Fatalf("not in the capabilities: %v", want)
	}
}

// The scope of an Erase is checked by the rule of each purpose it names: a wrapped pair's scope is the key port's context rule (1 to 1024
// octets), so a pair whose scope is "a:b", outside the data-key pattern, is erased, with the rules asked and the pair dropped.
func TestEraseTakesAWrappedPairsScopeByTheSharedContextRule(t *testing.T) {
	const scope = "a:b"
	for name, purposes := range map[string][]string{"no purpose named": nil, "the purpose named": {wsES256}} {
		t.Run(name, func(t *testing.T) {
			rules := &countingRules{}
			var mu sync.Mutex
			var asked []string
			rules.deny = func(r seal.Request) error {
				if r.Op == seal.OpErase {
					mu.Lock()
					asked = append(asked, r.Purpose+"@"+r.Scope)
					mu.Unlock()
				}
				return nil
			}
			e := startW(t, setup{purposes: wrappedOnly(nil), rules: rules})
			p := e.mint(t, wsES256, scope, wGen)
			if _, err := e.signWrapped(p.request("x")); err != nil {
				t.Fatal(err)
			}
			if err := e.eraseScope(t, scope, purposes...); err != nil {
				t.Fatal(err)
			}
			mu.Lock()
			if len(asked) != 1 || asked[0] != wsES256+"@"+scope {
				t.Fatalf("the rules were asked %v", asked)
			}
			mu.Unlock()
			if _, err := e.signWrapped(p.request("x")); err != nil {
				t.Fatal(err)
			}
			if n := e.keys.root.decryptN.Load(); n != 2 {
				t.Fatalf("%d opens, want 2: the Erase dropped the pair", n)
			}
		})
	}
}

// The same scope on a data-key purpose is refused, and a call that names both kinds, or none on a declaration that has both, is refused as
// a whole: each purpose has its own rule, one failure fails the call, and nothing is asked or dropped.
func TestEraseRefusesAScopeThatADataKeyPurposeCannotTake(t *testing.T) {
	const scope = "a:b"
	rules := &countingRules{}
	e := startW(t, setup{rules: rules})
	p := e.mint(t, wsES256, scope, wGen)
	if _, err := e.signWrapped(p.request("x")); err != nil {
		t.Fatal(err)
	}
	asked := rules.n.Load()
	for name, purposes := range map[string][]string{
		"a data-key purpose": {conformance.PurposeSeal},
		"both kinds":         {conformance.PurposeSeal, wsES256},
		"none named":         nil,
	} {
		wantRefusal(t, name, e.eraseScope(t, scope, purposes...), connect.CodeInvalidArgument, seal.ReasonScope, "scope")
		if rules.n.Load() != asked {
			t.Fatalf("%s: the rules were asked", name)
		}
	}
	if _, err := e.signWrapped(p.request("x")); err != nil {
		t.Fatal(err)
	}
	if n := e.keys.root.decryptN.Load(); n != 1 {
		t.Fatalf("%d opens, want 1: a refused Erase dropped the pair", n)
	}
	// The wrapped purpose alone takes it.
	if err := e.eraseScope(t, scope, wsES256); err != nil {
		t.Fatal(err)
	}
}
