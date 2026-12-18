package seal_test

import (
	"context"
	"encoding/binary"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"

	"github.com/truvity/atoom/blocks/seal"
	"github.com/truvity/atoom/blocks/seal/conformance"
	sealv1alpha1 "github.com/truvity/atoom/blocks/seal/gen/atoom/seal/v1alpha1"
	"github.com/truvity/atoom/common/call"
	"github.com/truvity/atoom/key/gen/atoom/key/v1alpha1/keyv1alpha1connect"
	"github.com/truvity/atoom/socket"
	storev1alpha1 "github.com/truvity/atoom/store/gen/atoom/store/v1alpha1"
	"github.com/truvity/atoom/store/gen/atoom/store/v1alpha1/storev1alpha1connect"
)

// sWrap is the key of the wrap of the scope "s" of the kit's seal purpose, of a generation, for a recipient.
func sWrap(generation, recipient string) string {
	return sWraps + conformance.PurposeSeal + "/" + generation + "/" + recipient
}

// A Rewrap pass on the same instance lands while a Rotate is making the next generation, after the make read the store and before it
// wrote its wraps: the pass drops the key it has not seen, so the make does not keep it, and the Rotate still answers the generation it
// made. One Rotate makes one generation: the host has no failure to retry and rotate a second time over.
func TestARotateThatARewrapOvertakesRotatesOnce(t *testing.T) {
	items := newFakeItems()
	e := start(t, setup{items: items})
	e.seal(t, "s", "v")
	var ran atomic.Bool
	hook := func(req *storev1alpha1.TransactRequest) {
		for _, p := range req.GetPuts() {
			if strings.HasPrefix(string(p.GetKey()), sWraps+conformance.PurposeSeal+"/2/") && ran.CompareAndSwap(false, true) {
				if _, err := e.client.Rewrap(context.Background(), connect.NewRequest(&sealv1alpha1.RewrapRequest{})); err != nil {
					t.Error(err)
				}
				return
			}
		}
	}
	items.beforeTransact.Store(&hook)
	res, err := e.client.Rotate(context.Background(), connect.NewRequest(&sealv1alpha1.RotateRequest{Purpose: conformance.PurposeSeal, Scope: "s"}))
	items.beforeTransact.Store(nil)
	if err != nil {
		t.Fatalf("a Rotate that a Rewrap overtook: %v", err)
	}
	if !ran.Load() {
		t.Fatal("the Rewrap never ran")
	}
	if g := res.Msg.GetGeneration(); g != 2 {
		t.Fatalf("the Rotate answered generation %d, want 2", g)
	}
	if got := items.keysWith(sWraps + conformance.PurposeSeal + "/3/"); len(got) != 0 {
		t.Fatalf("a third generation was made: %v", got)
	}
	envl := e.seal(t, "s", "w")
	if g := binary.BigEndian.Uint32(envl[2:6]); g != 2 {
		t.Fatalf("the next seal is under generation %d, want 2", g)
	}
	if got, err := e.open("s", envl); err != nil || got != "w" {
		t.Fatalf("%q, %v", got, err)
	}
}

// Another instance erases a scope and makes its key again at the same generation, wrapped for this instance too: this instance's wrap
// of generation 1 is there again, a new wrap of a new key. This instance's next Rewrap sees that its wrap is not the one its cached key
// came from, and drops the key, so the erased envelope stops opening and the new one opens. Before, the pass kept the erased key, because
// a wrap of the generation was there.
func TestARewrapDropsAKeyErasedAndMadeAgainElsewhere(t *testing.T) {
	items := newFakeItems()
	var r ring
	a := start(t, setup{items: items, recipients: r.recipients})
	b := start(t, setup{items: items, recipients: r.recipients})
	r.set(a, b)
	old := a.seal(t, "s", "old")
	if got, err := b.open("s", old); err != nil || got != "old" {
		t.Fatalf("B before: %q, %v", got, err)
	}
	if err := a.eraseScope(t, "s"); err != nil {
		t.Fatal(err)
	}
	fresh := a.seal(t, "s", "new")
	if g := binary.BigEndian.Uint32(fresh[2:6]); g != 1 {
		t.Fatalf("the key made again is generation %d, want 1", g)
	}
	rewrap(t, b, false)
	if _, err := b.open("s", old); reasonOf(err) != seal.ReasonOpen {
		t.Fatalf("B opens the erased envelope after its pass: %v", err)
	}
	if got, err := b.open("s", fresh); err != nil || got != "new" {
		t.Fatalf("B and the new key: %q, %v", got, err)
	}
}

// Another instance erases a scope and makes its key again at the same generation during a Rewrap pass of this instance, after the pass's
// listing and before its write: the instances' lists differ (a rollout), so the new key has no wrap for C, whom this instance's list
// holds. The new own wrap of generation 1 has the version that the pass listed, and only its identity tells it from the wrap that the
// cached, erased key came from: the pass writes nothing and drops the key, and its next pass wraps the new key for C. Before, the pass
// gave C a wrap of the erased key.
func TestARewrapDoesNotWrapAKeyErasedAndMadeAgainDuringThePass(t *testing.T) {
	items := newFakeItems()
	var listA, listB ring
	a := start(t, setup{items: items, recipients: listA.recipients})
	b := start(t, setup{items: items, recipients: listB.recipients})
	c := start(t, setup{items: items, recipients: listA.recipients})
	listA.set(a)
	listB.set(a, b)
	old := a.seal(t, "s", "old") // wrapped for A alone, and open in A's cache
	listA.set(a, c)
	var once sync.Once
	var fresh atomic.Pointer[[]byte]
	hook := func(prefix string) {
		if prefix != "seal/mark/" { // the pass reads the marks after its listing and before its writes
			return
		}
		once.Do(func() {
			if err := b.eraseScope(t, "s"); err != nil {
				t.Error(err)
				return
			}
			res, err := b.client.Seal(context.Background(), connect.NewRequest(&sealv1alpha1.SealRequest{
				Purpose: conformance.PurposeSeal, Scope: "s", Address: []string{"a"}, Plaintext: []byte("new"),
			}))
			if err != nil {
				t.Error(err)
				return
			}
			envl := res.Msg.GetEnvelope()
			fresh.Store(&envl)
		})
	}
	items.beforeQuery.Store(&hook)
	res := rewrap(t, a, false)
	items.beforeQuery.Store(nil)
	if fresh.Load() == nil {
		t.Fatal("the key was not made again")
	}
	if res.GetWritten() != 0 {
		t.Fatalf("the pass wrote %d wraps", res.GetWritten())
	}
	if got := wrapsOf(items, c.block.Recipient()); len(got) != 0 {
		t.Fatalf("C has a wrap after the pass: %v", got)
	}
	if _, err := c.open("s", old); err == nil {
		t.Fatal("C opens the erased envelope")
	}
	if _, err := a.open("s", old); reasonOf(err) != seal.ReasonOpen {
		t.Fatalf("A kept the erased key: %v", err)
	}
	if res := rewrap(t, a, false); res.GetWritten() != 1 {
		t.Fatalf("the next pass wrote %d wraps, want C's of the new key", res.GetWritten())
	}
	if got, err := c.open("s", *fresh.Load()); err != nil || got != "new" {
		t.Fatalf("C and the new key: %q, %v", got, err)
	}
	if _, err := c.open("s", old); reasonOf(err) != seal.ReasonOpen {
		t.Fatalf("C opens the erased envelope: %v", err)
	}
}

// Another instance writes one of the missing wraps first: the pass's transaction fails on it, the pass lists the key's wraps again and
// writes only the one still missing, and leaves the other instance's wrap as it is.
func TestARewrapWritesOnlyTheWrapsThatAreStillMissing(t *testing.T) {
	items := newFakeItems()
	var r ring
	a := start(t, setup{items: items, recipients: r.recipients})
	c := start(t, setup{items: items, recipients: r.recipients})
	d := start(t, setup{items: items, recipients: r.recipients})
	r.set(a)
	envl := a.seal(t, "s", "v")
	r.set(a, c, d)
	cWrap := sWrap("1", c.block.Recipient())
	var first atomic.Bool
	hook := func(req *storev1alpha1.TransactRequest) {
		if len(req.GetPuts()) > 0 && first.CompareAndSwap(false, true) {
			items.set(cWrap) // another instance's write of C's wrap, before A's
		}
	}
	items.beforeTransact.Store(&hook)
	res := rewrap(t, a, false)
	items.beforeTransact.Store(nil)
	if res.GetWritten() != 1 {
		t.Fatalf("the pass wrote %d wraps, want 1 (D's)", res.GetWritten())
	}
	if got := items.keysWith(cWrap); len(got) != 1 {
		t.Fatalf("C's wrap: %v", got)
	}
	if got, err := d.open("s", envl); err != nil || got != "v" {
		t.Fatalf("D: %q, %v", got, err)
	}
	if _, err := c.open("s", envl); err == nil {
		t.Fatal("the pass wrote over the other instance's wrap of C")
	}
}

// A key whose wraps keep changing under the pass's writes (here its own wrap moves to a new version at each of them) is not written
// forever: after a bounded number of attempts the pass says so, unavailable with the reason store, and writes nothing.
func TestARewrapWhoseKeyKeepsChangingGivesUp(t *testing.T) {
	items := newFakeItems()
	var r ring
	a := start(t, setup{items: items, recipients: r.recipients})
	c := start(t, setup{items: items, recipients: r.recipients})
	r.set(a)
	a.seal(t, "s", "v")
	r.set(a, c)
	own := sWrap("1", a.block.Recipient())
	var writes atomic.Int32
	hook := func(req *storev1alpha1.TransactRequest) {
		if len(req.GetPuts()) > 0 {
			writes.Add(1)
			items.touch(own)
		}
	}
	items.beforeTransact.Store(&hook)
	_, err := a.client.Rewrap(context.Background(), connect.NewRequest(&sealv1alpha1.RewrapRequest{}))
	items.beforeTransact.Store(nil)
	if connect.CodeOf(err) != connect.CodeUnavailable || reasonOf(err) != seal.ReasonStore {
		t.Fatalf("a pass whose key keeps changing: %v, want unavailable/store", err)
	}
	if n := writes.Load(); n < 2 || n > 16 {
		t.Fatalf("%d attempts to write, want a few and a bound", n)
	}
	if got := wrapsOf(items, c.block.Recipient()); len(got) != 0 {
		t.Fatalf("a wrap was written: %v", got)
	}
}

// A Seal makes a new key, and an Erase of its scope on the same instance lands after the make wrote the key's wraps and before it put the
// key in the cache: the make does not keep the erased key, and the Seal goes round and makes a fresh one. Its envelope opens from the
// store after a Forget. Before, the Seal sealed under the erased key, which no wrap opened any more once it left the cache.
func TestAMakeThatAnEraseOvertakesDoesNotKeepTheKey(t *testing.T) {
	var e *env
	var once sync.Once
	var erased atomic.Bool
	observe := func(_ context.Context, ev seal.Event) {
		if ev.Action != seal.EventMake {
			return
		}
		once.Do(func() {
			if err := e.eraseScope(t, "s"); err != nil {
				t.Error(err)
				return
			}
			erased.Store(true)
		})
	}
	e = start(t, setup{observe: observe})
	envl := e.seal(t, "s", "v")
	if !erased.Load() {
		t.Fatal("the Erase never ran")
	}
	if len(e.items.keysWith(sWraps)) == 0 {
		t.Fatal("the Seal wrote no wrap that survives: it sealed under the erased key")
	}
	e.block.Forget()
	if got, err := e.open("s", envl); err != nil || got != "v" {
		t.Fatalf("the envelope from the store: %q, %v", got, err)
	}
}

// A MarkCompromised of a generation lands while an open of that generation's key is under way, after the open read the generation's mark
// and before it put the key: the open does not keep the key unmarked. The call goes round, reads the mark, and the key it keeps is
// marked. Before, the key stayed in the cache unmarked until its time to live.
func TestAnOpenThatAMarkOvertakesIsNotKeptUnmarked(t *testing.T) {
	items := newFakeItems()
	e := start(t, setup{items: items})
	envl := e.seal(t, "s", "v")
	e.block.Forget()
	var once sync.Once
	var marked atomic.Bool
	hook := func(key string) {
		if !strings.HasPrefix(key, "seal/mark/s/") {
			return
		}
		once.Do(func() {
			_, err := e.client.MarkCompromised(context.Background(), connect.NewRequest(&sealv1alpha1.MarkCompromisedRequest{
				Purpose: conformance.PurposeSeal, Scope: "s", Generation: 1,
			}))
			if err != nil {
				t.Error(err)
				return
			}
			marked.Store(true)
		})
	}
	items.afterGet.Store(&hook)
	got, err := e.open("s", envl)
	items.afterGet.Store(nil)
	if err != nil || got != "v" {
		t.Fatalf("what a marked generation sealed still opens: %q, %v", got, err)
	}
	if !marked.Load() {
		t.Fatal("the mark never landed")
	}
	if cached, compromised := e.block.CachedMark("s", conformance.PurposeSeal, 1); cached && !compromised {
		t.Fatal("the key read before the mark is cached unmarked")
	}
}

// A block that its host drops without Close does not keep its sweeper running: the sweeper does not hold the block, so the block is
// collected, and its cleanup stops the sweeper.
func TestABlockDroppedWithoutCloseStopsItsSweeper(t *testing.T) {
	done := dropABlock(t)
	deadline := time.After(10 * time.Second)
	for {
		runtime.GC()
		select {
		case <-done:
			return
		case <-deadline:
			t.Fatal("the sweeper of a dropped block still runs")
		case <-time.After(10 * time.Millisecond):
		}
	}
}

// dropABlock starts a block, does not close it, and returns only the channel that its sweeper closes when it ends.
func dropABlock(t *testing.T) <-chan struct{} {
	t.Helper()
	keys := newFakeKeys(seal.KeyPurposes("", conformance.Purposes()))
	khc, kstop := socket.InProcess(keyv1alpha1connect.NewKeyStoreServiceHandler(keys))
	t.Cleanup(kstop)
	ihc, istop := socket.InProcess(storev1alpha1connect.NewItemServiceHandler(newFakeItems()))
	t.Cleanup(istop)
	b, err := seal.New(context.Background(), seal.Options{
		Keys:         keyv1alpha1connect.NewKeyStoreServiceClient(khc, "http://key", call.ClientOptions()...),
		Items:        storev1alpha1connect.NewItemServiceClient(ihc, "http://store", call.ClientOptions()...),
		Purposes:     conformance.Purposes(),
		Rules:        conformance.Rules(),
		Installation: "test",
	})
	if err != nil {
		t.Fatal(err)
	}
	return seal.SweeperDone(b)
}
