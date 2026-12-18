package seal_test

import (
	"context"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"

	"github.com/truvity/atoom/blocks/seal"
	"github.com/truvity/atoom/blocks/seal/conformance"
	sealv1alpha1 "github.com/truvity/atoom/blocks/seal/gen/atoom/seal/v1alpha1"
	"github.com/truvity/atoom/key/purpose"
	storev1alpha1 "github.com/truvity/atoom/store/gen/atoom/store/v1alpha1"
)

// The wraps of the scope "s" of the kit's seal purpose, in the store.
const sWraps = "seal/wrap/s/"

// A Rewrap pass lists the wraps, and an Erase on another instance lands between that listing and the pass's write of a missing wrap: the
// write is guarded by the pass's own wrap of the key, which the Erase removed, so nothing is written, the erased key gets no wrap back,
// and the pass drops the key it held open. Before, the write was a create whose only condition was that the new wrap was absent, and the
// new recipient opened what the Erase had made unreadable.
func TestARewrapDoesNotWriteAWrapOfAKeyErasedAfterItsListing(t *testing.T) {
	items := newFakeItems()
	var r ring
	a := start(t, setup{items: items, recipients: r.recipients})
	b := start(t, setup{items: items, recipients: r.recipients})
	c := start(t, setup{items: items, recipients: r.recipients})
	r.set(a)
	envl := a.seal(t, "s", "v") // wrapped for A alone, and open in A's cache
	r.set(a, c)                 // C joins: A's next pass writes C's wrap
	var erased atomic.Bool
	hook := func(req *storev1alpha1.TransactRequest) {
		if len(req.GetPuts()) == 0 || !erased.CompareAndSwap(false, true) {
			return
		}
		// B's Erase, between A's listing and A's write.
		if err := b.eraseScope(t, "s"); err != nil {
			t.Error(err)
		}
	}
	items.beforeTransact.Store(&hook)
	res := rewrap(t, a, false)
	items.beforeTransact.Store(nil)
	if !erased.Load() {
		t.Fatal("the pass wrote nothing, so the Erase never ran")
	}
	if res.GetWritten() != 0 {
		t.Fatalf("the pass wrote %d wraps of an erased key", res.GetWritten())
	}
	if got := items.keysWith(sWraps); len(got) != 0 {
		t.Fatalf("a wrap of the erased key was written after the Erase: %v", got)
	}
	if _, err := c.open("s", envl); reasonOf(err) != seal.ReasonOpen {
		t.Fatalf("the new recipient opened an erased envelope: %v", err)
	}
	if _, err := a.open("s", envl); reasonOf(err) != seal.ReasonOpen {
		t.Fatalf("the pass kept the erased key open: %v", err)
	}
}

// A Rewrap pass of another instance writes a wrap between an Erase's listing and its delete: the pass's own wrap is still there, so its
// guarded write goes through. The Erase lists again after its delete and removes that wrap too, so it leaves no wrap of the line. Before,
// it deleted what it had listed and returned, and the wrap written in between opened the erased key.
func TestAnEraseDeletesAWrapWrittenBetweenItsListingAndItsDelete(t *testing.T) {
	items := newFakeItems()
	var r ring
	a := start(t, setup{items: items, recipients: r.recipients})
	b := start(t, setup{items: items, recipients: r.recipients})
	c := start(t, setup{items: items, recipients: r.recipients})
	r.set(a)
	envl := a.seal(t, "s", "v")
	r.set(a, c)
	var raced atomic.Bool
	var written atomic.Uint32
	hook := func(req *storev1alpha1.TransactRequest) {
		if len(req.GetDeletes()) == 0 || !raced.CompareAndSwap(false, true) {
			return
		}
		// A's pass, between B's listing and B's delete.
		res, err := a.client.Rewrap(context.Background(), connect.NewRequest(&sealv1alpha1.RewrapRequest{}))
		if err != nil {
			t.Error(err)
			return
		}
		written.Store(res.Msg.GetWritten())
	}
	items.beforeTransact.Store(&hook)
	err := b.eraseScope(t, "s")
	items.beforeTransact.Store(nil)
	if err != nil {
		t.Fatal(err)
	}
	if !raced.Load() || written.Load() != 1 {
		t.Fatalf("the pass inside the Erase wrote %d wraps, want 1", written.Load())
	}
	if got := items.keysWith(sWraps); len(got) != 0 {
		t.Fatalf("the Erase left a wrap that was written after its listing: %v", got)
	}
	if _, err := c.open("s", envl); reasonOf(err) != seal.ReasonOpen {
		t.Fatalf("the new recipient opened an erased envelope: %v", err)
	}
}

// An Erase whose line never empties, because wraps keep being written as fast as it deletes them, gives up after a bounded number of
// passes and says so (unavailable, reason store), instead of answering that the scope is erased.
func TestAnEraseThatNeverEmptiesItsLineFails(t *testing.T) {
	items := newFakeItems()
	e := start(t, setup{items: items})
	e.seal(t, "s", "v")
	var n atomic.Int32
	hook := func(req *storev1alpha1.TransactRequest) {
		if len(req.GetDeletes()) == 0 {
			return
		}
		items.set(fmt.Sprintf("%s%s/1/again-%d", sWraps, conformance.PurposeSeal, n.Add(1)))
	}
	items.beforeTransact.Store(&hook)
	err := e.eraseScope(t, "s")
	items.beforeTransact.Store(nil)
	if connect.CodeOf(err) != connect.CodeUnavailable || reasonOf(err) != seal.ReasonStore {
		t.Fatalf("an Erase whose wraps keep coming back: %v, want unavailable/store", err)
	}
	if got := n.Load(); got < 2 || got > 16 {
		t.Fatalf("the Erase deleted %d times, want a few passes and a bound", got)
	}
}

// An open of a data key is under way (the key port holds its ECDH) when an Erase of its scope on the same instance lands: the open does
// not keep the key it read before the Erase. The call goes round again and finds no wrap, so it is refused; the old envelope stays
// refused, and the next Seal makes a fresh key rather than sealing under the erased one. Before, the open put the erased key in the cache
// after the Erase had dropped the line.
func TestAnOpenThatAnEraseOvertakesDoesNotKeepTheKey(t *testing.T) {
	e := start(t, setup{})
	envl := e.seal(t, "s", "v")
	e.block.Forget()
	entered, release := e.keys.holdEcdh()
	t.Cleanup(release)
	done := make(chan error, 1)
	go func() {
		_, err := e.open("s", envl)
		done <- err
	}()
	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		t.Fatal("the open did not reach the key port")
	}
	if err := e.eraseScope(t, "s"); err != nil {
		t.Fatal(err)
	}
	release()
	select {
	case err := <-done:
		if reasonOf(err) != seal.ReasonOpen {
			t.Fatalf("the open that the Erase overtook: %v, want permission_denied/open", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the open did not end")
	}
	if n := e.block.CachedKeys(); n != 0 {
		t.Fatalf("%d keys cached after the Erase", n)
	}
	if _, err := e.open("s", envl); reasonOf(err) != seal.ReasonOpen {
		t.Fatalf("an envelope of the erased key opens: %v", err)
	}
	fresh := e.seal(t, "s", "w")
	if len(e.items.keysWith(sWraps)) == 0 {
		t.Fatal("the Seal after the Erase wrote no wrap: it sealed under the erased key")
	}
	if got, err := e.open("s", fresh); err != nil || got != "w" {
		t.Fatalf("the fresh key: %q, %v", got, err)
	}
	if _, err := e.open("s", envl); reasonOf(err) != seal.ReasonOpen {
		t.Fatalf("the old envelope opens under the fresh key: %v", err)
	}
}

// A Forget that lands while an open is under way keeps that open from caching its key too: the call goes round again and opens the key
// from its wrap a second time, and that one is kept.
func TestAnOpenThatAForgetOvertakesOpensTheKeyAgain(t *testing.T) {
	e := start(t, setup{})
	envl := e.seal(t, "s", "v")
	e.block.Forget()
	before := e.keys.ecdhN.Load()
	entered, release := e.keys.holdEcdh()
	t.Cleanup(release)
	done := make(chan error, 1)
	go func() {
		got, err := e.open("s", envl)
		if err == nil && got != "v" {
			err = fmt.Errorf("opened %q", got)
		}
		done <- err
	}()
	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		t.Fatal("the open did not reach the key port")
	}
	e.block.Forget()
	release()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the open did not end")
	}
	if n := e.keys.ecdhN.Load() - before; n != 2 {
		t.Fatalf("%d ECDH calls, want 2: the key read before the Forget was kept", n)
	}
	if n := e.block.CachedKeys(); n != 1 {
		t.Fatalf("%d keys cached, want the one opened after the Forget", n)
	}
}

// The sweeper wipes what has ended with no call looking it up: a data key at the end of its time to live, and a wrapped pair at the end of
// its generation's window, which SignWrapped never looks up again because it refuses the generation before the cache. The tests move the
// block's clock and run a pass of the sweeper in place of waiting for its tick.
func TestTheSweeperWipesWhatHasEndedWithNoLookup(t *testing.T) {
	const hourly = "ws-hourly"
	var now atomic.Int64
	clock := func() time.Time { return wClock.Add(time.Duration(now.Load())) }
	purposes := append(conformance.Purposes(),
		seal.Purpose{Name: hourly, Use: seal.UseSignWrapped, Algorithm: purpose.ES256, Class: seal.ClassWorking, Interval: time.Hour})
	e := startW(t, setup{purposes: purposes, ttl: time.Hour, wrappedTTL: time.Hour, now: clock})
	// wClock is on the hour: the generation of the hour that starts there, whose window ends an hour later.
	gen := uint64(wClock.UnixMilli() / time.Hour.Milliseconds()) //nolint:gosec // a time after 1970
	p := e.mint(t, hourly, "tenant-1", gen)

	// Half an hour in: the data key ends at its time to live, an hour from now, and the pair with its window, in half an hour, before
	// its time to live.
	now.Store(int64(30 * time.Minute))
	e.seal(t, "s", "v")
	if _, err := e.signWrapped(p.request("x")); err != nil {
		t.Fatal(err)
	}
	if e.block.CachedKeys() != 1 || e.block.CachedPairs() != 1 {
		t.Fatalf("cached: %d keys and %d pairs, want 1 and 1", e.block.CachedKeys(), e.block.CachedPairs())
	}
	ecdh, opens := e.keys.ecdhN.Load(), e.keys.root.decryptN.Load()

	now.Store(int64(59 * time.Minute))
	e.block.Sweep()
	if e.block.CachedKeys() != 1 || e.block.CachedPairs() != 1 {
		t.Fatalf("the sweep wiped what has not ended: %d keys and %d pairs", e.block.CachedKeys(), e.block.CachedPairs())
	}
	now.Store(int64(time.Hour)) // the end of the pair's window
	e.block.Sweep()
	if e.block.CachedPairs() != 0 {
		t.Fatal("the pair whose window has ended is still in memory")
	}
	if e.block.CachedKeys() != 1 {
		t.Fatal("the data key went before its time to live")
	}
	now.Store(int64(90 * time.Minute)) // the end of the data key's time to live
	e.block.Sweep()
	if e.block.CachedKeys() != 0 {
		t.Fatal("the data key whose time to live has ended is still in memory")
	}
	if e.keys.ecdhN.Load() != ecdh || e.keys.root.decryptN.Load() != opens {
		t.Fatal("the sweep called a port")
	}
	e.block.Close()
	e.block.Sweep() // the sweeper has stopped: nothing runs, and nothing waits
}
