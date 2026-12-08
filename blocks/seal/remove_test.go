package seal_test

import (
	"context"
	"crypto/ecdh"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"connectrpc.com/connect"

	"github.com/truvity/atoom/blocks/seal"
	"github.com/truvity/atoom/blocks/seal/conformance"
	sealv1alpha1 "github.com/truvity/atoom/blocks/seal/gen/atoom/seal/v1alpha1"
	storev1alpha1 "github.com/truvity/atoom/store/gen/atoom/store/v1alpha1"
)

// ring is a host's list of recipients, shared by the instances of a test and changed under them.
type ring struct {
	mu   sync.Mutex
	list []*ecdh.PublicKey
}

func (r *ring) set(es ...*env) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.list = nil
	for _, e := range es {
		r.list = append(r.list, e.block.WrappingKey())
	}
}

func (r *ring) recipients(context.Context) ([]*ecdh.PublicKey, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]*ecdh.PublicKey(nil), r.list...), nil
}

// wrapsOf returns the keys of the wraps in the store that are for a recipient label.
func wrapsOf(items *fakeItems, label string) []string {
	var out []string
	for _, k := range items.keysWith("seal/wrap/") {
		if strings.HasSuffix(k, "/"+label) {
			out = append(out, k)
		}
	}
	return out
}

func rewrap(t *testing.T, e *env, remove bool) *sealv1alpha1.RewrapResponse {
	t.Helper()
	res, err := e.client.Rewrap(context.Background(), connect.NewRequest(&sealv1alpha1.RewrapRequest{RemoveUnlisted: remove}))
	if err != nil {
		t.Fatalf("Rewrap(remove=%v): %v", remove, err)
	}
	return res.Msg
}

func snapshot(items *fakeItems) string { return strings.Join(items.keysWith(""), "\n") }

// A host drops one recipient from its list and runs one Rewrap that removes the unlisted: the wraps of the one that left go, in every
// scope and every generation, the wraps of the others stay, and a second pass does nothing.
func TestRewrapRemovesTheWrapsOfAnUnlistedRecipient(t *testing.T) {
	items := newFakeItems()
	var r ring
	var mu sync.Mutex
	var removedFacts []seal.Event
	observe := func(_ context.Context, ev seal.Event) {
		if ev.Action == seal.EventUnwrap {
			mu.Lock()
			removedFacts = append(removedFacts, ev)
			mu.Unlock()
		}
	}
	a := start(t, setup{items: items, recipients: r.recipients, observe: observe})
	b := start(t, setup{items: items, recipients: r.recipients})
	c := start(t, setup{items: items, recipients: r.recipients})
	r.set(a, b, c)

	// Two scopes, the first with two generations: five wraps for each of three recipients are two keys and a rotation.
	old := a.seal(t, "t1", "old")
	if _, err := a.client.Rotate(context.Background(), connect.NewRequest(&sealv1alpha1.RotateRequest{Purpose: conformance.PurposeSeal, Scope: "t1"})); err != nil {
		t.Fatal(err)
	}
	newer := a.seal(t, "t1", "newer")
	other := a.seal(t, "t2", "other")
	if n := len(wrapsOf(items, c.block.Recipient())); n != 3 {
		t.Fatalf("C has %d wraps, want 3 (t1 g1, t1 g2, t2 g1)", n)
	}
	// C has opened one key: it is in C's cache.
	if got, err := c.open("t1", newer); err != nil || got != "newer" {
		t.Fatalf("C before: %q, %v", got, err)
	}

	// C leaves the list. Nothing is removed by a plain pass.
	r.set(a, b)
	if res := rewrap(t, a, false); res.GetRemoved() != 0 || len(wrapsOf(items, c.block.Recipient())) != 3 {
		t.Fatalf("a plain Rewrap removed wraps: %v", res)
	}
	before := len(items.keysWith("seal/wrap/"))
	res := rewrap(t, a, true)
	if res.GetRemoved() != 3 || res.GetWritten() != 0 {
		t.Fatalf("the first pass: %v, want 3 removed and 0 written", res)
	}
	if got := wrapsOf(items, c.block.Recipient()); len(got) != 0 {
		t.Fatalf("C's wraps remain: %v", got)
	}
	if len(items.keysWith("seal/wrap/")) != before-3 {
		t.Fatalf("a wrap of a listed recipient went too: %d, was %d", len(items.keysWith("seal/wrap/")), before)
	}
	for _, e := range []*env{a, b} {
		if n := len(wrapsOf(items, e.block.Recipient())); n != 3 {
			t.Fatalf("a listed recipient has %d wraps, want 3", n)
		}
	}
	mu.Lock()
	if len(removedFacts) != 3 || removedFacts[0].Recipient != c.block.Recipient() {
		t.Fatalf("the facts of the removal: %+v", removedFacts)
	}
	mu.Unlock()

	// Idempotent: the same call with the same list changes nothing.
	snap := snapshot(items)
	if res := rewrap(t, a, true); res.GetRemoved() != 0 || res.GetWritten() != 0 || snapshot(items) != snap {
		t.Fatalf("the second pass was not a no-op: %v", res)
	}
	if res := rewrap(t, b, true); res.GetRemoved() != 0 || snapshot(items) != snap {
		t.Fatalf("B's pass was not a no-op: %v", res)
	}

	// The older generation still opens for the ones that remain, from a cold cache too.
	for _, e := range []*env{a, b} {
		e.block.Forget()
		for _, tc := range []struct {
			scope string
			env   []byte
			want  string
		}{{"t1", old, "old"}, {"t1", newer, "newer"}, {"t2", other, "other"}} {
			if got, err := e.open(tc.scope, tc.env); err != nil || got != tc.want {
				t.Fatalf("%s after the removal: %q, %v", tc.want, got, err)
			}
		}
	}

	// C still holds the key it had opened, in its cache, as the page says: until its own pass, Forget or the time to live.
	if got, err := c.open("t1", newer); err != nil || got != "newer" {
		t.Fatalf("C's cached key should serve until its pass: %q, %v", got, err)
	}
	// C's own pass drops what it holds, though the pass itself is refused: C is not in the list any more.
	if _, err := c.client.Rewrap(context.Background(), connect.NewRequest(&sealv1alpha1.RewrapRequest{})); connect.CodeOf(err) != connect.CodeUnavailable || reasonOf(err) != seal.ReasonWrap {
		t.Fatalf("C's pass: %v", err)
	}
	if _, err := c.open("t1", newer); reasonOf(err) != seal.ReasonWrap {
		t.Fatalf("C opened a key whose wrap was removed after its pass: %v", err)
	}
	// What A seals now, and what C reads with a cold cache, does not open for C.
	later := a.seal(t, "t1", "later")
	c.block.Forget()
	for _, envl := range [][]byte{old, later, other} {
		if _, err := c.open("t1", envl); connect.CodeOf(err) != connect.CodeUnavailable {
			t.Fatalf("C opened after the removal: %v", err)
		}
	}
	if got, err := b.open("t1", later); err != nil || got != "later" {
		t.Fatalf("B: %q, %v", got, err)
	}
}

// The instance that removes never removes its own wrap, whatever the list says: a list without it is refused, an empty list is refused,
// and nothing is deleted.
func TestRewrapRemoveKeepsTheOwnWrapAndRefusesAListWithoutIt(t *testing.T) {
	items := newFakeItems()
	var r ring
	a := start(t, setup{items: items, recipients: r.recipients})
	b := start(t, setup{items: items, recipients: r.recipients})
	r.set(a, b)
	a.seal(t, "t1", "v")
	snap := snapshot(items)

	for name, list := range map[string][]*env{"without this instance": {b}, "empty": nil} {
		r.set(list...)
		_, err := a.client.Rewrap(context.Background(), connect.NewRequest(&sealv1alpha1.RewrapRequest{RemoveUnlisted: true}))
		if connect.CodeOf(err) != connect.CodeUnavailable || reasonOf(err) != seal.ReasonWrap {
			t.Fatalf("a list %s: %v", name, err)
		}
		if snapshot(items) != snap {
			t.Fatalf("a list %s: the store changed", name)
		}
	}
	r.mu.Lock()
	r.list = []*ecdh.PublicKey{nil, nil} // only nil keys is an empty list
	r.mu.Unlock()
	if _, err := a.client.Rewrap(context.Background(), connect.NewRequest(&sealv1alpha1.RewrapRequest{RemoveUnlisted: true})); reasonOf(err) != seal.ReasonWrap || snapshot(items) != snap {
		t.Fatalf("a list of nil keys: %v", err)
	}

	// A list of this instance alone removes B and keeps A's own wrap.
	r.set(a)
	if res := rewrap(t, a, true); res.GetRemoved() != 1 {
		t.Fatalf("removed %d, want 1", res.GetRemoved())
	}
	if len(wrapsOf(items, a.block.Recipient())) != 1 || len(wrapsOf(items, b.block.Recipient())) != 0 {
		t.Fatalf("the wraps after: %v", items.keysWith("seal/wrap/"))
	}
}

// With no list of recipients the block has only itself to match the wraps to, and removing every other wrap would be a mistake: it is
// refused, and a plain pass still works.
func TestRewrapRemoveIsRefusedWithoutAListOfRecipients(t *testing.T) {
	items := newFakeItems()
	var r ring
	a := start(t, setup{items: items, recipients: r.recipients})
	b := start(t, setup{items: items}) // no list
	r.set(a, b)
	a.seal(t, "t1", "v")
	snap := snapshot(items)
	_, err := b.client.Rewrap(context.Background(), connect.NewRequest(&sealv1alpha1.RewrapRequest{RemoveUnlisted: true}))
	if connect.CodeOf(err) != connect.CodeFailedPrecondition || reasonOf(err) != seal.ReasonRecipients {
		t.Fatalf("B with no list: %v", err)
	}
	if snapshot(items) != snap {
		t.Fatal("the store changed")
	}
	rewrap(t, b, false)
}

// A data key that this instance has no wrap of is left alone: it cannot tell whether another instance still opens it from the wraps that
// would go.
func TestRewrapRemoveLeavesAKeyThatThisInstanceDoesNotOpen(t *testing.T) {
	items := newFakeItems()
	var onlyB, onlyA ring
	a := start(t, setup{items: items, recipients: onlyA.recipients})
	b := start(t, setup{items: items, recipients: onlyB.recipients})
	c := start(t, setup{items: items})
	onlyB.set(b, c)
	b.seal(t, "t1", "v") // wrapped for B and C
	onlyA.set(a)
	snap := snapshot(items)
	if res := rewrap(t, a, true); res.GetRemoved() != 0 || snapshot(items) != snap {
		t.Fatalf("A removed wraps of a key it has no wrap of: %v", res)
	}
	// B, with its own wrap, may remove C's.
	onlyB.set(b)
	if res := rewrap(t, b, true); res.GetRemoved() != 1 {
		t.Fatalf("B removed %d", res.GetRemoved())
	}
}

// The delete is guarded by this instance's own wrap: when the key is erased between the listing and the delete, the guard fails, nothing
// is deleted, and the pass is not an error. A key is never left with no wrap by the pass.
func TestRewrapRemoveIsGuardedByTheOwnWrap(t *testing.T) {
	items := newFakeItems()
	var r ring
	a := start(t, setup{items: items, recipients: r.recipients})
	b := start(t, setup{items: items, recipients: r.recipients})
	r.set(a, b)
	a.seal(t, "t1", "v")
	r.set(a)
	var guarded atomic.Int32
	hook := func(req *storev1alpha1.TransactRequest) {
		if len(req.GetDeletes()) == 0 {
			return
		}
		guarded.Add(1)
		// Another instance's Erase takes A's wrap, between A's listing and A's delete.
		for _, k := range items.keysWith("seal/wrap/") {
			if strings.HasSuffix(k, "/"+a.block.Recipient()) {
				items.remove(k)
			}
		}
	}
	items.beforeTransact.Store(&hook)
	res := rewrap(t, a, true)
	items.beforeTransact.Store(nil)
	if guarded.Load() == 0 {
		t.Fatal("the delete never ran")
	}
	if res.GetRemoved() != 0 {
		t.Fatalf("removed %d wraps although the guard failed", res.GetRemoved())
	}
	if len(wrapsOf(items, b.block.Recipient())) != 1 {
		t.Fatalf("B's wrap went with a failed guard: %v", items.keysWith("seal/wrap/"))
	}
}

// The host's rules are asked for the removal on its own, so a host can allow a plain pass and refuse the removal.
func TestRewrapRemoveAsksTheRulesForItsOwnOperation(t *testing.T) {
	items := newFakeItems()
	var r ring
	var ops sync.Map
	rules := seal.RulesFunc(func(ctx context.Context, q seal.Request) (seal.Decision, error) {
		ops.Store(q.Op, true)
		if q.Op == seal.OpRewrapRemove {
			return seal.Decision{}, fmt.Errorf("no")
		}
		return conformance.Rules().Decide(ctx, q)
	})
	a := start(t, setup{items: items, recipients: r.recipients, rules: rules})
	b := start(t, setup{items: items, recipients: r.recipients})
	r.set(a, b)
	a.seal(t, "t1", "v")
	r.set(a)
	rewrap(t, a, false)
	if _, ok := ops.Load(seal.OpRewrapRemove); ok {
		t.Fatal("a plain pass asked for the removal")
	}
	snap := snapshot(items)
	if _, err := a.client.Rewrap(context.Background(), connect.NewRequest(&sealv1alpha1.RewrapRequest{RemoveUnlisted: true})); connect.CodeOf(err) != connect.CodePermissionDenied || reasonOf(err) != seal.ReasonRule {
		t.Fatalf("the removal was not refused by the rules: %v", err)
	}
	if snapshot(items) != snap {
		t.Fatal("the store changed")
	}
}

// Many keys go in few transactions, each within the 100 operations that every store driver takes, with the guards counted.
func TestRewrapRemoveBatchesWithinTheStoreLimit(t *testing.T) {
	items := newFakeItems()
	var r ring
	a := start(t, setup{items: items, recipients: r.recipients})
	b := start(t, setup{items: items, recipients: r.recipients})
	r.set(a, b)
	const keys = 130
	for i := range keys {
		a.seal(t, fmt.Sprintf("s%03d", i), "v")
	}
	r.set(a)
	var most atomic.Int32
	hook := func(req *storev1alpha1.TransactRequest) {
		n := int32(len(req.GetConditions()) + len(req.GetPuts()) + len(req.GetDeletes())) //nolint:gosec // small
		for {
			m := most.Load()
			if n <= m || most.CompareAndSwap(m, n) {
				return
			}
		}
	}
	items.beforeTransact.Store(&hook)
	res := rewrap(t, a, true)
	items.beforeTransact.Store(nil)
	if res.GetRemoved() != keys || len(wrapsOf(items, b.block.Recipient())) != 0 || len(wrapsOf(items, a.block.Recipient())) != keys {
		t.Fatalf("removed %d of %d, B has %d wraps, A has %d", res.GetRemoved(), keys, len(wrapsOf(items, b.block.Recipient())), len(wrapsOf(items, a.block.Recipient())))
	}
	if most.Load() > 100 {
		t.Fatalf("a transaction of %d operations", most.Load())
	}
}
