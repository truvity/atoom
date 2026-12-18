package token_test

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	"github.com/truvity/atoom/blocks/token"
	tokenv1alpha1 "github.com/truvity/atoom/blocks/token/gen/atoom/token/v1alpha1"
	"github.com/truvity/atoom/blocks/token/gen/atoom/token/v1alpha1/tokenv1alpha1connect"
	"github.com/truvity/atoom/blocks/token/internal/tokentest"
	"github.com/truvity/atoom/common/refusal"
)

// wantRefusalField is wantRefusal with the path of the field at fault.
func wantRefusalField(t *testing.T, err error, code connect.Code, reason, field string) {
	t.Helper()
	wantRefusal(t, err, code, reason)
	if f, _ := refusal.FieldPath(err); f != field {
		t.Fatalf("the field of %v is %q, want %q", err, f, field)
	}
}

// maxRevoked is the number of revoked entries past which a Revoke of a kid the ring does not hold is refused (token.MaxRevoked).
const maxRevoked = 256

// The revocations of kids that the ring never held are bounded, so that they cannot fill the ring's item and stop every later write:
// past the bound such a Revoke is refused (resource_exhausted, reason ring, field kid), while a Revoke of a kid that the ring holds is
// always taken, and the ring keeps room for the next generation.
func TestRevocationsOfUnseenKidsAreBoundedAndARevokeOfAHeldKidAlwaysTakes(t *testing.T) {
	if maxRevoked != token.MaxRevoked {
		t.Fatalf("token.MaxRevoked is %d, the test's bound %d", token.MaxRevoked, maxRevoked)
	}
	e := newWrapped(t, nil)
	pair := e.ring().GetKeys()[0]
	pad := strings.Repeat("x", 480) // long kids, so that the bound and not the item's size is what refuses
	for i := range maxRevoked {
		if err := e.revoke(e.server, fmt.Sprintf("unseen-%03d-%s", i, pad)); err != nil {
			t.Fatalf("revocation %d of an unseen kid: %v", i, err)
		}
	}
	err := e.revoke(e.server, "unseen-one-more-"+pad)
	wantRefusalField(t, err, connect.CodeResourceExhausted, token.ReasonRing, "kid")

	// The kid that signs is revoked, whatever the bound: the ring holds it.
	if err := e.revoke(e.server, pair.GetKid()); err != nil {
		t.Fatalf("the Revoke of the pair that signs: %v", err)
	}
	if _, err := e.sign(e.server); err == nil {
		t.Fatal("the revoked pair signed")
	}
	// The ring keeps room: the minter replaces the pair and makes the next generation, and the replacement signs.
	e.reconcile(e.minter)
	e.clock.add(11*time.Hour + 40*time.Minute)
	e.reconcile(e.minter)
	if res := e.mustSign(); res.GetKid() == pair.GetKid() {
		t.Fatal("the revoked kid signs again")
	}
	if n := len(e.items.Value(ringItem)); n > token.MaxRingItem {
		t.Fatalf("the ring item is %d octets", n)
	}
}

// slotRingItem is the store key of the ring of ringPurpose.
const slotRingItem = token.DefaultRingPrefix + ringName

// readItem and writeItem read and change a ring item as another writer of the store would.
func readItem(t *testing.T, items *tokentest.Items, key string) *tokenv1alpha1.RingState {
	t.Helper()
	st := &tokenv1alpha1.RingState{}
	if err := proto.Unmarshal(items.Value(key), st); err != nil {
		t.Fatal(err)
	}
	return st
}

func writeItem(t *testing.T, items *tokentest.Items, key string, st *tokenv1alpha1.RingState) {
	t.Helper()
	raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(st)
	if err != nil {
		t.Fatal(err)
	}
	items.Put(key, raw)
}

func revokeRing(c tokenv1alpha1connect.TokenServiceClient, kid string) error {
	_, err := c.Revoke(context.Background(), connect.NewRequest(&tokenv1alpha1.RevokeRequest{Purpose: ringName, Kid: kid}))
	return err
}

// Only a revocation of a kid that the ring never held counts toward MaxRevoked: revoking keys of slots that the ring holds, however many,
// leaves the bound to the unseen kids, and the mark that tells the two apart (the slot source of a compacted entry) stays in the item.
func TestRevocationsOfHeldSlotKeysDoNotCountTowardTheBound(t *testing.T) {
	c := newClock()
	items := tokentest.NewItems()
	s := newStack(t, stackOptions{purposes: []token.Purpose{ringPurpose("")}, items: items, clock: c.now})
	st := readItem(t, items, slotRingItem)
	if len(st.GetKeys()) != 1 {
		t.Fatalf("the ring after the start holds %d keys", len(st.GetKeys()))
	}
	spki := st.GetKeys()[0].GetSpkiDer()
	now := c.now().UnixMilli()
	for i := range maxRevoked {
		kid := fmt.Sprintf("held-%03d", i)
		keyID := kid
		if i%2 == 1 {
			keyID = fmt.Sprintf("key-%03d", i) // a key_id that is not the kid stays, and a key_id that is goes
		}
		st.Keys = append(st.Keys, &tokenv1alpha1.RingKey{
			Kid: kid, KeyId: keyID, Algorithm: "ES256", SpkiDer: spki, Node: "node-b", Slot: ringName,
			State: tokenv1alpha1.KeyState_KEY_STATE_RETIRING, AddedUnixMs: now - 60_000, StateSinceUnixMs: now - 30_000,
		})
	}
	writeItem(t, items, slotRingItem, st)
	for i := range maxRevoked {
		if err := revokeRing(s.client, fmt.Sprintf("held-%03d", i)); err != nil {
			t.Fatalf("the Revoke of held key %d: %v", i, err)
		}
	}
	for i := range maxRevoked {
		if err := revokeRing(s.client, fmt.Sprintf("unseen-%03d", i)); err != nil {
			t.Fatalf("the Revoke of unseen kid %d after %d revocations of held keys: %v", i, maxRevoked, err)
		}
	}
	wantRefusalField(t, revokeRing(s.client, "unseen-one-more"), connect.CodeResourceExhausted, token.ReasonRing, "kid")

	for _, k := range readItem(t, items, slotRingItem).GetKeys() {
		if !strings.HasPrefix(k.GetKid(), "held-") {
			continue
		}
		var i int
		if _, err := fmt.Sscanf(k.GetKid(), "held-%03d", &i); err != nil {
			t.Fatal(err)
		}
		wantKeyID := ""
		if i%2 == 1 {
			wantKeyID = fmt.Sprintf("key-%03d", i)
		}
		if k.GetState() != tokenv1alpha1.KeyState_KEY_STATE_REVOKED || k.GetSource() != tokenv1alpha1.KeySource_KEY_SOURCE_SLOT ||
			k.GetKeyId() != wantKeyID || k.GetNode() != "" || k.GetSlot() != "" || len(k.GetSpkiDer()) != 0 {
			t.Fatalf("the compacted entry of a held slot key: %v", k)
		}
	}
}

// A Revoke of a kid that the ring holds is taken however full the item is: the compacted entry is smaller than the one it replaces.
func TestARevokeOfAHeldKidFitsANearlyFullItem(t *testing.T) {
	c := newClock()
	items := tokentest.NewItems()
	s := newStack(t, stackOptions{purposes: []token.Purpose{ringPurpose("")}, items: items, clock: c.now})
	st := readItem(t, items, slotRingItem)
	held := st.GetKeys()[0].GetKid()
	// Revoked entries of held keys, which nothing forgets, fill the item to within 100 octets of its limit.
	filler := func(i int) *tokenv1alpha1.RingKey {
		return &tokenv1alpha1.RingKey{
			Kid: fmt.Sprintf("filler-%04d", i), KeyId: strings.Repeat("k", 400), Algorithm: "ES256", Source: tokenv1alpha1.KeySource_KEY_SOURCE_SLOT,
			State: tokenv1alpha1.KeyState_KEY_STATE_REVOKED, AddedUnixMs: c.now().UnixMilli(), StateSinceUnixMs: c.now().UnixMilli(),
		}
	}
	i := 0
	for ; proto.Size(st) < token.MaxRingItem-1000; i++ {
		st.Keys = append(st.Keys, filler(i))
	}
	last := filler(i)
	st.Keys = append(st.Keys, last)
	for proto.Size(st) < token.MaxRingItem-100 {
		last.KeyId += "k"
	}
	writeItem(t, items, slotRingItem, st)

	if err := revokeRing(s.client, held); err != nil {
		t.Fatalf("the Revoke of the held key in an item %d octets from its limit: %v", token.MaxRingItem-len(items.Value(slotRingItem)), err)
	}
	after := readItem(t, items, slotRingItem)
	if n := len(items.Value(slotRingItem)); n > token.MaxRingItem || len(after.GetKeys()) != len(st.GetKeys()) {
		t.Fatalf("the item after the Revoke: %d octets, %d keys (was %d)", n, len(after.GetKeys()), len(st.GetKeys()))
	}
	if k := after.GetKeys()[0]; k.GetKid() != held || k.GetState() != tokenv1alpha1.KeyState_KEY_STATE_REVOKED {
		t.Fatalf("the held key after the Revoke: %v", k)
	}
}

// A revoked key of a slot is compacted (its key_id, equal to its kid here, goes), and the slot that still holds the key presents it again
// at every call: it is found by its kid, records no joined fact and stays revoked.
func TestACompactedRevokedSlotKeyPresentedAgainStaysRevoked(t *testing.T) {
	c := newClock()
	var mu sync.Mutex
	var facts []token.Event
	s := newStack(t, stackOptions{purposes: []token.Purpose{ringPurpose("ring-a", "ring-a", "ring-b")}, clock: c.now, observe: func(_ context.Context, e token.Event) {
		if e.Action == token.EventRing {
			mu.Lock()
			facts = append(facts, e)
			mu.Unlock()
		}
	}})
	a := kidOf(t, s, "ring-a")
	names := map[string]string{a: "A"}
	if err := revokeRing(s.client, a); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	facts = nil
	mu.Unlock()
	for range 3 {
		c.add(time.Minute)
		if got := ringStates(t, s.client, names); got != "A:revoked" {
			t.Fatalf("the ring with slot a's revoked key presented again is %q", got)
		}
		_, err := ringSign(t, s.client)
		wantRefusal(t, err, connect.CodeUnavailable, token.ReasonNotActive)
	}
	mu.Lock()
	defer mu.Unlock()
	for _, f := range facts {
		if f.Kid == a {
			t.Fatalf("a fact of the revoked key presented again: %+v", f)
		}
	}
	res, err := s.client.Ring(context.Background(), connect.NewRequest(&tokenv1alpha1.RingRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	if k := res.Msg.GetRings()[0].GetKeys()[0]; k.GetKeyId() != "" || k.GetNode() != "" || k.GetSlot() != "" || len(k.GetSpkiDer()) != 0 {
		t.Fatalf("the Ring call's revoked entry: %v", k)
	}
}

// A write that the tombstones would take past MaxRingItem forgets the oldest tombstones first (each with a fact), as beyond MaxDropped, and
// does not fail: the next generation is made though the item was nearly full.
func TestTombstonesMakeRoomForAWriteThatWouldNotFit(t *testing.T) {
	e := newWrapped(t, nil)
	now := e.clock.now()
	e.rewriteRing(func(st *tokenv1alpha1.RingState) {
		tomb := func(i int, node string) *tokenv1alpha1.RingKey {
			return &tokenv1alpha1.RingKey{
				Kid: fmt.Sprintf("tomb-%04d", i), KeyId: strings.Repeat("k", 400), Node: node, Algorithm: "ES256",
				State: tokenv1alpha1.KeyState_KEY_STATE_DROPPED, AddedUnixMs: now.Add(-48 * time.Hour).UnixMilli(),
				StateSinceUnixMs: now.Add(-time.Duration(1000-i) * time.Minute).UnixMilli(),
			}
		}
		i := 0
		for ; proto.Size(st) < token.MaxRingItem-2000; i++ {
			st.Keys = append(st.Keys, tomb(i, strings.Repeat("n", 1000)))
		}
		// The last one fills the item to within 100 octets of its limit.
		last := tomb(i, "")
		st.Keys = append(st.Keys, last)
		for proto.Size(st) < token.MaxRingItem-100 {
			last.Node += "n"
		}
	})
	if n := len(e.ring().GetKeys()); n > token.MaxDropped+1 {
		t.Fatalf("the test's item holds %d keys: more tombstones than MaxDropped, which a plan forgets anyway", n)
	}

	// 23:40: the minter makes the next generation, which the item can hold only once the oldest tombstones are forgotten.
	e.clock.add(11*time.Hour + 40*time.Minute)
	res, err := e.minter.Reconcile(context.Background(), connect.NewRequest(&tokenv1alpha1.ReconcileRequest{}))
	if err != nil {
		t.Fatalf("the minter's Reconcile over a nearly full item: %v", err)
	}
	var forgotten []string
	for _, c := range res.Msg.GetChanges() {
		if c.GetChange() == token.ChangeForgotten {
			forgotten = append(forgotten, c.GetKid())
		}
	}
	if len(forgotten) == 0 || forgotten[0] != "tomb-0000" {
		t.Fatalf("the tombstones forgotten are %q, want the oldest first", forgotten)
	}
	var made bool
	for _, k := range e.ring().GetKeys() {
		made = made || (k.GetGeneration() == e.generation()+1 && k.GetState() == tokenv1alpha1.KeyState_KEY_STATE_PRE_PUBLISHED && len(k.GetWrappedBlob()) > 0)
	}
	if !made || e.mintRoot.Generates.Load() != 2 {
		t.Fatalf("the next generation was not made (%d pairs made)", e.mintRoot.Generates.Load())
	}
	if n := len(e.items.Value(ringItem)); n > token.MaxRingItem {
		t.Fatalf("the ring item is %d octets", n)
	}
}

// A revoked wrapped pair is forgotten once its seal window has ended: it signs nowhere any more (the seal block refuses its generation),
// it is in no key set and no verification, and no minter makes the same pair again, so the ring needs it no longer.
func TestARevokedWrappedPairIsForgottenWhenItsSealWindowEnds(t *testing.T) {
	e := newWrapped(t, nil)
	pair := e.ring().GetKeys()[0]
	if err := e.revoke(e.server, pair.GetKid()); err != nil {
		t.Fatal(err)
	}
	e.reconcile(e.minter) // the replacement, under the same generation
	held := func() bool {
		for _, k := range e.ring().GetKeys() {
			if k.GetKid() == pair.GetKid() {
				return true
			}
		}
		return false
	}
	// 23:40: the next generation is made; midnight: it signs. The revoked pair's seal window ends token.SealOverlap after midnight.
	e.clock.add(11*time.Hour + 40*time.Minute)
	e.reconcile(e.minter)
	e.clock.add(20 * time.Minute)
	e.reconcile(e.server)
	if !held() {
		t.Fatal("the revoked pair was forgotten inside its seal window")
	}
	e.clock.add(token.SealOverlap)
	ring := e.reconcile(e.server)
	if held() {
		t.Fatal("the revoked pair is still in the ring after its seal window ended")
	}
	for _, k := range ring.GetKeys() {
		if k.GetKid() == pair.GetKid() {
			t.Fatal("the Ring call shows the forgotten pair")
		}
	}
	var fact bool
	for _, ev := range e.events {
		fact = fact || (ev.Action == token.EventRing && ev.Kid == pair.GetKid() && ev.Change == token.ChangeForgotten)
	}
	if !fact {
		t.Fatal("no fact of the forgotten pair")
	}
}
