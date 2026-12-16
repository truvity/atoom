package seal

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"testing"
	"time"
)

// A wiped pair has no private scalar left in the words of its big integer, and a wiped entry is not used.
func TestAnOpenedPairIsZeroedWhenItIsWiped(t *testing.T) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	words := k.D.Bits() //nolint:staticcheck // SA1019: the test reads the words that the wipe must zero
	nonzero := false
	for _, w := range words {
		nonzero = nonzero || w != 0
	}
	if !nonzero {
		t.Fatal("a zero private key")
	}
	e := &pairEntry{key: k}
	e.wipe()
	for i, w := range words {
		if w != 0 {
			t.Fatalf("word %d of the private scalar survives the wipe", i)
		}
	}
	if used, _ := e.use(func(*ecdsa.PrivateKey, string) error { t.Fatal("a wiped entry was used"); return nil }); used {
		t.Fatal("a wiped entry was used")
	}
}

// The cache holds at most MaxWrappedCache pairs: past it the one that expires first is wiped and dropped.
func TestThePairCacheIsBounded(t *testing.T) {
	now := time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)
	c := newPairCache(time.Minute, func() time.Time { return now })
	var first *pairEntry
	for i := range MaxWrappedCache + 5 {
		k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		ref := pairRef{scope: "s", generation: uint32(i)}
		e := c.put(ref, k, "kid")
		if i == 0 {
			first = e
		}
		now = now.Add(time.Millisecond)
	}
	c.mu.Lock()
	n := len(c.m)
	c.mu.Unlock()
	if n != MaxWrappedCache {
		t.Fatalf("%d entries, want %d", n, MaxWrappedCache)
	}
	if c.get(pairRef{scope: "s", generation: 0}) != nil {
		t.Fatal("the entry that expires first is still there")
	}
	// Its wipe runs in a goroutine of its own: it ends.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		first.mu.RLock()
		dead := first.dead
		first.mu.RUnlock()
		if dead {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("the dropped entry was not wiped")
}
