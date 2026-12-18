package seal

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"sync/atomic"
	"testing"
	"time"
)

// A sweep zeroes every data key and every pair whose time has ended, and drops the current generations that have ended, with no lookup;
// what has not ended stays as it was.
func TestASweepZeroesWhatHasEnded(t *testing.T) {
	now := time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	c := newCache(time.Minute, clock)
	oldKey, newKey := bytes.Repeat([]byte{7}, 32), bytes.Repeat([]byte{9}, 32)
	old := c.put(keyRef{scope: "a", purpose: "p", generation: 1}, oldKey, nil, false, nil)
	c.setGeneration(line{"a", "p"}, 1)
	now = now.Add(30 * time.Second)
	fresh := c.put(keyRef{scope: "b", purpose: "p", generation: 1}, newKey, nil, false, nil)

	pc := newPairCache(time.Hour, clock)
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	words := k.D.Bits() //nolint:staticcheck // SA1019: the test reads the words that the wipe must zero
	pair := pc.put(pairRef{scope: "s", generation: 1}, k, "kid", now.Add(time.Minute), &atomic.Bool{})

	now = now.Add(31 * time.Second) // the first key and the generation have ended; the second key and the pair have not
	c.sweep()
	pc.sweep()
	if !bytes.Equal(oldKey, make([]byte, 32)) || !old.dead {
		t.Fatal("the key whose time to live ended was not zeroed")
	}
	if fresh.dead || !bytes.Equal(newKey, bytes.Repeat([]byte{9}, 32)) {
		t.Fatal("a key that has not ended was wiped")
	}
	if _, ok := c.current[line{"a", "p"}]; ok {
		t.Fatal("the current generation that ended is still known")
	}
	if len(c.m) != 1 || pair.dead || len(pc.m) != 1 {
		t.Fatalf("the sweep dropped what has not ended: %d keys, %d pairs", len(c.m), len(pc.m))
	}

	now = now.Add(time.Minute) // the pair's window has ended, before its time to live
	pc.sweep()
	if !pair.dead || len(pc.m) != 0 {
		t.Fatal("the pair whose window ended is still in the cache")
	}
	for i, w := range words {
		if w != 0 {
			t.Fatalf("word %d of the pair's scalar survives the sweep", i)
		}
	}
}

// A put that a drop overtook keeps nothing and zeroes the key it was given.
func TestAStalePutKeepsNothing(t *testing.T) {
	c := newCache(time.Minute, time.Now)
	key := bytes.Repeat([]byte{5}, 32)
	if e := c.put(keyRef{purpose: "p", generation: 1}, key, nil, false, func() bool { return true }); e != nil {
		t.Fatal("a stale put returned an entry")
	}
	if len(c.m) != 0 {
		t.Fatal("a stale put is in the cache")
	}
	if !bytes.Equal(key, make([]byte, 32)) {
		t.Fatal("the key of a stale put was not zeroed")
	}
}
