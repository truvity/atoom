package usbccidtest_test

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/truvity/atoom/key/usbccid"
	"github.com/truvity/atoom/key/usbccid/usbccidtest"
)

// Tests of the simulator that hold what the review round fixed, each with a neighbour that already held.

func TestNegativeOutCostIsZeroAndTheClockNeverGoesBack(t *testing.T) {
	for _, tt := range []struct {
		name string
		cost time.Duration
		want time.Duration
	}{
		{"a negative cost is zero", -time.Second, 0},
		{"the smallest negative cost is zero", -1, 0},
		{"a cost of zero", 0, 0},
		{"a cost of 5 ms", 5 * time.Millisecond, 5 * time.Millisecond},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r := claimed(t, nil, usbccidtest.Spec{})
			r.dev.OutCost(tt.cost)
			before := r.clock.Now()
			r.send(t, msg(cmdSlotStatus, 1, 0, 0, 0, nil))
			if got := r.clock.Now().Sub(before); got != tt.want {
				t.Errorf("one write moved the clock by %v, want %v", got, tt.want)
			}
		})
	}
	// A later positive cost works after a negative one, and the last setting is the one that counts.
	r := claimed(t, nil, usbccidtest.Spec{})
	r.dev.OutCost(-time.Hour)
	r.dev.OutCost(2 * time.Millisecond)
	before := r.clock.Now()
	r.send(t, msg(cmdSlotStatus, 1, 0, 0, 0, nil))
	if got := r.clock.Now().Sub(before); got != 2*time.Millisecond {
		t.Errorf("a cost of 2 ms after a negative one: %v", got)
	}
}

func TestAnOverrunIsDueAfterTheCardsWait(t *testing.T) {
	const wait = 3 * time.Second
	for _, tt := range []struct {
		name string
		resp int // length of the response of the card
		want byte
	}{
		{"a response that fits is heard after the wait", 100, 0x00},
		{"a response of exactly one message is heard after the wait", 261, 0x00},
		{"a response that does not fit is refused after the wait", 262, 0xFC},
		{"a response that is far too long is refused after the wait", 400, 0xFC},
	} {
		t.Run(tt.name, func(t *testing.T) {
			card := newRecCard()
			card.answer = func([]byte) ([]byte, time.Duration) { return withSW(tt.resp), wait }
			r := claimed(t, card, usbccidtest.Spec{ShortAPDU: true})
			r.powerOn(t)
			r.send(t, msg(cmdXfrBlock, 2, 0, 0, 0, selectAPDU))
			start := r.clock.Now()
			// Nothing before the wait is over.
			if _, err := r.port.BulkIn(epIn, make([]byte, 512), wait-time.Nanosecond); !errors.Is(err, usbccid.ErrTimeout) {
				t.Fatalf("BulkIn before the wait is over: %v, want a timeout", err)
			}
			a := parse(t, mustRead(t, r))
			if got := r.clock.Now().Sub(start); got != wait {
				t.Errorf("the answer came after %v, want the card's %v", got, wait)
			}
			if a.errb != tt.want || a.seq != 2 {
				t.Errorf("error byte 0x%02X seq %d, want 0x%02X seq 2", a.errb, a.seq, tt.want)
			}
		})
	}
}

func mustRead(t *testing.T, r *rig) []byte {
	t.Helper()
	buf := make([]byte, 1024)
	n, err := r.port.BulkIn(epIn, buf, budget)
	if err != nil {
		t.Fatal(err)
	}
	return buf[:n]
}

func TestAScriptedGoneWinsOverAStall(t *testing.T) {
	stall := fmt.Errorf("stall: %w", usbccid.ErrStalled)
	gone := fmt.Errorf("unplugged: %w", usbccid.ErrGone)
	t.Run("a stalled handle goes when the device goes", func(t *testing.T) {
		r := claimed(t, nil, usbccidtest.Spec{})
		r.dev.FailNext(usbccidtest.DirIn, stall)
		if _, err := r.port.BulkIn(epIn, make([]byte, 8), budget); !errors.Is(err, usbccid.ErrStalled) {
			t.Fatalf("the stall: %v", err)
		}
		r.dev.FailNext(usbccidtest.DirOut, gone)
		if _, err := r.port.BulkOut(epOut, msg(cmdSlotStatus, 1, 0, 0, 0, nil), budget); !errors.Is(err, usbccid.ErrGone) || errors.Is(err, usbccid.ErrStalled) {
			t.Fatalf("after a stall and a device that goes: %v, want ErrGone alone", err)
		}
		// Gone from then on, for the calls that gone latches, in both directions.
		if _, err := r.port.BulkIn(epIn, make([]byte, 8), budget); !errors.Is(err, usbccid.ErrGone) {
			t.Errorf("BulkIn after: %v, want ErrGone", err)
		}
		if _, err := r.port.Descriptors(); !errors.Is(err, usbccid.ErrGone) {
			t.Errorf("Descriptors after: %v, want ErrGone", err)
		}
		if err := r.port.Release(2); err != nil {
			t.Errorf("Release: %v", err)
		}
	})
	t.Run("the direction of the failure is the direction of the call", func(t *testing.T) {
		r := claimed(t, nil, usbccidtest.Spec{})
		r.dev.FailNext(usbccidtest.DirIn, stall)
		_, _ = r.port.BulkIn(epIn, make([]byte, 8), budget)
		r.dev.FailNext(usbccidtest.DirIn, gone)
		if _, err := r.port.BulkOut(epOut, nil, budget); !errors.Is(err, usbccid.ErrStalled) {
			t.Errorf("a write while a gone is scripted for reads: %v, want the stall", err)
		}
		if _, err := r.port.BulkIn(epIn, make([]byte, 8), budget); !errors.Is(err, usbccid.ErrGone) {
			t.Errorf("a read: %v, want ErrGone", err)
		}
	})
	t.Run("another failure does not lift a stall", func(t *testing.T) {
		r := claimed(t, nil, usbccidtest.Spec{})
		r.dev.FailNext(usbccidtest.DirIn, stall)
		_, _ = r.port.BulkIn(epIn, make([]byte, 8), budget)
		boom := errors.New("boom")
		r.dev.FailNext(usbccidtest.DirIn, boom)
		if _, err := r.port.BulkIn(epIn, make([]byte, 8), budget); !errors.Is(err, usbccid.ErrStalled) || errors.Is(err, boom) {
			t.Errorf("a stalled handle with another failure scripted: %v, want the stall", err)
		}
	})
	t.Run("a handle that is not stalled goes as before, and the stall alone stays", func(t *testing.T) {
		r := claimed(t, nil, usbccidtest.Spec{})
		r.dev.FailNext(usbccidtest.DirOut, gone)
		if _, err := r.port.BulkOut(epOut, msg(cmdSlotStatus, 1, 0, 0, 0, nil), budget); !errors.Is(err, usbccid.ErrGone) {
			t.Errorf("a gone device: %v", err)
		}
		r2 := claimed(t, nil, usbccidtest.Spec{})
		r2.dev.FailNext(usbccidtest.DirIn, stall)
		_, _ = r2.port.BulkIn(epIn, make([]byte, 8), budget)
		for range 3 {
			if _, err := r2.port.BulkIn(epIn, make([]byte, 8), budget); !errors.Is(err, usbccid.ErrStalled) || errors.Is(err, usbccid.ErrGone) {
				t.Errorf("a stalled handle: %v, want ErrStalled alone", err)
			}
		}
	})
	t.Run("ErrClosed still wins over both", func(t *testing.T) {
		r := claimed(t, nil, usbccidtest.Spec{})
		r.dev.FailNext(usbccidtest.DirIn, stall)
		_, _ = r.port.BulkIn(epIn, make([]byte, 8), budget)
		r.dev.FailNext(usbccidtest.DirIn, gone)
		_ = r.port.Close()
		if _, err := r.port.BulkIn(epIn, make([]byte, 8), budget); !errors.Is(err, usbccid.ErrClosed) || errors.Is(err, usbccid.ErrGone) {
			t.Errorf("after Close: %v", err)
		}
	})
}

func TestMessageLengthBelowTheMinimumIsRefusedByNewDevice(t *testing.T) {
	if usbccidtest.MinMessageLength != 43 {
		t.Fatalf("MinMessageLength = %d, want 43: the 10-byte header and the 33 bytes of the longest answer to reset", usbccidtest.MinMessageLength)
	}
	for _, n := range []uint32{1, 9, 10, 11, 20, 42} {
		func() {
			defer func() {
				p := recover()
				text, _ := p.(string)
				if p == nil || !strings.Contains(text, "MaxMessageLength") || !strings.Contains(text, "43") {
					t.Errorf("MaxMessageLength %d: panic %v, want one that names the field and the number 43", n, p)
				}
			}()
			usbccidtest.NewDevice(nil, nil, usbccidtest.Spec{MaxMessageLength: n})
		}()
	}
	// 43 and above are built, with the default for zero, and the real reader's own refusal below 271 is its business.
	for _, n := range []uint32{0, 43, 44, 270, 271, 272, 70000} {
		usbccidtest.NewDevice(nil, nil, usbccidtest.Spec{MaxMessageLength: n})
	}
}

func TestADeviceAtTheSmallestMessageLengthHonoursIt(t *testing.T) {
	longATR := append([]byte{0x3B, 0x80}, bytes.Repeat([]byte{0x01}, 31)...) // 33 bytes
	card := newRecCard()
	card.atr = longATR
	card.answer = func([]byte) ([]byte, time.Duration) { return withSW(100), 0 }
	r := claimed(t, card, usbccidtest.Spec{MaxMessageLength: usbccidtest.MinMessageLength})
	a := r.ask(t, msg(cmdPowerOn, 1, 0, 0, 0, nil))
	if a.status != 0 || !bytes.Equal(a.data, longATR) || len(a.raw) != 43 {
		t.Errorf("the longest answer to reset: status 0x%02X, %d bytes in all", a.status, len(a.raw))
	}
	// A response of 100 bytes in blocks of 33: begin, middle, middle, end, and no block above the length.
	a = r.ask(t, msg(cmdXfrBlock, 2, 0, 0, 0, selectAPDU))
	var got []byte
	var chains []byte
	for i := 0; ; i++ {
		if len(a.raw) > 43 {
			t.Fatalf("a message of %d bytes from a device whose largest is 43", len(a.raw))
		}
		got, chains = append(got, a.data...), append(chains, a.chain)
		if a.chain == 0 || a.chain == 2 || i > 10 {
			break
		}
		a = r.ask(t, msg(cmdXfrBlock, byte(3+i), 0, 0, 0x10, nil))
	}
	if !bytes.Equal(got, withSW(100)) || !bytes.Equal(chains, []byte{1, 3, 3, 2}) {
		t.Errorf("chain %v, %d bytes: want 1 3 3 2 and the 100 bytes", chains, len(got))
	}
	// A card whose answer to reset is longer than any a card has is refused, not sent over the length.
	card2 := newRecCard()
	card2.atr = make([]byte, 34)
	card2.atr[0] = 0x3B
	r2 := claimed(t, card2, usbccidtest.Spec{MaxMessageLength: usbccidtest.MinMessageLength})
	if a := r2.ask(t, msg(cmdPowerOn, 1, 0, 0, 0, nil)); a.status != 0x41 || a.errb != 0xFC || len(a.raw) != 10 {
		t.Errorf("an answer to reset of 34 bytes: status 0x%02X error 0x%02X, %d bytes, want a failed answer with XFR_OVERRUN", a.status, a.errb, len(a.raw))
	}
	// Neighbour: the same card at the default length answers whole.
	r3 := claimed(t, card2, usbccidtest.Spec{})
	if a := r3.ask(t, msg(cmdPowerOn, 1, 0, 0, 0, nil)); a.status != 0 || len(a.data) != 34 {
		t.Errorf("at the default length: status 0x%02X, %d data bytes", a.status, len(a.data))
	}
}
