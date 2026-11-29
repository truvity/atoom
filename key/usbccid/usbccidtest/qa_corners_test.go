package usbccidtest_test

import (
	"bytes"
	"testing"
	"time"

	"github.com/truvity/atoom/key/usbccid/usbccidtest"
)

// A device that keeps sending (NotQuiet) sends a stale message only when the pipe is empty: what is queued is read in its place, and
// nothing stale is left behind a message that was read.
func TestQaNotQuietSendsOnlyIntoAnEmptyPipe(t *testing.T) {
	dev, port, _ := qaClaimed(t, nil, usbccidtest.Spec{})
	dev.NotQuiet()
	for seq := byte(1); seq <= 4; seq++ {
		if _, err := port.BulkOut(epOut, qaMsg(0x65, seq, 0, 0, nil), budget); err != nil {
			t.Fatal(err)
		}
		if a := qaRead(t, port); len(a) != 10 || a[0] != 0x81 || a[6] != seq {
			t.Fatalf("with a message queued, a read gave % X, want the answer for %d and not a stale message", a, seq)
		}
	}
	// A message of several packets: the packets are not interleaved with stale ones.
	dev.InjectLate(9, bytes.Repeat([]byte{7}, 200))
	a := qaRead(t, port)
	if len(a) != 210 || a[6] != 9 {
		t.Fatalf("a long message with a stale one behind it: %d bytes, want the 210 of the message alone", len(a))
	}
}

// The R27 byte of a bPowerSelect that is none, for every value of the byte: 0 to 3 are taken, the other 252 refused with error 7.
func TestQaEveryPowerSelectValue(t *testing.T) {
	_, port, _ := qaClaimed(t, &qaCard{atr: qaAtr()}, usbccidtest.Spec{})
	for sel := range 256 {
		if _, err := port.BulkOut(epOut, qaMsg(0x62, byte(sel), qaByte(sel), 0, nil), budget); err != nil {
			t.Fatal(err)
		}
		a := qaRead(t, port)
		switch {
		case sel <= 3 && (a[7] != 0 || len(a) != 24):
			t.Errorf("bPowerSelect %d: status 0x%02X, %d bytes: want the answer to reset", sel, a[7], len(a))
		case sel > 3 && (a[7]&0xC0 != 0x40 || a[8] != 7 || len(a) != 10):
			t.Errorf("bPowerSelect %d: status 0x%02X error %d, want a failed DataBlock with error 7", sel, a[7], a[8])
		}
	}
}

// scribbler is a card that keeps the command it was given and then writes over it, as a card with a bug could.
type scribbler struct {
	kept [][]byte
}

func (*scribbler) PowerOn() []byte { return qaAtr() }
func (*scribbler) PowerOff()       {}
func (c *scribbler) Exchange(apdu []byte) ([]byte, time.Duration) {
	c.kept = append(c.kept, apdu) // not a copy: the card keeps what it was handed
	want := bytes.Clone(apdu)
	for i := range apdu {
		apdu[i] ^= 0xFF
	}
	_ = want
	return []byte{0x90, 0x00}, 0
}

// The card is handed a command of its own: it cannot change the bytes that the host wrote, and what it keeps is not cleared behind its back
// when the simulator is done with a command that came in parts.
func TestQaTheCardIsGivenACommandOfItsOwn(t *testing.T) {
	t.Run("whole", func(t *testing.T) {
		card := &scribbler{}
		_, port, _ := qaClaimed(t, card, usbccidtest.Spec{})
		_, _ = port.BulkOut(epOut, qaMsg(0x62, 1, 0, 0, nil), budget)
		qaRead(t, port)
		apdu := qaBytes(1, 40)
		m := qaMsg(0x6F, 2, 0, 0, apdu)
		orig := bytes.Clone(m)
		if _, err := port.BulkOut(epOut, m, budget); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(m, orig) {
			t.Errorf("the card changed the host's buffer")
		}
	})
	t.Run("in parts", func(t *testing.T) {
		card := &recKeeper{}
		_, port, _ := qaClaimed(t, card, usbccidtest.Spec{})
		_, _ = port.BulkOut(epOut, qaMsg(0x62, 1, 0, 0, nil), budget)
		qaRead(t, port)
		apdu := qaBytes(2, 400)
		for i, lv := range []uint16{1, 3, 2} {
			lo, hi := i*140, min((i+1)*140, len(apdu))
			if _, err := port.BulkOut(epOut, qaMsg(0x6F, byte(2+i), 0, lv, apdu[lo:hi]), budget); err != nil {
				t.Fatal(err)
			}
			qaRead(t, port)
		}
		if len(card.kept) != 1 || !bytes.Equal(card.kept[0], apdu) {
			t.Errorf("what the card kept is no longer the command: the simulator cleared or changed it (%d kept)", len(card.kept))
		}
	})
}

// recKeeper keeps the slice it was given, without a copy.
type recKeeper struct{ kept [][]byte }

func (*recKeeper) PowerOn() []byte { return qaAtr() }
func (*recKeeper) PowerOff()       {}
func (c *recKeeper) Exchange(apdu []byte) ([]byte, time.Duration) {
	c.kept = append(c.kept, apdu)
	return []byte{0x90, 0x00}, 0
}
