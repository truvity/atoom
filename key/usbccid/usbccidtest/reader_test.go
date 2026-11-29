package usbccidtest_test

import (
	"bytes"
	"errors"
	"syscall"
	"testing"
	"time"

	"github.com/truvity/atoom/key/usbccid"
	"github.com/truvity/atoom/key/usbccid/ccid"
	"github.com/truvity/atoom/key/usbccid/usbccidtest"
)

// These tests run the REAL ccid.Reader over the simulated Port.

// selectAPDU is a command with a short Lc: SELECT with a 5-byte data field.
var selectAPDU = []byte{0x00, 0xA4, 0x04, 0x00, 0x05, 0xA0, 0x00, 0x00, 0x03, 0x08}

func TestReaderOpensTheSimulatedDevice(t *testing.T) {
	rd, r := reader(t, nil, usbccidtest.Spec{})
	want := ccid.Info{
		Interface: 2, BulkOut: 0x02, BulkIn: 0x82, MaxPacketOut: 64, MaxPacketIn: 64,
		ExtendedAPDU: true, MaxMessageLength: 271, MaxCommandAPDU: ccid.MaxCommandAPDU,
	}
	if got := rd.Info(); got != want {
		t.Errorf("Info = %+v, want %+v", got, want)
	}
	if got := len(r.dev.Log()); got != 0 {
		t.Errorf("Open sent or read something: %d bulk calls", got)
	}
	if got := r.dev.ClaimAttempts(); got != 1 {
		t.Errorf("ClaimAttempts = %d, want 1", got)
	}
	// The device descriptor: made-up ids that are no real device's, and one configuration.
	d, err := r.port.Descriptors()
	if err != nil {
		t.Fatal(err)
	}
	if d[0] != 18 || d[1] != 1 || d[17] != 1 {
		t.Errorf("device descriptor starts % X", d[:18])
	}
	if vid, pid := uint16(d[8])|uint16(d[9])<<8, uint16(d[10])|uint16(d[11])<<8; vid != 0x7777 || pid != 0x0001 {
		t.Errorf("ids %04x:%04x, want the made-up 7777:0001", vid, pid)
	}
	if err := rd.Close(); err != nil {
		t.Errorf("Close: %v", err)
	}
	if err := rd.Close(); err != nil {
		t.Errorf("second Close: %v", err)
	}
}

func TestReaderOpensADeviceWithOtherKnobs(t *testing.T) {
	spec := usbccidtest.Spec{
		VendorID: 0x1234, ProductID: 0x5678, Interface: 5, BulkOut: 0x07, BulkIn: 0x88, InterruptIn: 0x89,
		PacketSize: 512, MaxMessageLength: 4096,
	}
	rd, r := reader(t, nil, spec)
	want := ccid.Info{
		Interface: 5, BulkOut: 0x07, BulkIn: 0x88, MaxPacketOut: 512, MaxPacketIn: 512,
		ExtendedAPDU: true, MaxMessageLength: 4096, MaxCommandAPDU: ccid.MaxCommandAPDU,
	}
	if got := rd.Info(); got != want {
		t.Errorf("Info = %+v, want %+v", got, want)
	}
	if _, err := rd.PowerOn(budget); err != nil {
		t.Fatal(err)
	}
	// 600 bytes of command and 602 of response: one message each at this message length, in packets of 512.
	cmd := append([]byte{0x00, 0xDB, 0x3F, 0xFF, 0x00, 0x02, 0x58}, fill(600)...)
	got, err := rd.Transmit(cmd, budget)
	if err != nil {
		t.Fatal(err)
	}
	if want := append(fill(600), 0x90, 0x00); !bytes.Equal(got, want) {
		t.Errorf("response of %d bytes is not the echo", len(got))
	}
	if got := r.dev.Log(); len(got) == 0 {
		t.Error("the log is empty after an exchange")
	}
}

func TestShortAndExtendedLevelSpecs(t *testing.T) {
	tests := []struct {
		name     string
		spec     usbccidtest.Spec
		extended bool
		maxCmd   int
	}{
		{"extended is the default", usbccidtest.Spec{}, true, ccid.MaxCommandAPDU},
		{"short APDU level", usbccidtest.Spec{ShortAPDU: true}, false, ccid.MaxShortCommandAPDU},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rd, _ := poweredReader(t, nil, tt.spec)
			info := rd.Info()
			if info.ExtendedAPDU != tt.extended || info.MaxCommandAPDU != tt.maxCmd {
				t.Errorf("Info = %+v, want extended %v, max command %d", info, tt.extended, tt.maxCmd)
			}
			if _, err := rd.Transmit(selectAPDU, budget); err != nil {
				t.Errorf("Transmit: %v", err)
			}
			// One byte above the largest command of the level is refused by the reader before anything is sent.
			_, err := rd.Transmit(make([]byte, tt.maxCmd+1), budget)
			if !errors.Is(err, ccid.ErrAPDUTooLong) {
				t.Errorf("a command of %d bytes: %v, want ErrAPDUTooLong", tt.maxCmd+1, err)
			}
		})
	}
}

func TestShortLevelHasNoChainAndAnswersNoneOfIt(t *testing.T) {
	r := claimed(t, nil, usbccidtest.Spec{ShortAPDU: true})
	r.powerOn(t)
	for _, level := range []uint16{0x0001, 0x0002, 0x0003, 0x0010} {
		a := r.ask(t, msg(cmdXfrBlock, 9, 0, 0, level, selectAPDU))
		if a.typ != rspDataBlock || a.status != 0x40 || a.errb != 8 || a.seq != 9 {
			t.Errorf("level 0x%04X at short APDU level: type 0x%02X status 0x%02X error %d seq %d, want a failed DataBlock, error 8", level, a.typ, a.status, a.errb, a.seq)
		}
	}
	// A response that does not fit one message cannot be cut at this level: XFR_OVERRUN.
	card := newRecCard()
	card.answer = func([]byte) ([]byte, time.Duration) { return withSW(300), 0 }
	r2 := claimed(t, card, usbccidtest.Spec{ShortAPDU: true})
	r2.powerOn(t)
	if a := r2.ask(t, msg(cmdXfrBlock, 3, 0, 0, 0, selectAPDU)); a.status != 0x40 || a.errb != 0xFC {
		t.Errorf("an oversize response at short APDU level: status 0x%02X error 0x%02X, want 0x40 and 0xFC", a.status, a.errb)
	}
}

func TestEchoThroughTransmit(t *testing.T) {
	for _, spec := range []usbccidtest.Spec{{}, {ShortAPDU: true}, {NoZLP: true}, {PacketSize: 8}, {PacketSize: 512}} {
		rd, _ := poweredReader(t, usbccidtest.EchoCard{}, spec)
		got, err := rd.Transmit(selectAPDU, budget)
		if err != nil {
			t.Fatalf("%+v: %v", spec, err)
		}
		want := []byte{0xA0, 0x00, 0x00, 0x03, 0x08, 0x90, 0x00}
		if !bytes.Equal(got, want) {
			t.Errorf("%+v: response % X, want % X", spec, got, want)
		}
		// A command with no data gets the status alone.
		got, err = rd.Transmit([]byte{0x00, 0xCA, 0x00, 0x00}, budget)
		if err != nil || !bytes.Equal(got, []byte{0x90, 0x00}) {
			t.Errorf("%+v: no-data command: % X, %v", spec, got, err)
		}
	}
}

func TestPowerOnGivesTheCardsAnswerToReset(t *testing.T) {
	t.Run("the answer of the echo card", func(t *testing.T) {
		rd, _ := reader(t, usbccidtest.EchoCard{}, usbccidtest.Spec{})
		atr, err := rd.PowerOn(budget)
		if err != nil {
			t.Fatal(err)
		}
		if want := (usbccidtest.EchoCard{}).PowerOn(); !bytes.Equal(atr, want) || len(atr) != 14 || atr[0] != 0x3B {
			t.Errorf("answer to reset % X, want % X", atr, want)
		}
	})
	t.Run("a power cycle is PowerOff then PowerOn of the card", func(t *testing.T) {
		card := newRecCard()
		rd, _ := reader(t, card, usbccidtest.Spec{})
		for range 2 {
			atr, err := rd.PowerOn(budget)
			if err != nil || !bytes.Equal(atr, card.atr) {
				t.Fatalf("PowerOn: % X, %v", atr, err)
			}
		}
		if err := rd.PowerOff(budget); err != nil {
			t.Fatal(err)
		}
		if got, want := card.calls, []string{"off", "on", "off", "on", "off"}; !equalStrings(got, want) {
			t.Errorf("calls on the card %v, want %v", got, want)
		}
		// A card that is powered off answers nothing.
		_, err := rd.Transmit(selectAPDU, budget)
		if !errors.Is(err, ccid.ErrNotPowered) {
			t.Errorf("Transmit after PowerOff: %v, want ErrNotPowered", err)
		}
	})
	t.Run("a mute card is a failed command, and the session goes on", func(t *testing.T) {
		card := newRecCard()
		card.atr = nil
		rd, _ := reader(t, card, usbccidtest.Spec{})
		_, err := rd.PowerOn(budget)
		var ce *ccid.CommandError
		if !errors.As(err, &ce) || !errors.Is(err, ccid.ErrCardMute) || errors.Is(err, ccid.ErrSessionLost) {
			t.Errorf("PowerOn of a mute card: %v, want a CommandError that is ErrCardMute and keeps the session", err)
		}
		card.atr = []byte{0x3B, 0x00}
		if _, err := rd.PowerOn(budget); err != nil {
			t.Errorf("PowerOn after the card spoke: %v", err)
		}
	})
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestLongCommandChainIsAckedBlockByBlock(t *testing.T) {
	t.Run("through the reader", func(t *testing.T) {
		card := newRecCard()
		rd, r := poweredReader(t, card, usbccidtest.Spec{})
		// 600 bytes of data with an extended Lc: 607 bytes, in blocks of 261: 261, 261 and 85.
		cmd := append([]byte{0x00, 0xDB, 0x3F, 0xFF, 0x00, 0x02, 0x58}, fill(600)...)
		before := len(r.dev.Log())
		if _, err := rd.Transmit(cmd, budget); err != nil {
			t.Fatal(err)
		}
		if len(card.apdus) != 1 || !bytes.Equal(card.apdus[0], cmd) {
			t.Fatalf("the card got %d commands, the first of %d bytes: want the one command of %d bytes", len(card.apdus), len(card.apdus[0]), len(cmd))
		}
		var outs []int
		for _, e := range r.dev.Log()[before:] {
			if e.Dir == usbccidtest.DirOut {
				if e.Type != cmdXfrBlock {
					t.Errorf("OUT of type 0x%02X", e.Type)
				}
				outs = append(outs, e.Length)
			}
		}
		if want := []int{271, 271, 95}; len(outs) != 3 || outs[0] != want[0] || outs[1] != want[1] || outs[2] != want[2] {
			t.Errorf("OUT lengths %v, want %v", outs, want)
		}
	})
	t.Run("the simulator acks each part and answers the last with the card's answer", func(t *testing.T) {
		card := newRecCard()
		r := claimed(t, card, usbccidtest.Spec{})
		r.powerOn(t)
		part := func(seq byte, level uint16, data []byte) answerOf {
			return r.ask(t, msg(cmdXfrBlock, seq, 0, 0, level, data))
		}
		for i, step := range []struct {
			level uint16
			data  []byte
		}{{0x0001, fill(10)}, {0x0003, fill(20)}, {0x0003, fill(5)}} {
			a := part(byte(10+i), step.level, step.data)
			if a.typ != rspDataBlock || a.status != 0 || a.chain != 0x10 || len(a.data) != 0 || a.seq != byte(10+i) || a.errb != 0 {
				t.Errorf("part %d: type 0x%02X status 0x%02X chain 0x%02X data %d seq %d, want an empty DataBlock with chain 0x10", i, a.typ, a.status, a.chain, len(a.data), a.seq)
			}
		}
		a := part(13, 0x0002, fill(7))
		if a.typ != rspDataBlock || a.status != 0 || a.chain != 0 || !bytes.Equal(a.data, []byte{0x90, 0x00}) || a.seq != 13 {
			t.Errorf("end part: type 0x%02X status 0x%02X chain 0x%02X data % X seq %d", a.typ, a.status, a.chain, a.data, a.seq)
		}
		want := append(append(append(fill(10), fill(20)...), fill(5)...), fill(7)...)
		if len(card.apdus) != 1 || !bytes.Equal(card.apdus[0], want) {
			t.Errorf("the card got % X, want the 42 bytes in order", card.apdus)
		}
	})
	t.Run("a chain out of order is refused with error 8 and forgotten", func(t *testing.T) {
		card := newRecCard()
		r := claimed(t, card, usbccidtest.Spec{})
		r.powerOn(t)
		steps := []struct {
			name  string
			level uint16
		}{{"a middle part with none begun", 0x0003}, {"an end part with none begun", 0x0002}, {"a continue with no response left", 0x0010}, {"an undefined level", 0x0004}}
		for _, st := range steps {
			if a := r.ask(t, msg(cmdXfrBlock, 5, 0, 0, st.level, nil)); a.status != 0x40 || a.errb != 8 || a.typ != rspDataBlock {
				t.Errorf("%s: status 0x%02X error %d, want 0x40 and 8", st.name, a.status, a.errb)
			}
		}
		// A whole command inside a command in parts breaks the chain, and the next whole command starts clean.
		r.ask(t, msg(cmdXfrBlock, 6, 0, 0, 0x0001, fill(4)))
		if a := r.ask(t, msg(cmdXfrBlock, 7, 0, 0, 0x0000, selectAPDU)); a.status != 0x40 || a.errb != 8 {
			t.Errorf("a whole command inside a chain: status 0x%02X error %d, want 0x40 and 8", a.status, a.errb)
		}
		if a := r.ask(t, msg(cmdXfrBlock, 8, 0, 0, 0x0000, selectAPDU)); a.status != 0 || len(card.apdus) != 1 {
			t.Errorf("after the refusal: status 0x%02X, card commands %d, want 0 and 1", a.status, len(card.apdus))
		}
	})
}

func TestLongResponseComesInBeginMiddleEnd(t *testing.T) {
	t.Run("through the reader", func(t *testing.T) {
		card := newRecCard()
		card.answer = func([]byte) ([]byte, time.Duration) { return withSW(600), 0 }
		rd, _ := poweredReader(t, card, usbccidtest.Spec{})
		got, err := rd.Transmit(selectAPDU, budget)
		if err != nil || !bytes.Equal(got, withSW(600)) {
			t.Errorf("response of %d bytes, %v; want the 600 that the card sent", len(got), err)
		}
	})
	chains := []struct {
		name  string
		size  int
		chain []byte
		sizes []int
	}{
		{"one message", 100, []byte{0x00}, []int{100}},
		{"exactly one message", 261, []byte{0x00}, []int{261}},
		{"begin and end", 262, []byte{0x01, 0x02}, []int{261, 1}},
		{"exactly two messages: no empty end", 522, []byte{0x01, 0x02}, []int{261, 261}},
		{"begin, middle and end", 600, []byte{0x01, 0x03, 0x02}, []int{261, 261, 78}},
		{"begin, two middles and end", 800, []byte{0x01, 0x03, 0x03, 0x02}, []int{261, 261, 261, 17}},
	}
	for _, c := range chains {
		t.Run(c.name, func(t *testing.T) {
			card := newRecCard()
			card.answer = func([]byte) ([]byte, time.Duration) { return withSW(c.size), 0 }
			r := claimed(t, card, usbccidtest.Spec{})
			r.powerOn(t)
			var got []byte
			a := r.ask(t, msg(cmdXfrBlock, 20, 0, 0, 0, selectAPDU))
			for i := range c.chain {
				if i > 0 {
					a = r.ask(t, msg(cmdXfrBlock, byte(20+i), 0, 0, 0x0010, nil))
				}
				if a.typ != rspDataBlock || a.status != 0 || a.chain != c.chain[i] || len(a.data) != c.sizes[i] || a.seq != byte(20+i) {
					t.Fatalf("block %d: type 0x%02X status 0x%02X chain 0x%02X, %d bytes, seq %d; want chain 0x%02X, %d bytes, seq %d",
						i, a.typ, a.status, a.chain, len(a.data), a.seq, c.chain[i], c.sizes[i], 20+i)
				}
				got = append(got, a.data...)
			}
			if !bytes.Equal(got, withSW(c.size)) {
				t.Errorf("the blocks do not add up to the response of %d bytes", c.size)
			}
			// Nothing is left: a further continue is out of order.
			if c.size > 261 {
				if a := r.ask(t, msg(cmdXfrBlock, 99, 0, 0, 0x0010, nil)); a.status != 0x40 || a.errb != 8 {
					t.Errorf("a continue with nothing left: status 0x%02X error %d, want 0x40 and 8", a.status, a.errb)
				}
			}
		})
	}
	t.Run("a new command gives up the rest of a response", func(t *testing.T) {
		card := newRecCard()
		card.answer = func([]byte) ([]byte, time.Duration) { return withSW(600), 0 }
		r := claimed(t, card, usbccidtest.Spec{})
		r.powerOn(t)
		if a := r.ask(t, msg(cmdXfrBlock, 1, 0, 0, 0, selectAPDU)); a.chain != 0x01 {
			t.Fatalf("chain 0x%02X", a.chain)
		}
		if a := r.ask(t, msg(cmdXfrBlock, 2, 0, 0, 0, selectAPDU)); a.chain != 0x01 || a.seq != 2 {
			t.Errorf("a second command: chain 0x%02X seq %d, want a new begin", a.chain, a.seq)
		}
	})
}

func TestZeroLengthPacketAfterAWholePacketMessageIsConsumed(t *testing.T) {
	// 116 bytes of data and the status: a response of 118 bytes, a message of 128 bytes: two whole packets.
	cmd := append([]byte{0x00, 0xDB, 0x3F, 0xFF, 116}, fill(116)...)
	t.Run("the real reader consumes the empty packet", func(t *testing.T) {
		rd, r := poweredReader(t, nil, usbccidtest.Spec{})
		for i := range 3 {
			got, err := rd.Transmit(cmd, budget)
			if err != nil || len(got) != 118 {
				t.Fatalf("Transmit %d: %d bytes, %v", i, len(got), err)
			}
		}
		empty := 0
		for _, e := range r.dev.Log() {
			if e.Dir == usbccidtest.DirIn && e.Length == 0 && !e.Failed {
				empty++
			}
		}
		if empty != 2 { // one after each message but the last, which the next exchange takes
			t.Errorf("%d empty reads, want 2 (the empty packet of the first and of the second message)", empty)
		}
	})
	t.Run("the empty packet is there", func(t *testing.T) {
		r := claimed(t, nil, usbccidtest.Spec{})
		r.powerOn(t)
		r.send(t, msg(cmdXfrBlock, 4, 0, 0, 0, cmd))
		buf := make([]byte, 128) // as long as the message: the transfer ends at a full buffer, before the empty packet
		if n, err := r.port.BulkIn(epIn, buf, budget); err != nil || n != 128 {
			t.Fatalf("first read: %d, %v", n, err)
		}
		if n, err := r.port.BulkIn(epIn, buf, budget); err != nil || n != 0 {
			t.Errorf("second read: %d, %v, want the empty packet (0, nil)", n, err)
		}
		if !r.pipeIsEmpty(t) {
			t.Error("something is left after the empty packet")
		}
	})
	t.Run("a longer buffer takes it in the same call", func(t *testing.T) {
		r := claimed(t, nil, usbccidtest.Spec{})
		r.powerOn(t)
		r.send(t, msg(cmdXfrBlock, 4, 0, 0, 0, cmd))
		if n, err := r.port.BulkIn(epIn, make([]byte, 512), budget); err != nil || n != 128 {
			t.Fatalf("read: %d, %v", n, err)
		}
		if !r.pipeIsEmpty(t) {
			t.Error("the empty packet was not taken by the transfer that it ended")
		}
	})
	t.Run("NoZLP sends none, and the real reader still works", func(t *testing.T) {
		r := claimed(t, nil, usbccidtest.Spec{NoZLP: true})
		r.powerOn(t)
		r.send(t, msg(cmdXfrBlock, 4, 0, 0, 0, cmd))
		if n, err := r.port.BulkIn(epIn, make([]byte, 128), budget); err != nil || n != 128 {
			t.Fatalf("read: %d, %v", n, err)
		}
		if !r.pipeIsEmpty(t) {
			t.Error("an empty packet came with NoZLP")
		}
		rd, _ := poweredReader(t, nil, usbccidtest.Spec{NoZLP: true})
		for range 2 {
			if got, err := rd.Transmit(cmd, budget); err != nil || len(got) != 118 {
				t.Fatalf("Transmit: %d bytes, %v", len(got), err)
			}
		}
	})
}

func TestACardThatMakesTheReaderWaitDelaysTheAnswerOnTheVirtualClock(t *testing.T) {
	card := newRecCard()
	card.answer = func([]byte) ([]byte, time.Duration) { return []byte{0x90, 0x00}, 3 * time.Second }
	t.Run("an answer inside the budget moves the clock by the wait", func(t *testing.T) {
		rd, r := poweredReader(t, card, usbccidtest.Spec{})
		start := r.clock.Now()
		if _, err := rd.Transmit(selectAPDU, budget); err != nil {
			t.Fatal(err)
		}
		if got := r.clock.Now().Sub(start); got != 3*time.Second {
			t.Errorf("the clock moved %v, want exactly 3s", got)
		}
	})
	t.Run("a budget shorter than the wait runs out at its end", func(t *testing.T) {
		rd, r := poweredReader(t, card, usbccidtest.Spec{})
		start := r.clock.Now()
		_, err := rd.Transmit(selectAPDU, 2*time.Second)
		if !errors.Is(err, ccid.ErrBudgetExhausted) || !errors.Is(err, ccid.ErrSessionLost) || !errors.Is(err, usbccid.ErrTimeout) {
			t.Errorf("Transmit: %v, want a lost session whose cause is the budget and a timeout", err)
		}
		if got := r.clock.Now().Sub(start); got != 2*time.Second {
			t.Errorf("the clock moved %v, want exactly the budget 2s", got)
		}
	})
	t.Run("a negative wait is none, and the wait of a later answer waits for the earlier one", func(t *testing.T) {
		c := newRecCard()
		waits := []time.Duration{-time.Hour, 0}
		c.answer = func([]byte) ([]byte, time.Duration) { w := waits[0]; waits = waits[1:]; return []byte{0x90, 0x00}, w }
		rd, r := poweredReader(t, c, usbccidtest.Spec{})
		start := r.clock.Now()
		for range 2 {
			if _, err := rd.Transmit(selectAPDU, budget); err != nil {
				t.Fatal(err)
			}
		}
		if got := r.clock.Now().Sub(start); got != 0 {
			t.Errorf("the clock moved %v, want 0", got)
		}
	})
}

func TestInjectedLateAnswerIsDroppedByTheDrainAndByTheSequenceCheck(t *testing.T) {
	stale := []byte("STALE-ANSWER")
	t.Run("the drain before the first exchange", func(t *testing.T) {
		rd, r := reader(t, nil, usbccidtest.Spec{})
		r.dev.InjectLate(0x42, stale)
		atr, err := rd.PowerOn(budget)
		if err != nil || !bytes.Equal(atr, (usbccidtest.EchoCard{}).PowerOn()) {
			t.Fatalf("PowerOn: % X, %v", atr, err)
		}
		// The first call of the session is the drain: reads until two in a row time out, before anything is written.
		var in, staleReads int
		for _, e := range r.dev.Log() {
			if e.Dir == usbccidtest.DirOut {
				break
			}
			in++
			if e.Seq == 0x42 {
				staleReads++
			}
		}
		if in < 3 || staleReads != 1 {
			t.Errorf("before the first write: %d reads, %d of them the stale answer; want at least 3 and exactly 1", in, staleReads)
		}
	})
	t.Run("the sequence check", func(t *testing.T) {
		rd, r := poweredReader(t, nil, usbccidtest.Spec{})
		var lastSeq byte // the number of the last message the reader wrote
		for _, e := range r.dev.Log() {
			if e.Dir == usbccidtest.DirOut {
				lastSeq = e.Seq
			}
		}
		// The counter of the process is this reader's alone here (the tests do not run in parallel), so its next message takes
		// lastSeq+1, and these numbers differ from it.
		isStale := map[byte]bool{}
		for _, n := range []byte{11, 12, 13} {
			r.dev.InjectLate(lastSeq+n, stale)
			isStale[lastSeq+n] = true
		}
		got, err := rd.Transmit(selectAPDU, budget)
		if err != nil || !bytes.Equal(got, []byte{0xA0, 0x00, 0x00, 0x03, 0x08, 0x90, 0x00}) {
			t.Fatalf("Transmit with 3 stale answers ahead: % X, %v", got, err)
		}
		stales := 0
		for _, e := range r.dev.Log() {
			if e.Dir == usbccidtest.DirIn && e.Type == rspDataBlock && isStale[e.Seq] {
				stales++
			}
		}
		if stales != 3 {
			t.Errorf("the log shows %d reads of stale answers, want 3", stales)
		}
	})
	t.Run("a fourth stale answer ends the session", func(t *testing.T) {
		rd, r := poweredReader(t, nil, usbccidtest.Spec{})
		var lastSeq byte
		for _, e := range r.dev.Log() {
			if e.Dir == usbccidtest.DirOut {
				lastSeq = e.Seq
			}
		}
		for n := range ccid.MaxStaleAnswers + 1 {
			r.dev.InjectLate(lastSeq+byte(10+n), stale)
		}
		_, err := rd.Transmit(selectAPDU, budget)
		if !errors.Is(err, ccid.ErrProtocol) || !errors.Is(err, ccid.ErrSessionLost) {
			t.Errorf("Transmit with 4 stale answers: %v, want a lost session (ErrProtocol)", err)
		}
	})
}

func TestFailNextStalls(t *testing.T) {
	t.Run("a stall on a read is latched for the handle and ends the session", func(t *testing.T) {
		rd, r := poweredReader(t, nil, usbccidtest.Spec{})
		r.dev.FailNext(usbccidtest.DirIn, wrapStall())
		_, err := rd.Transmit(selectAPDU, budget)
		if !errors.Is(err, usbccid.ErrStalled) || !errors.Is(err, ccid.ErrSessionLost) {
			t.Fatalf("Transmit: %v, want ErrStalled in a lost session", err)
		}
		// Every later bulk call of the handle fails without asking the device; Release and Close still return nil.
		if _, err := r.port.BulkIn(epIn, make([]byte, 64), time.Millisecond); !errors.Is(err, usbccid.ErrStalled) {
			t.Errorf("BulkIn after a stall: %v, want ErrStalled", err)
		}
		if _, err := r.port.BulkOut(epOut, nil, time.Millisecond); !errors.Is(err, usbccid.ErrStalled) {
			t.Errorf("BulkOut after a stall: %v, want ErrStalled", err)
		}
		if d, err := r.port.Descriptors(); err != nil || len(d) == 0 {
			t.Errorf("Descriptors after a stall: %d bytes, %v; only bulk calls are latched", len(d), err)
		}
		if err := r.port.Release(2); err != nil {
			t.Errorf("Release: %v", err)
		}
		if err := r.port.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
		if _, err := r.port.BulkIn(epIn, make([]byte, 64), time.Millisecond); !errors.Is(err, usbccid.ErrClosed) {
			t.Errorf("BulkIn after Close: %v, want ErrClosed (it wins over a stall)", err)
		}
		// A new handle is not stalled.
		p2, _ := r.dev.Open()
		if err := p2.Claim(2); err != nil {
			t.Errorf("a second handle: %v", err)
		}
		// The answer to the command that the reader wrote before the stall waits in the pipe, as it does in a device: the new
		// handle reads it, and then the pipe is quiet.
		if n, err := p2.BulkIn(epIn, make([]byte, 64), time.Millisecond); err != nil || n < 10 {
			t.Errorf("a second handle reads: %d, %v, want the answer that waited", n, err)
		}
		if _, err := p2.BulkIn(epIn, make([]byte, 64), time.Millisecond); !errors.Is(err, usbccid.ErrTimeout) {
			t.Errorf("a second handle reads again: %v, want a plain timeout", err)
		}
	})
	t.Run("a failed write delivers nothing and moves no time", func(t *testing.T) {
		r := claimed(t, nil, usbccidtest.Spec{})
		before := r.clock.Now()
		r.dev.FailNext(usbccidtest.DirOut, wrapStall())
		if _, err := r.port.BulkOut(epOut, msg(cmdSlotStatus, 1, 0, 0, 0, nil), budget); !errors.Is(err, usbccid.ErrStalled) {
			t.Fatalf("BulkOut: %v", err)
		}
		if !r.clock.Now().Equal(before) {
			t.Errorf("the clock moved by %v", r.clock.Now().Sub(before))
		}
		// The stall is latched for the handle, so the check of the pipe goes through a second one that is not stalled.
		p2, err := r.dev.Open()
		if err != nil {
			t.Fatal(err)
		}
		if err := r.port.Release(2); err != nil {
			t.Fatal(err)
		}
		if err := p2.Claim(2); err != nil {
			t.Fatal(err)
		}
		if _, err := p2.BulkIn(epIn, make([]byte, 64), time.Millisecond); !errors.Is(err, usbccid.ErrTimeout) {
			t.Errorf("after a failed write the pipe holds something: %v", err)
		}
	})
	t.Run("a gone device is latched for every call but Release and Close", func(t *testing.T) {
		r := claimed(t, nil, usbccidtest.Spec{})
		gone := errors.Join(usbccid.ErrGone, syscall.EBUSY)
		r.dev.FailNext(usbccidtest.DirIn, gone)
		if _, err := r.port.BulkIn(epIn, make([]byte, 64), budget); !errors.Is(err, usbccid.ErrGone) {
			t.Fatalf("BulkIn: %v, want ErrGone", err)
		}
		if _, err := r.port.Descriptors(); !errors.Is(err, usbccid.ErrGone) {
			t.Errorf("Descriptors: %v, want ErrGone", err)
		}
		if err := r.port.Claim(2); !errors.Is(err, usbccid.ErrGone) {
			t.Errorf("Claim: %v, want ErrGone", err)
		}
		if _, err := r.port.BulkOut(epOut, nil, budget); !errors.Is(err, usbccid.ErrGone) {
			t.Errorf("BulkOut: %v, want ErrGone", err)
		}
		if err := r.port.Release(2); err != nil {
			t.Errorf("Release: %v", err)
		}
		if err := r.port.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
		if _, err := r.port.Descriptors(); !errors.Is(err, usbccid.ErrClosed) || errors.Is(err, usbccid.ErrGone) {
			t.Errorf("Descriptors after Close: %v, want ErrClosed alone", err)
		}
	})
	t.Run("failures add up and an argument error comes first", func(t *testing.T) {
		r := claimed(t, nil, usbccidtest.Spec{})
		boom := errors.New("boom")
		r.dev.FailNext(usbccidtest.DirIn, boom)
		r.dev.FailNext(usbccidtest.DirIn, boom)
		r.dev.FailNext(usbccidtest.DirIn, nil) // ignored
		// A call with a bad argument does not use up a scripted failure.
		if _, err := r.port.BulkIn(epIn, nil, budget); !errors.Is(err, usbccid.ErrBadLength) {
			t.Fatalf("BulkIn with no buffer: %v", err)
		}
		for i := range 2 {
			if _, err := r.port.BulkIn(epIn, make([]byte, 64), budget); !errors.Is(err, boom) {
				t.Fatalf("BulkIn %d: %v, want the scripted error", i, err)
			}
		}
		if _, err := r.port.BulkIn(epIn, make([]byte, 64), time.Millisecond); !errors.Is(err, usbccid.ErrTimeout) {
			t.Errorf("the third BulkIn: %v, want a timeout", err)
		}
	})
}

// wrapStall is what a stall looks like from the kernel: ErrStalled with the errno.
func wrapStall() error {
	return errors.Join(usbccid.ErrStalled, syscall.EPIPE)
}

func TestNotQuietDeviceEndsTheDrain(t *testing.T) {
	rd, r := reader(t, nil, usbccidtest.Spec{})
	r.dev.NotQuiet()
	start := r.clock.Now()
	_, err := rd.PowerOn(budget)
	if !errors.Is(err, ccid.ErrProtocol) || !errors.Is(err, ccid.ErrSessionLost) {
		t.Fatalf("PowerOn: %v, want a lost session (ErrProtocol: the pipe is not quiet)", err)
	}
	reads, writes := 0, 0
	for _, e := range r.dev.Log() {
		if e.Dir == usbccidtest.DirIn {
			reads++
		} else {
			writes++
		}
	}
	if reads != ccid.MaxDrainReads || writes != 0 {
		t.Errorf("%d reads and %d writes, want %d reads (MaxDrainReads) and nothing written", reads, writes, ccid.MaxDrainReads)
	}
	if got := r.clock.Now().Sub(start); got != 0 {
		t.Errorf("the clock moved by %v: every read was served at once", got)
	}
	// A later call of the session is refused without a Port call.
	n := len(r.dev.Log())
	if _, err := rd.PowerOn(budget); !errors.Is(err, ccid.ErrSessionLost) || len(r.dev.Log()) != n {
		t.Errorf("a second PowerOn: %v, %d new bulk calls", err, len(r.dev.Log())-n)
	}
}

func TestQuietDeviceIsDrainedInTwoWindows(t *testing.T) {
	rd, r := reader(t, nil, usbccidtest.Spec{})
	start := r.clock.Now()
	if _, err := rd.SlotStatus(budget); err != nil {
		t.Fatal(err)
	}
	if got := r.clock.Now().Sub(start); got != 2*ccid.DrainReadTimeout {
		t.Errorf("the first exchange cost %v of virtual time, want the two drain windows %v", got, 2*ccid.DrainReadTimeout)
	}
}

func TestOutCostAdvancesTheClockPerWrite(t *testing.T) {
	rd, r := poweredReader(t, nil, usbccidtest.Spec{})
	r.dev.OutCost(7 * time.Millisecond)
	start := r.clock.Now()
	if _, err := rd.Transmit(selectAPDU, budget); err != nil {
		t.Fatal(err)
	}
	if got := r.clock.Now().Sub(start); got != 7*time.Millisecond {
		t.Errorf("one write cost %v, want 7ms", got)
	}
	if entries := r.dev.Log(); entries[len(entries)-2].Dir != usbccidtest.DirOut || !entries[len(entries)-2].At.Equal(start.Add(7*time.Millisecond)) {
		t.Errorf("the log entry of the write is at %v", entries[len(entries)-2].At)
	}
}
