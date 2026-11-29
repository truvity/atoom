package usbccidtest_test

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"runtime"
	"syscall"
	"testing"
	"time"

	"github.com/truvity/atoom/key/usbccid"
	"github.com/truvity/atoom/key/usbccid/ccid"
	"github.com/truvity/atoom/key/usbccid/usbccidtest"
)

// These tests hold the package doc and the doc of the usbccid.Port interface against the code, sentence by sentence. The sentence a
// test is for is named in its comment.

// qaDescriptors splits the descriptors the way a USB host does and returns what the tests below look at.
type qaDesc struct {
	vid, pid   uint16
	total      int
	numIfaces  int
	ifaces     []qaIface
	class      []byte
	bcdCCID    uint16
	features   uint32
	maxMessage uint32
}

type qaIface struct {
	number, class int
	eps           []qaEp
}

type qaEp struct {
	addr, attr uint8
	mps        int
}

func qaParseDescriptors(t *testing.T, b []byte) qaDesc {
	t.Helper()
	if len(b) < 27 || b[0] != 18 || b[1] != 1 || b[17] != 1 {
		t.Fatalf("not a device descriptor and a configuration: % X", b[:min(len(b), 27)])
	}
	d := qaDesc{vid: binary.LittleEndian.Uint16(b[8:]), pid: binary.LittleEndian.Uint16(b[10:])}
	cfg := b[18:]
	d.total, d.numIfaces = int(binary.LittleEndian.Uint16(cfg[2:])), int(cfg[4])
	if d.total != len(cfg) {
		t.Errorf("wTotalLength %d, the configuration holds %d bytes", d.total, len(cfg))
	}
	var cur *qaIface
	for p := cfg[cfg[0]:]; len(p) > 0; {
		n := int(p[0])
		if n < 2 || n > len(p) {
			t.Fatalf("a descriptor of length %d at %d bytes from the end", n, len(p))
		}
		x := p[:n]
		p = p[n:]
		switch x[1] {
		case 0x04:
			d.ifaces = append(d.ifaces, qaIface{number: int(x[2]), class: int(x[5])})
			cur = &d.ifaces[len(d.ifaces)-1]
			if int(x[4]) != map[int]int{3: 1, 0x0B: 3}[cur.class] {
				t.Errorf("interface %d (class 0x%02X) says it has %d endpoints", cur.number, cur.class, x[4])
			}
		case 0x05:
			cur.eps = append(cur.eps, qaEp{addr: x[2], attr: x[3], mps: int(binary.LittleEndian.Uint16(x[4:]))})
		case 0x21:
			if cur.class == 0x0B {
				d.class = x
				d.bcdCCID = binary.LittleEndian.Uint16(x[2:])
				d.features = binary.LittleEndian.Uint32(x[40:])
				d.maxMessage = binary.LittleEndian.Uint32(x[44:])
			}
		}
	}
	return d
}

// The doc: "The device has the descriptors of a usual composite security key (two HID interfaces and one CCID interface; Spec has the
// knobs)", and the doc of Spec: every zero field means its default, and each knob lands in the descriptor.
func TestQaDescriptorsAreWhatTheSpecSays(t *testing.T) {
	tests := []struct {
		name                                    string
		spec                                    usbccidtest.Spec
		vid, pid                                uint16
		iface                                   int
		bout, bin, intr                         uint8
		mps                                     int
		mml                                     uint32
		features                                uint32
		wantOpen                                bool
		wantHIDEndpoint0, wantHIDEndpoint1, hid bool
	}{
		{"the zero Spec", usbccidtest.Spec{}, 0x7777, 0x0001, 2, 0x02, 0x82, 0x83, 64, 271, 0x000404B6, true, true, true, true},
		{"short APDU level", usbccidtest.Spec{ShortAPDU: true}, 0x7777, 1, 2, 0x02, 0x82, 0x83, 64, 271, 0x000204B6, true, true, true, true},
		{"every knob", usbccidtest.Spec{VendorID: 0x1234, ProductID: 0xABCD, Interface: 7, BulkOut: 0x0B, BulkIn: 0x8C, InterruptIn: 0x8D, PacketSize: 512, MaxMessageLength: 3000},
			0x1234, 0xABCD, 7, 0x0B, 0x8C, 0x8D, 512, 3000, 0x000404B6, true, true, true, true},
		{"a message length the reader must refuse", usbccidtest.Spec{MaxMessageLength: 270}, 0x7777, 1, 2, 0x02, 0x82, 0x83, 64, 270, 0x000404B6, false, true, true, true},
		{"a packet size the reader must refuse", usbccidtest.Spec{PacketSize: 100}, 0x7777, 1, 2, 0x02, 0x82, 0x83, 100, 271, 0x000404B6, false, true, true, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dev := usbccidtest.NewDevice(usbccidtest.NewDefaultClock(), nil, tt.spec)
			port, _ := dev.Open()
			raw, err := port.Descriptors()
			if err != nil {
				t.Fatal(err)
			}
			d := qaParseDescriptors(t, raw)
			if d.vid != tt.vid || d.pid != tt.pid {
				t.Errorf("ids %04x:%04x, want %04x:%04x", d.vid, d.pid, tt.vid, tt.pid)
			}
			if d.numIfaces != 3 || len(d.ifaces) != 3 {
				t.Fatalf("%d interfaces listed, bNumInterfaces %d: want three", len(d.ifaces), d.numIfaces)
			}
			// Two HID interfaces, numbers 0 and 1, each with one interrupt IN endpoint (0x81 and 0x84); one CCID interface.
			for i, want := range []struct {
				num int
				ep  uint8
			}{{0, 0x81}, {1, 0x84}} {
				h := d.ifaces[i]
				if h.number != want.num || h.class != 3 || len(h.eps) != 1 || h.eps[0].addr != want.ep || h.eps[0].attr != 0x03 {
					t.Errorf("HID interface %d is %+v", i, h)
				}
			}
			c := d.ifaces[2]
			if c.number != tt.iface || c.class != 0x0B || len(c.eps) != 3 {
				t.Fatalf("CCID interface %+v, want number %d with three endpoints", c, tt.iface)
			}
			if c.eps[0].addr != tt.intr || c.eps[0].attr != 0x03 || c.eps[1].addr != tt.bout || c.eps[1].attr != 0x02 || c.eps[2].addr != tt.bin || c.eps[2].attr != 0x02 {
				t.Errorf("endpoints %+v, want interrupt 0x%02X, bulk OUT 0x%02X, bulk IN 0x%02X", c.eps, tt.intr, tt.bout, tt.bin)
			}
			if c.eps[1].mps != tt.mps || c.eps[2].mps != tt.mps {
				t.Errorf("bulk packet sizes %d and %d, want %d", c.eps[1].mps, c.eps[2].mps, tt.mps)
			}
			if len(d.class) != 54 || d.bcdCCID != 0x0110 || d.features != tt.features || d.maxMessage != tt.mml {
				t.Errorf("class descriptor of %d bytes, bcd 0x%04X, dwFeatures 0x%08X, message length %d; want 54, 0x0110, 0x%08X, %d", len(d.class), d.bcdCCID, d.features, d.maxMessage, tt.features, tt.mml)
			}
			// The reader accepts the device or refuses it by the rules of its own, as "a Spec is raw" says.
			clock := usbccidtest.NewDefaultClock()
			dev2 := usbccidtest.NewDevice(clock, nil, tt.spec)
			p2, _ := dev2.Open()
			_, err = ccid.Open(p2, ccid.Options{Clock: clock})
			if (err == nil) != tt.wantOpen {
				t.Errorf("ccid.Open: %v, want accepted %v", err, tt.wantOpen)
			}
		})
	}
}

// The doc: "The sequence number of a command is echoed", for each of the four commands, each of the 256 numbers, and the refusals.
func TestQaSequenceNumberIsEchoedForEveryNumberAndCommand(t *testing.T) {
	_, port, _ := qaClaimed(t, nil, usbccidtest.Spec{})
	cmds := []struct {
		name string
		make func(seq byte) []byte
		typ  byte
	}{
		{"GetSlotStatus", func(s byte) []byte { return qaMsg(0x65, s, 0, 0, nil) }, 0x81},
		{"IccPowerOn", func(s byte) []byte { return qaMsg(0x62, s, 0, 0, nil) }, 0x80},
		{"XfrBlock", func(s byte) []byte { return qaMsg(0x6F, s, 0, 0, []byte{0, 0xCA, 0, 0}) }, 0x80},
		{"IccPowerOff", func(s byte) []byte { return qaMsg(0x63, s, 0, 0, nil) }, 0x81},
		{"a refused message (bad slot)", func(s byte) []byte { m := qaMsg(0x65, s, 0, 0, nil); m[5] = 4; return m }, 0x81},
		{"an unknown type", func(s byte) []byte { return qaMsg(0x6B, s, 0, 0, nil) }, 0x81},
	}
	for _, c := range cmds {
		for seq := range 256 {
			if _, err := port.BulkOut(epOut, c.make(byte(seq)), budget); err != nil {
				t.Fatal(err)
			}
			a := qaRead(t, port)
			if len(a) < 10 || a[0] != c.typ || a[6] != byte(seq) {
				t.Fatalf("%s with sequence number %d: answer type 0x%02X sequence number %d", c.name, seq, a[0], a[6])
			}
		}
	}
}

// R25 and R19, and "a message of a whole number of packets is followed by an empty packet", at every packet size the reader takes.
func TestQaEmptyPacketAfterAWholeNumberOfPackets(t *testing.T) {
	for _, mps := range []int{8, 16, 32, 64, 512, 1024} {
		for _, noZLP := range []bool{false, true} {
			t.Run(fmt.Sprintf("mps %d noZLP %v", mps, noZLP), func(t *testing.T) {
				dev, port, clock := qaClaimed(t, nil, usbccidtest.Spec{PacketSize: qaU16(mps), NoZLP: noZLP, MaxMessageLength: 4096})
				// A message of exactly k packets, and then a short one behind it.
				for k := (10 + mps - 1) / mps; k < (10+mps-1)/mps+3; k++ {
					data := qaBytes(qaU64(mps+k), k*mps-10)
					dev.InjectLate(7, data)
					dev.InjectLate(8, []byte{1, 2, 3})
					t0 := clock.Now()
					buf := make([]byte, 8192)
					n, err := port.BulkIn(epIn, buf, time.Second)
					if err != nil {
						t.Fatal(err)
					}
					if n >= 10+len(data) && !bytes.Equal(buf[10:10+len(data)], data) {
						t.Errorf("k=%d: the data of the message is not the data that was injected", k)
					}
					if noZLP {
						// No empty packet: the transfer does not end at the end of the first message, it goes on into the second.
						if want := k*mps + 13; n != want {
							t.Errorf("k=%d: read %d bytes, want the two messages (%d) with no empty packet between", k, n, want)
						}
					} else {
						// The empty packet ends the transfer: exactly the message, and the empty packet is taken with it.
						if n != k*mps {
							t.Errorf("k=%d: read %d bytes, want the message of %d bytes alone", k, n, k*mps)
						}
						n2, err := port.BulkIn(epIn, buf, time.Second)
						if err != nil || n2 != 13 {
							t.Errorf("k=%d: the next read: %d, %v, want the short message of 13 bytes", k, n2, err)
						}
					}
					if got := clock.Now().Sub(t0); got != 0 {
						t.Errorf("k=%d: messages that are due at once moved the clock by %v", k, got)
					}
				}
				// R19: the host's own message of a whole number of packets needs no empty packet, and one that comes is ignored.
				before := len(dev.Log())
				m := qaMsg(0x65, 3, 0, 0, nil)
				if _, err := port.BulkOut(epOut, m, budget); err != nil {
					t.Fatal(err)
				}
				if _, err := port.BulkOut(epOut, nil, budget); err != nil {
					t.Fatal(err)
				}
				if a := qaRead(t, port); len(a) < 10 || a[6] != 3 {
					t.Fatalf("answer % X", a)
				}
				if _, err := port.BulkIn(epIn, buf1(), time.Millisecond); !errors.Is(err, usbccid.ErrTimeout) {
					t.Errorf("an empty packet from the host got an answer: %v", err)
				}
				if got := len(dev.Log()) - before; got != 4 {
					t.Errorf("%d log entries for four bulk calls", got)
				}
			})
		}
	}
}

func buf1() []byte { return make([]byte, 1024) }

// R27: the error of a chained command that grows past what the extended APDU level holds is XFR_OVERRUN, at the byte, and the chain is forgotten (R29).
func TestQaChainedCommandGrowsToTheLimitAndNoFurther(t *testing.T) {
	const limit = 4 + 3 + 65535 + 2
	spec := usbccidtest.Spec{MaxMessageLength: 4096}
	for _, extra := range []int{0, 1} {
		t.Run(fmt.Sprintf("limit+%d", extra), func(t *testing.T) {
			card := &qaCard{atr: qaAtr(), resp: []byte{0x90, 0x00}}
			dev, port, _ := qaClaimed(t, card, spec)
			_ = dev
			if _, err := port.BulkOut(epOut, qaMsg(0x62, 1, 0, 0, nil), budget); err != nil {
				t.Fatal(err)
			}
			qaRead(t, port)
			total, level := 0, uint16(1)
			apdu := qaBytes(99, limit+extra)
			var lastStatus, lastErr byte
			for seq := byte(2); total < len(apdu); seq++ {
				n := min(4086, len(apdu)-total)
				if total+n == len(apdu) {
					level = 2
				}
				if _, err := port.BulkOut(epOut, qaMsg(0x6F, seq, 0, level, apdu[total:total+n]), budget); err != nil {
					t.Fatal(err)
				}
				a := qaRead(t, port)
				lastStatus, lastErr = a[7], a[8]
				total += n
				level = 3
				if lastStatus&0x40 != 0 {
					break
				}
			}
			if extra == 0 {
				if lastStatus != 0 || len(card.apdus) != 1 || !bytes.Equal(card.apdus[0], apdu) {
					t.Fatalf("the largest command (%d bytes): status 0x%02X, %d commands to the card", limit, lastStatus, len(card.apdus))
				}
				return
			}
			if lastStatus != 0x40 || lastErr != 0xFC || len(card.apdus) != 0 {
				t.Fatalf("a command of %d bytes: status 0x%02X error 0x%02X, %d commands to the card; want 0x40, 0xFC, none", limit+1, lastStatus, lastErr, len(card.apdus))
			}
			// The chain is forgotten: the end of it is out of order now.
			if _, err := port.BulkOut(epOut, qaMsg(0x6F, 200, 0, 2, []byte{1}), budget); err != nil {
				t.Fatal(err)
			}
			if a := qaRead(t, port); a[8] != 8 || a[7] != 0x40 {
				t.Errorf("an end block after the overrun: status 0x%02X error %d, want 0x40 and 8", a[7], a[8])
			}
		})
	}
}

// R29 in full: each break of the order is refused with error 8, and both chains are forgotten. An answer is a DataBlock that fails.
func TestQaChainThatBreaksItsOrderIsRefusedAndForgotten(t *testing.T) {
	apdu := func(respLen int) []byte { return []byte{0, 0xCA, qaByte(respLen >> 8), qaByte(respLen), 1, 2, 3} }
	type step struct {
		typ   byte
		level uint16
		data  []byte
		want  byte // bError of the answer, or 0xFF for a success
		chain byte // bChainParameter of a success
	}
	ok := byte(0xFF)
	tests := []struct {
		name  string
		steps []step
	}{
		{"an end block with no command begun", []step{{0x6F, 2, apdu(2), 8, 0}}},
		{"a middle block with no command begun", []step{{0x6F, 3, apdu(2), 8, 0}}},
		{"a whole command inside a command in parts, then the end of it", []step{{0x6F, 1, apdu(2), ok, 0x10}, {0x6F, 0, apdu(2), 8, 0}, {0x6F, 2, nil, 8, 0}}},
		{"a begin inside a command in parts, then the end of it", []step{{0x6F, 1, apdu(2), ok, 0x10}, {0x6F, 1, apdu(2), 8, 0}, {0x6F, 2, nil, 8, 0}}},
		{"a continue inside a command in parts, then the end of it", []step{{0x6F, 1, apdu(2), ok, 0x10}, {0x6F, 0x10, nil, 8, 0}, {0x6F, 2, nil, 8, 0}}},
		{"a continue with no response left", []step{{0x6F, 0x10, nil, 8, 0}}},
		{"a continue after a whole response", []step{{0x6F, 0, apdu(2), ok, 0}, {0x6F, 0x10, nil, 8, 0}}},
		{"a continue that carries data, then the next continue", []step{{0x6F, 0, apdu(600), ok, 1}, {0x6F, 0x10, []byte{1}, 1, 0}, {0x6F, 0x10, nil, 8, 0}}},
		{"a new whole command gives up the rest of a response", []step{{0x6F, 0, apdu(600), ok, 1}, {0x6F, 0, apdu(2), ok, 0}, {0x6F, 0x10, nil, 8, 0}}},
		{"a begin gives up the rest of a response", []step{{0x6F, 0, apdu(600), ok, 1}, {0x6F, 1, apdu(2), ok, 0x10}, {0x6F, 2, nil, ok, 0}, {0x6F, 0x10, nil, 8, 0}}},
		{"IccPowerOff forgets a command in parts", []step{{0x6F, 1, apdu(2), ok, 0x10}, {0x63, 0, nil, ok, 0}, {0x62, 0, nil, ok, 0}, {0x6F, 2, nil, 8, 0}}},
		{"IccPowerOn forgets a response in parts", []step{{0x6F, 0, apdu(600), ok, 1}, {0x62, 0, nil, ok, 0}, {0x6F, 0x10, nil, 8, 0}}},
		{"a level that is none forgets both chains", []step{{0x6F, 0, apdu(600), ok, 1}, {0x6F, 0x77, nil, 8, 0}, {0x6F, 0x10, nil, 8, 0}}},
		{"a response in parts is collected through to its end", []step{{0x6F, 0, apdu(600), ok, 1}, {0x6F, 0x10, nil, ok, 3}, {0x6F, 0x10, nil, ok, 2}, {0x6F, 0x10, nil, 8, 0}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, port, _ := qaClaimed(t, qaChainCard{}, usbccidtest.Spec{})
			if _, err := port.BulkOut(epOut, qaMsg(0x62, 1, 0, 0, nil), budget); err != nil {
				t.Fatal(err)
			}
			qaRead(t, port)
			for i, s := range tt.steps {
				if _, err := port.BulkOut(epOut, qaMsg(s.typ, byte(10+i), 0, s.level, s.data), budget); err != nil {
					t.Fatal(err)
				}
				a := qaRead(t, port)
				if len(a) < 10 || a[6] != byte(10+i) {
					t.Fatalf("step %d: answer % X", i, a)
				}
				switch {
				case s.want == ok && (a[7]&0xC0 != 0 || a[9] != s.chain):
					t.Errorf("step %d: status 0x%02X error %d chain 0x%02X, want a success with chain 0x%02X", i, a[7], a[8], a[9], s.chain)
				case s.want != ok && (a[7]&0xC0 != 0x40 || a[8] != s.want || a[0] != 0x80):
					t.Errorf("step %d: type 0x%02X status 0x%02X error %d, want a failed DataBlock with error %d", i, a[0], a[7], a[8], s.want)
				}
			}
		})
	}
}

// qaChainCard answers an APDU with the length in bytes 2 and 3 of the command, as a response.
type qaChainCard struct{}

func (qaChainCard) PowerOn() []byte { return qaAtr() }
func (qaChainCard) PowerOff()       {}
func (qaChainCard) Exchange(apdu []byte) ([]byte, time.Duration) {
	return make([]byte, int(apdu[2])<<8|int(apdu[3])), 0
}

// R16: a card that waits sends no time-extension message: the command status of every answer is "processed" or "failed".
func TestQaCardThatWaitsSendsNoTimeExtension(t *testing.T) {
	card := &qaCard{atr: qaAtr(), resp: []byte{0x90, 0x00}, wait: time.Second}
	dev, port, clock := qaClaimed(t, card, usbccidtest.Spec{})
	_ = dev
	for _, m := range [][]byte{qaMsg(0x62, 1, 0, 0, nil)} {
		_, _ = port.BulkOut(epOut, m, budget)
		qaRead(t, port)
	}
	_, _ = port.BulkOut(epOut, qaMsg(0x6F, 2, 0, 0, []byte{0, 0xCA, 0, 0}), budget)
	t0 := clock.Now()
	for i := range 2 {
		n, err := port.BulkIn(epIn, make([]byte, 64), 500*time.Millisecond)
		if i == 0 {
			if !errors.Is(err, usbccid.ErrTimeout) || clock.Now().Sub(t0) != 500*time.Millisecond {
				t.Fatalf("first window: %d, %v after %v, want a timeout with no message of any kind", n, err, clock.Now().Sub(t0))
			}
			continue
		}
		if err != nil || n != 12 {
			t.Fatalf("second window: %d, %v", n, err)
		}
	}
	if clock.Now().Sub(t0) != time.Second {
		t.Errorf("the answer came after %v, want exactly the wait of the card", clock.Now().Sub(t0))
	}
}

// "Time is the virtual Clock and nothing else. The simulator is the only thing that moves it, inside BulkIn (and by the optional fixed
// cost of a BulkOut)": no other call moves it, a failed call moves it by nothing, a message due now by nothing.
func TestQaOnlyBulkInAndOutCostMoveTheClock(t *testing.T) {
	clock := usbccidtest.NewClock(qaStart)
	dev := usbccidtest.NewDevice(clock, nil, usbccidtest.Spec{})
	p, _ := dev.Open()
	check := func(what string) {
		t.Helper()
		if !clock.Now().Equal(qaStart) {
			t.Fatalf("%s moved the clock by %v", what, clock.Now().Sub(qaStart))
		}
	}
	_, _ = p.Descriptors()
	check("Descriptors")
	_ = p.Claim(3)
	check("a refused Claim")
	_ = p.Claim(2)
	check("Claim")
	_ = p.Claim(2)
	check("a second Claim")
	_, _ = p.BulkOut(0x82, nil, budget)
	check("BulkOut to a wrong endpoint")
	_, _ = p.BulkOut(epOut, make([]byte, 65537), budget)
	check("BulkOut of too many bytes")
	_, _ = p.BulkIn(epIn, nil, budget)
	check("BulkIn with no buffer")
	_, _ = p.BulkOut(epOut, qaMsg(0x62, 1, 0, 0, nil), budget)
	check("BulkOut with no cost")
	_, _ = p.BulkIn(epIn, make([]byte, 64), time.Hour)
	check("BulkIn of a message that is due now")
	dev.HoldInterface()
	dev.ReleaseInterface()
	dev.BusyUntil(qaStart.Add(time.Hour))
	dev.BusyUntil(time.Time{})
	dev.InjectLate(3, []byte{1})
	dev.FailNext(usbccidtest.DirOut, errors.New("x"))
	_ = dev.Log()
	_ = dev.ClaimAttempts()
	check("the scripts")
	_, _ = p.BulkOut(epOut, qaMsg(0x65, 1, 0, 0, nil), budget)
	check("a failed BulkOut (scripted)")
	_ = p.Release(2)
	_ = p.Close()
	check("Release and Close")
	// Reading is the only thing that moves it, and by the timeout exactly.
	dev2 := usbccidtest.NewDevice(clock, nil, usbccidtest.Spec{})
	p2, _ := dev2.Open()
	_ = p2.Claim(2)
	_, err := p2.BulkIn(epIn, make([]byte, 64), 37*time.Millisecond)
	if !errors.Is(err, usbccid.ErrTimeout) || clock.Now().Sub(qaStart) != 37*time.Millisecond {
		t.Errorf("a read of a quiet device: %v after %v", err, clock.Now().Sub(qaStart))
	}
}

// The Card doc: "a negative wait is zero".
func TestQaNegativeWaitIsZero(t *testing.T) {
	card := &qaCard{atr: qaAtr(), resp: []byte{0x90, 0x00}, wait: -time.Hour}
	_, port, clock := qaClaimed(t, card, usbccidtest.Spec{})
	_, _ = port.BulkOut(epOut, qaMsg(0x62, 1, 0, 0, nil), budget)
	qaRead(t, port)
	_, _ = port.BulkOut(epOut, qaMsg(0x6F, 2, 0, 0, []byte{0, 0xCA, 0, 0}), budget)
	t0 := clock.Now()
	if a := qaRead(t, port); len(a) != 12 || clock.Now() != t0 {
		t.Errorf("answer % X after %v", a, clock.Now().Sub(t0))
	}
}

// The doc of NewDevice: a nil clock is a new default Clock, and a nil card is an EchoCard. The clocks of two devices are not one.
func TestQaNilClockAndNilCard(t *testing.T) {
	a, b := usbccidtest.NewDevice(nil, nil, usbccidtest.Spec{}), usbccidtest.NewDevice(nil, nil, usbccidtest.Spec{})
	pa, _ := a.Open()
	pb, _ := b.Open()
	_ = pa.Claim(2)
	_ = pb.Claim(2)
	if _, err := pa.BulkIn(epIn, make([]byte, 64), 5*time.Second); !errors.Is(err, usbccid.ErrTimeout) {
		t.Fatal(err)
	}
	if _, err := pb.BulkIn(epIn, make([]byte, 64), time.Second); !errors.Is(err, usbccid.ErrTimeout) {
		t.Fatal(err)
	}
	def := usbccidtest.NewDefaultClock().Now()
	if got := a.Log()[0].At; !got.Equal(def.Add(5 * time.Second)) {
		t.Errorf("the first device's clock reads %v, want the default 2030-01-01 plus 5 s", got)
	}
	if got := b.Log()[0].At; !got.Equal(def.Add(time.Second)) {
		t.Errorf("the second device's clock reads %v, want the default plus 1 s: the two nil clocks are not one clock", got)
	}
	if !def.Equal(time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)) {
		t.Errorf("the default clock starts at %v", def)
	}
	// A nil card is an EchoCard: its answer to reset, and the echo of the data.
	_, _ = pa.BulkOut(epOut, qaMsg(0x62, 1, 0, 0, nil), budget)
	atr := qaRead(t, pa)
	if !bytes.Equal(atr[10:], (usbccidtest.EchoCard{}).PowerOn()) {
		t.Errorf("answer to reset % X", atr[10:])
	}
	_, _ = pa.BulkOut(epOut, qaMsg(0x6F, 2, 0, 0, []byte{0, 0xA4, 4, 0, 2, 0xAA, 0xBB}), budget)
	if r := qaRead(t, pa); !bytes.Equal(r[10:], []byte{0xAA, 0xBB, 0x90, 0x00}) {
		t.Errorf("echo % X", r[10:])
	}
}

// The doc of EchoCard: the data is what the Lc says, short or extended, and a command with no data gets 90 00.
func TestQaEchoCardAnswersTheDataOfTheCommand(t *testing.T) {
	ext := func(lc int) []byte {
		return append([]byte{0, 0xDB, 0x3F, 0xFF, 0, qaByte(lc >> 8), qaByte(lc)}, qaBytes(5, lc)...)
	}
	tests := []struct {
		name string
		apdu []byte
		want []byte
	}{
		{"a header alone", []byte{0, 0xCA, 1, 2}, nil},
		{"case 2: Le only", []byte{0, 0xB0, 0, 0, 0x10}, nil},
		{"case 3 short", []byte{0, 0xDA, 0, 0, 3, 7, 8, 9}, []byte{7, 8, 9}},
		{"case 4 short: the Le is not data", []byte{0, 0xDA, 0, 0, 3, 7, 8, 9, 0}, []byte{7, 8, 9}},
		{"Lc of a short APDU that is zero", []byte{0, 0xDA, 0, 0, 0}, nil},
		{"data shorter than the Lc says", []byte{0, 0xDA, 0, 0, 5, 1, 2}, nil},
		{"case 3 extended", ext(300), qaBytes(5, 300)},
		{"case 4 extended", append(ext(300), 0, 0), qaBytes(5, 300)},
		{"extended with Lc of zero", []byte{0, 0xDA, 0, 0, 0, 0, 0}, nil},
	}
	for _, tt := range tests {
		got, wait := (usbccidtest.EchoCard{}).Exchange(tt.apdu)
		if want := append(append([]byte(nil), tt.want...), 0x90, 0x00); !bytes.Equal(got, want) || wait != 0 {
			t.Errorf("%s: % X after %v, want % X after no wait", tt.name, got, wait, want)
		}
	}
	// The answer is the card's own bytes: it never aliases the command, and the card keeps no state.
	apdu := []byte{0, 0xDA, 0, 0, 2, 7, 8}
	got, _ := (usbccidtest.EchoCard{}).Exchange(apdu)
	clear(apdu)
	if !bytes.Equal(got, []byte{7, 8, 0x90, 0x00}) {
		t.Errorf("the answer follows the command: % X", got)
	}
	atr := (usbccidtest.EchoCard{}).PowerOn()
	clear(atr)
	if again := (usbccidtest.EchoCard{}).PowerOn(); len(again) != 14 || again[0] != 0x3B {
		t.Errorf("the answer to reset is shared: % X", again)
	}
}

// The doc of the Entry: the type and the number of a write are those of its message when it is as long as a header, else zero; of a
// read, those of the message the first packet taken belongs to, else zero; Length is zero for a call that failed; the timeout is as given.
func TestQaLogEntryFieldsAreWhatTheDocSays(t *testing.T) {
	dev, port, clock := qaClaimed(t, nil, usbccidtest.Spec{})
	// A write shorter than a header, with a type and a number in it: zero and zero.
	short := []byte{0x65, 0, 0, 0, 0, 0, 0x55, 0, 0}
	if n, err := port.BulkOut(epOut, short, -7*time.Second); err != nil || n != 9 {
		t.Fatal(n, err)
	}
	qaRead(t, port) // the answer to the cut message
	if _, err := port.BulkIn(epIn, make([]byte, 64), 3*time.Millisecond); err == nil {
		t.Fatal("a second answer")
	}
	// A read that took no packet: type and number zero.
	l := dev.Log()
	if len(l) != 3 {
		t.Fatalf("%d entries", len(l))
	}
	if l[0].Type != 0 || l[0].Seq != 0 || l[0].Length != 9 || l[0].Timeout != -7*time.Second || l[0].Failed {
		t.Errorf("a write of 9 bytes: %+v", l[0])
	}
	if l[1].Dir != usbccidtest.DirIn || l[1].Type != 0x81 || l[1].Seq != 0x55 || l[1].Length != 10 {
		t.Errorf("the answer: %+v", l[1])
	}
	if l[2].Type != 0 || l[2].Seq != 0 || l[2].Length != 0 || !l[2].Failed || l[2].Timeout != 3*time.Millisecond {
		t.Errorf("a read that took nothing: %+v", l[2])
	}
	if !l[2].At.Equal(clock.Now()) {
		t.Errorf("At %v, the clock reads %v", l[2].At, clock.Now())
	}
	// A failed write has a length of zero, and a message that is as long as a header still names its type and number.
	dev.FailNext(usbccidtest.DirOut, errors.New("scripted"))
	_, _ = port.BulkOut(epOut, qaMsg(0x6F, 0x66, 0, 0, nil), budget)
	if e := dev.Log()[3]; e.Type != 0x6F || e.Seq != 0x66 || e.Length != 0 || !e.Failed {
		t.Errorf("a failed write: %+v", e)
	}
	// A read that took a packet and then failed on the next one: the first message is named, the length is zero.
	dev.InjectLate(9, qaBytes(1, 70)) // a message of two packets: 64 and 16 bytes
	_, err := port.BulkIn(epIn, make([]byte, 70), time.Second)
	if !errors.Is(err, syscall.EOVERFLOW) {
		t.Fatalf("BulkIn: %v", err)
	}
	if e := dev.Log()[4]; e.Type != 0x80 || e.Seq != 9 || e.Length != 0 || !e.Failed {
		t.Errorf("a read that overflowed on its second packet: %+v", e)
	}
}

// The Port doc: "After Close, Release and Close return nil and every other call returns ErrClosed; ErrClosed wins over ErrGone", and
// the doc of ErrStalled: "ErrClosed wins after Close". Every method, after every kind of failure.
func TestQaClosedWinsOverEverythingForEveryCall(t *testing.T) {
	for _, state := range []string{"plain", "stalled", "gone", "stalled and gone"} {
		t.Run(state, func(t *testing.T) {
			dev, port, _ := qaClaimed(t, nil, usbccidtest.Spec{})
			switch state {
			case "stalled":
				dev.FailNext(usbccidtest.DirIn, fmt.Errorf("x: %w", usbccid.ErrStalled))
			case "gone":
				dev.FailNext(usbccidtest.DirIn, fmt.Errorf("x: %w", usbccid.ErrGone))
			case "stalled and gone":
				dev.FailNext(usbccidtest.DirIn, fmt.Errorf("x: %w: %w", usbccid.ErrStalled, usbccid.ErrGone))
			}
			if state != "plain" {
				if _, err := port.BulkIn(epIn, make([]byte, 8), time.Second); err == nil {
					t.Fatal("the scripted failure did not come")
				}
			}
			if err := port.Close(); err != nil {
				t.Fatal(err)
			}
			calls := map[string]func() error{
				"Descriptors": func() error { _, err := port.Descriptors(); return err },
				"Claim":       func() error { return port.Claim(2) },
				"BulkOut":     func() error { _, err := port.BulkOut(epOut, nil, budget); return err },
				"BulkIn":      func() error { _, err := port.BulkIn(epIn, make([]byte, 8), budget); return err },
				"BulkIn bad":  func() error { _, err := port.BulkIn(0x05, nil, budget); return err },
			}
			for name, call := range calls {
				if err := call(); !qaHas(err, usbccid.ErrClosed) || !qaHasNone(err, usbccid.ErrGone, usbccid.ErrStalled) {
					t.Errorf("%s after Close: %v, want ErrClosed alone", name, err)
				}
			}
			if err := port.Release(2); err != nil {
				t.Errorf("Release: %v", err)
			}
			if err := port.Close(); err != nil {
				t.Errorf("Close: %v", err)
			}
		})
	}
}

// The Port doc and ErrGone: once a call returned an error that wraps ErrGone, every later call but Release and Close returns one too,
// and it wraps the cause. ErrStalled: every later BULK call, whatever its arguments; Claim and Descriptors are not bulk calls;
// Release and Close return nil; the stall belongs to the handle.
func TestQaGoneAndStalledAreLatchedForTheHandleOnly(t *testing.T) {
	t.Run("gone", func(t *testing.T) {
		dev, port, _ := qaClaimed(t, nil, usbccidtest.Spec{})
		other, _ := dev.Open()
		dev.FailNext(usbccidtest.DirOut, fmt.Errorf("unplugged: %w: %w", usbccid.ErrGone, syscall.ENODEV))
		if _, err := port.BulkOut(epOut, qaMsg(0x65, 1, 0, 0, nil), budget); !qaHas(err, usbccid.ErrGone, syscall.ENODEV) {
			t.Fatalf("the scripted failure: %v", err)
		}
		for name, call := range map[string]func() error{
			"Descriptors":      func() error { _, err := port.Descriptors(); return err },
			"Claim":            func() error { return port.Claim(2) },
			"Claim of another": func() error { return port.Claim(5) },
			"BulkOut":          func() error { _, err := port.BulkOut(epOut, nil, budget); return err },
			"BulkOut bad":      func() error { _, err := port.BulkOut(0x77, nil, budget); return err },
			"BulkIn":           func() error { _, err := port.BulkIn(epIn, make([]byte, 8), budget); return err },
			"BulkIn bad":       func() error { _, err := port.BulkIn(epIn, nil, budget); return err },
		} {
			if err := call(); !qaHas(err, usbccid.ErrGone, syscall.ENODEV) || !qaHasNone(err, usbccid.ErrClosed) {
				t.Errorf("%s: %v, want an error that wraps ErrGone and its cause", name, err)
			}
		}
		if err := port.Release(2); err != nil {
			t.Errorf("Release: %v", err)
		}
		if err := port.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
		// The latch is the handle's: another handle of the device is not gone, and the claim was given back by Close.
		if err := other.Claim(2); err != nil {
			t.Errorf("another handle: %v", err)
		}
		if _, err := other.Descriptors(); err != nil {
			t.Errorf("another handle: %v", err)
		}
	})
	t.Run("stalled", func(t *testing.T) {
		dev, port, _ := qaClaimed(t, nil, usbccidtest.Spec{})
		dev.FailNext(usbccidtest.DirIn, fmt.Errorf("stall: %w: %w", usbccid.ErrStalled, syscall.EPIPE))
		if _, err := port.BulkIn(epIn, make([]byte, 8), budget); !qaHas(err, usbccid.ErrStalled, syscall.EPIPE) {
			t.Fatalf("the scripted failure: %v", err)
		}
		for name, call := range map[string]func() error{
			"BulkOut":     func() error { _, err := port.BulkOut(epOut, nil, budget); return err },
			"BulkOut bad": func() error { _, err := port.BulkOut(0x77, nil, budget); return err },
			"BulkIn":      func() error { _, err := port.BulkIn(epIn, make([]byte, 8), budget); return err },
			"BulkIn bad":  func() error { _, err := port.BulkIn(epIn, nil, budget); return err },
		} {
			if err := call(); !qaHas(err, usbccid.ErrStalled, syscall.EPIPE) {
				t.Errorf("%s: %v, want the first stall again", name, err)
			}
		}
		if _, err := port.Descriptors(); err != nil {
			t.Errorf("Descriptors after a stall: %v", err)
		}
		if err := port.Claim(2); !qaHas(err, usbccid.ErrAlreadyClaimed) {
			t.Errorf("Claim after a stall: %v", err)
		}
		if err := port.Release(2); err != nil {
			t.Errorf("Release: %v", err)
		}
		if err := port.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	})
	t.Run("the first stall is the one that is kept", func(t *testing.T) {
		dev, port, _ := qaClaimed(t, nil, usbccidtest.Spec{})
		first := fmt.Errorf("first: %w: %w", usbccid.ErrStalled, syscall.EPIPE)
		dev.FailNext(usbccidtest.DirIn, first)
		dev.FailNext(usbccidtest.DirOut, fmt.Errorf("second: %w", usbccid.ErrStalled))
		_, err := port.BulkIn(epIn, make([]byte, 8), budget)
		if !errors.Is(err, first) {
			t.Fatalf("%v", err)
		}
		if _, err := port.BulkOut(epOut, nil, budget); !errors.Is(err, first) {
			t.Errorf("after the stall the call returns %v, want the first one", err)
		}
	})
	t.Run("an error that is neither is not latched", func(t *testing.T) {
		dev, port, _ := qaClaimed(t, nil, usbccidtest.Spec{})
		dev.FailNext(usbccidtest.DirOut, errors.New("a protocol error"))
		if _, err := port.BulkOut(epOut, qaMsg(0x65, 1, 0, 0, nil), budget); err == nil {
			t.Fatal("no error")
		}
		if n, err := port.BulkOut(epOut, qaMsg(0x65, 2, 0, 0, nil), budget); err != nil || n != 10 {
			t.Errorf("the next call: %d, %v", n, err)
		}
	})
}

// R31: a scripted failure comes after the checks of the arguments and before any effect, and moves no clock. Calls add up. A nil error
// and a direction that is none are ignored.
func TestQaFailNextTakesNothingAndWaitsForAValidCall(t *testing.T) {
	card := &qaCard{atr: qaAtr(), resp: []byte{0x90, 0x00}}
	dev, port, clock := qaClaimed(t, card, usbccidtest.Spec{})
	_, _ = port.BulkOut(epOut, qaMsg(0x62, 1, 0, 0, nil), budget)
	qaRead(t, port)
	errX, errY, errZ := errors.New("x"), errors.New("y"), errors.New("z")
	dev.FailNext(usbccidtest.DirOut, nil)
	dev.FailNext(usbccidtest.Dir(9), errors.New("never"))
	dev.FailNext(usbccidtest.DirOut, errX)
	dev.FailNext(usbccidtest.DirOut, errY)
	dev.FailNext(usbccidtest.DirIn, errZ)
	t0 := clock.Now()
	// A call whose arguments are refused does not use up a scripted failure.
	if _, err := port.BulkOut(0x05, qaMsg(0x65, 2, 0, 0, nil), budget); !errors.Is(err, usbccid.ErrBadEndpoint) {
		t.Fatalf("a bad endpoint: %v", err)
	}
	if _, err := port.BulkIn(epIn, nil, budget); !errors.Is(err, usbccid.ErrBadLength) {
		t.Fatalf("an empty buffer: %v", err)
	}
	apdu := []byte{0, 0xCA, 0, 0, 1}
	if n, err := port.BulkOut(epOut, qaMsg(0x6F, 3, 0, 0, apdu), budget); !errors.Is(err, errX) || n != 0 {
		t.Fatalf("the first scripted failure: %d, %v", n, err)
	}
	if len(card.apdus) != 0 {
		t.Errorf("a write that failed reached the card")
	}
	if n, err := port.BulkIn(epIn, make([]byte, 64), time.Hour); !errors.Is(err, errZ) || n != 0 {
		t.Fatalf("the scripted read failure: %d, %v", n, err)
	}
	if !clock.Now().Equal(t0) {
		t.Errorf("scripted failures moved the clock by %v", clock.Now().Sub(t0))
	}
	if _, err := port.BulkIn(epIn, make([]byte, 64), 10*time.Millisecond); !errors.Is(err, usbccid.ErrTimeout) {
		t.Errorf("the pipe is not empty after a write that failed: %v", err)
	}
	if _, err := port.BulkOut(epOut, qaMsg(0x6F, 4, 0, 0, apdu), budget); !errors.Is(err, errY) {
		t.Fatalf("the second scripted failure: %v", err)
	}
	if n, err := port.BulkOut(epOut, qaMsg(0x6F, 5, 0, 0, apdu), budget); err != nil || n != 15 {
		t.Fatalf("the third write: %d, %v", n, err)
	}
	if len(card.apdus) != 1 || !bytes.Equal(card.apdus[0], apdu) {
		t.Errorf("the card saw %x, want the command once", card.apdus)
	}
	// A read that fails takes nothing from the pipe.
	dev.FailNext(usbccidtest.DirIn, errZ)
	if _, err := port.BulkIn(epIn, make([]byte, 64), budget); !errors.Is(err, errZ) {
		t.Fatalf("%v", err)
	}
	if a := qaRead(t, port); len(a) != 12 || a[6] != 5 {
		t.Errorf("the answer that waited in the pipe: % X", a)
	}
	// All of it is in the log, in order, the failed ones marked.
	var failed []bool
	for _, e := range dev.Log() {
		failed = append(failed, e.Failed)
	}
	want := []bool{false, false, true, true, true, true, true, true, false, true, false}
	if fmt.Sprint(failed) != fmt.Sprint(want) {
		t.Errorf("failed flags %v, want %v", failed, want)
	}
}

// R32 and R33: the bytes of what NotQuiet and InjectLate put in the pipe, and where.
func TestQaNotQuietAndInjectLateBytes(t *testing.T) {
	t.Run("NotQuiet", func(t *testing.T) {
		dev, port, clock := qaClaimed(t, nil, usbccidtest.Spec{})
		dev.NotQuiet()
		t0 := clock.Now()
		for range 5 {
			buf := make([]byte, 64)
			n, err := port.BulkIn(epIn, buf, time.Second)
			if err != nil || n != 13 {
				t.Fatalf("%d, %v: a device that keeps sending never times out and sends 13 bytes", n, err)
			}
			if buf[0] != 0x80 || !bytes.Equal(buf[1:6], []byte{3, 0, 0, 0, 0}) || buf[7] != 0 || buf[8] != 0 || buf[9] != 0 || !bytes.Equal(buf[10:13], []byte{0xDE, 0xAD, 0xFF}) {
				t.Errorf("stale message % X", buf[:n])
			}
		}
		if !clock.Now().Equal(t0) {
			t.Errorf("a stale message that is due at once moved the clock by %v", clock.Now().Sub(t0))
		}
		// What is queued comes first: the stale one comes when the pipe is empty.
		_, _ = port.BulkOut(epOut, qaMsg(0x65, 77, 0, 0, nil), budget)
		if a := qaRead(t, port); a[0] != 0x81 || a[6] != 77 {
			t.Errorf("an answer that was queued came after a stale one: % X", a)
		}
		// A buffer that is too small is an overflow, as for any packet, and the packet stays.
		if _, err := port.BulkIn(epIn, make([]byte, 5), time.Second); !errors.Is(err, syscall.EOVERFLOW) {
			t.Errorf("a buffer of 5: %v", err)
		}
		if a := qaRead(t, port); len(a) != 13 {
			t.Errorf("the packet that did not fit: % X", a)
		}
	})
	t.Run("InjectLate", func(t *testing.T) {
		card := &qaCard{atr: qaAtr(), resp: []byte{0x90, 0x00}, wait: 50 * time.Millisecond}
		dev, port, clock := qaClaimed(t, card, usbccidtest.Spec{})
		_, _ = port.BulkOut(epOut, qaMsg(0x62, 1, 0, 0, nil), budget)
		qaRead(t, port)
		_, _ = port.BulkOut(epOut, qaMsg(0x6F, 2, 0, 0, []byte{0, 0xCA, 0, 0}), budget) // due in 50 ms
		dev.InjectLate(0x5A, []byte{1, 2, 3, 4})
		dev.InjectLate(0x5B, nil)
		t0 := clock.Now()
		// Nothing is due inside 10 ms: the injected message waits behind the answer that is queued and not yet due.
		if _, err := port.BulkIn(epIn, make([]byte, 64), 10*time.Millisecond); !errors.Is(err, usbccid.ErrTimeout) {
			t.Fatalf("%v", err)
		}
		a := qaRead(t, port)
		if len(a) != 12 || a[6] != 2 || clock.Now().Sub(t0) != 50*time.Millisecond {
			t.Fatalf("the answer of the card: % X at %v", a, clock.Now().Sub(t0))
		}
		b := qaRead(t, port)
		if want := []byte{0x80, 4, 0, 0, 0, 0, 0x5A, 0, 0, 0, 1, 2, 3, 4}; !bytes.Equal(b, want) {
			t.Errorf("the first injected message % X, want % X", b, want)
		}
		c := qaRead(t, port)
		if want := []byte{0x80, 0, 0, 0, 0, 0, 0x5B, 0, 0, 0}; !bytes.Equal(c, want) {
			t.Errorf("the second injected message % X, want % X", c, want)
		}
		if got := clock.Now().Sub(t0); got != 50*time.Millisecond {
			t.Errorf("the clock at %v: the injected messages were due with the answer ahead of them", got)
		}
	})
}

// The Port doc: "The transfer ends when len(buf) bytes arrived or a short packet came", at every packet size, and a timeout leaves the
// buffer as it was.
func TestQaBulkInEndsWhenTheBufferIsFullOrAPacketIsShort(t *testing.T) {
	for _, mps := range []int{8, 16, 32, 64, 512, 1024} {
		t.Run(fmt.Sprint(mps), func(t *testing.T) {
			dev, port, _ := qaClaimed(t, nil, usbccidtest.Spec{PacketSize: qaU16(mps), NoZLP: true, MaxMessageLength: 4096})
			data := qaBytes(qaU64(mps), 5*mps-10) // five whole packets
			dev.InjectLate(1, data)
			dev.InjectLate(2, []byte{9})
			for _, size := range []int{mps, 2 * mps, mps} {
				buf := bytes.Repeat([]byte{0xEE}, size+3)
				n, err := port.BulkIn(epIn, buf[:size], time.Second)
				if err != nil || n != size {
					t.Fatalf("a buffer of %d: %d, %v", size, n, err)
				}
				if !bytes.Equal(buf[size:], []byte{0xEE, 0xEE, 0xEE}) {
					t.Errorf("a read wrote past its buffer")
				}
			}
			// What is left of the first message is one packet, and the short message behind it joins it: the packet of the first is whole, the
			// second is short and ends the transfer.
			n, err := port.BulkIn(epIn, make([]byte, 4*mps), time.Second)
			if err != nil || n != mps+11 {
				t.Errorf("the rest: %d, %v, want %d", n, err, mps+11)
			}
		})
	}
	t.Run("a timeout leaves the buffer as it was, and takes what had come", func(t *testing.T) {
		dev, port, clock := qaClaimed(t, nil, usbccidtest.Spec{NoZLP: true})
		dev.InjectLate(1, qaBytes(3, 54)) // one whole packet of 64 bytes, then nothing: the read of 128 bytes waits for more
		buf := bytes.Repeat([]byte{0xEE}, 128)
		t0 := clock.Now()
		n, err := port.BulkIn(epIn, buf, 30*time.Millisecond)
		if !qaHas(err, usbccid.ErrTimeout, syscall.ETIMEDOUT) || n != 0 || clock.Now().Sub(t0) != 30*time.Millisecond {
			t.Fatalf("%d, %v after %v", n, err, clock.Now().Sub(t0))
		}
		if !bytes.Equal(buf, bytes.Repeat([]byte{0xEE}, 128)) {
			t.Errorf("a read that timed out wrote into the buffer")
		}
		if _, err := port.BulkIn(epIn, make([]byte, 128), time.Millisecond); !errors.Is(err, usbccid.ErrTimeout) {
			t.Errorf("the packet that had come is still there: %v", err)
		}
	})
}

// The doc of the Port: "a timeout of zero or less is the shortest one the kernel takes, never 'no limit'" holds for BulkOut as for BulkIn;
// the simulator's BulkOut never times out, and the log keeps the timeout as given.
func TestQaBulkOutTakesAnyTimeoutAndNeverWaits(t *testing.T) {
	dev, port, clock := qaClaimed(t, nil, usbccidtest.Spec{})
	t0 := clock.Now()
	for _, to := range []time.Duration{-time.Hour, -1, 0, 1, time.Millisecond, 11 * time.Minute, 1<<63 - 1} {
		if n, err := port.BulkOut(epOut, qaMsg(0x65, 1, 0, 0, nil), to); err != nil || n != 10 {
			t.Errorf("timeout %v: %d, %v", to, n, err)
		}
	}
	if !clock.Now().Equal(t0) {
		t.Errorf("a write moved the clock by %v", clock.Now().Sub(t0))
	}
	for i, e := range dev.Log() {
		if want := []time.Duration{-time.Hour, -1, 0, 1, time.Millisecond, 11 * time.Minute, 1<<63 - 1}[i]; e.Timeout != want {
			t.Errorf("entry %d: timeout %v, want as given %v", i, e.Timeout, want)
		}
	}
}

// Releasing: gives the interface back, a bulk call then says not claimed, the claim can be taken again, and every number is accepted.
func TestQaReleaseAndClaimAgain(t *testing.T) {
	dev, port, _ := qaClaimed(t, nil, usbccidtest.Spec{})
	for _, n := range []int{-1, 0, 1, 3, 255, 1 << 40} {
		if err := port.Release(n); err != nil {
			t.Errorf("Release(%d): %v", n, err)
		}
	}
	if _, err := port.BulkOut(epOut, qaMsg(0x65, 1, 0, 0, nil), budget); err != nil {
		t.Errorf("Release of other numbers gave the interface back: %v", err)
	}
	if err := port.Release(2); err != nil {
		t.Fatal(err)
	}
	if _, err := port.BulkOut(epOut, qaMsg(0x65, 1, 0, 0, nil), budget); !errors.Is(err, usbccid.ErrNotClaimed) {
		t.Errorf("BulkOut after Release: %v, want ErrNotClaimed", err)
	}
	if _, err := port.BulkIn(epIn, make([]byte, 64), budget); !errors.Is(err, usbccid.ErrNotClaimed) {
		t.Errorf("BulkIn after Release: %v, want ErrNotClaimed", err)
	}
	if err := port.Release(2); err != nil {
		t.Errorf("a second Release: %v", err)
	}
	if err := port.Claim(2); err != nil {
		t.Errorf("Claim after Release: %v", err)
	}
	if got := dev.ClaimAttempts(); got != 2 {
		t.Errorf("ClaimAttempts %d, want 2", got)
	}
}

// "No goroutine, timer, channel or machine clock is used": a long run leaves the number of goroutines as it was.
func TestQaNoGoroutineIsStarted(t *testing.T) {
	before := runtime.NumGoroutine()
	for _, s := range []qaSeqSpec{{seed: 101, mps: 8, mml: 271}, {seed: 102, mps: 64, mml: 4096, short: true}} {
		qaRunSequence(t, s, 300)
		if got := runtime.NumGoroutine(); got != before {
			t.Fatalf("%d goroutines after a run of %d steps, %d before", got, 300, before)
		}
	}
	rd, r := poweredReader(t, nil, usbccidtest.Spec{})
	if _, err := rd.Transmit(selectAPDU, budget); err != nil {
		t.Fatal(err)
	}
	_ = r
	if got := runtime.NumGoroutine(); got != before {
		t.Errorf("%d goroutines after the reader's exchange, %d before", got, before)
	}
}
