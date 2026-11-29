package usbccidtest_test

import (
	"bytes"
	"errors"
	"math/rand/v2"
	"testing"
	"time"

	"github.com/truvity/atoom/key/usbccid"
	"github.com/truvity/atoom/key/usbccid/ccid"
	"github.com/truvity/atoom/key/usbccid/usbccidtest"
)

// This file holds what the qa_*_test.go files of the package share. Nothing here reads the machine's clock (the virtual Clock is the
// only time), nothing sleeps, nothing opens a node, and every random number comes from a generator with a fixed seed.

// qaStart and qaStart2 are two starts of the virtual clock. A result must not depend on which one a run used.
var (
	qaStart  = time.Date(2030, time.January, 1, 0, 0, 0, 0, time.UTC)
	qaStart2 = time.Date(2041, time.June, 17, 13, 37, 42, 123456789, time.UTC)
)

// qaPort is a usbccid.Port that counts the bulk calls it passes on.
type qaPort struct {
	usbccid.Port
	outs, ins int
	outLens   []int
}

func (p *qaPort) BulkOut(ep uint8, data []byte, to time.Duration) (int, error) {
	p.outs++
	p.outLens = append(p.outLens, len(data))
	return p.Port.BulkOut(ep, data, to)
}

func (p *qaPort) BulkIn(ep uint8, buf []byte, to time.Duration) (int, error) {
	p.ins++
	return p.Port.BulkIn(ep, buf, to)
}

// qaCard is a Card that records every call and answers with the response and the wait it was given.
type qaCard struct {
	atr   []byte
	resp  []byte
	wait  time.Duration
	on    int
	off   int
	apdus [][]byte
}

func (c *qaCard) PowerOn() []byte { c.on++; return c.atr }
func (c *qaCard) PowerOff()       { c.off++ }
func (c *qaCard) Exchange(apdu []byte) ([]byte, time.Duration) {
	c.apdus = append(c.apdus, append([]byte(nil), apdu...))
	return append([]byte(nil), c.resp...), c.wait
}

// qaBytes returns n bytes from a generator with a fixed seed: no two windows of four bytes repeat in practice, so a window that is
// found in a text is that payload and no accident.
func qaBytes(seed uint64, n int) []byte {
	g := rand.New(rand.NewPCG(seed, seed^0x9E3779B97F4A7C15)) //nolint:gosec // a generator with a fixed seed is the point
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(g.UintN(256)) //nolint:gosec // below 256
	}
	return b
}

// qaAtr is the answer to reset of qaCard: 14 bytes, so that the answer message is 24 bytes (a whole number of 8-byte packets).
func qaAtr() []byte {
	return []byte{0x3B, 0x8A, 0x80, 0x01, 'q', 'a', 'C', 'a', 'r', 'd', '0', '9', 0x00, 0x7F}
}

// qaOpen is a clock that starts at start, a device with the card and spec, and the real reader over a counting port. The card is
// powered on, and the clock is read after that.
type qaRig struct {
	clock *usbccidtest.Clock
	dev   *usbccidtest.Device
	card  *qaCard
	port  *qaPort
	rd    *ccid.Reader
}

func qaOpen(t *testing.T, start time.Time, card *qaCard, spec usbccidtest.Spec, opt ccid.Options) *qaRig {
	t.Helper()
	clock := usbccidtest.NewClock(start)
	dev := usbccidtest.NewDevice(clock, card, spec)
	raw, err := dev.Open()
	if err != nil {
		t.Fatal(err)
	}
	port := &qaPort{Port: raw}
	opt.Clock = clock
	rd, err := ccid.Open(port, opt)
	if err != nil {
		t.Fatalf("ccid.Open: %v", err)
	}
	t.Cleanup(func() { _ = rd.Close() })
	return &qaRig{clock: clock, dev: dev, card: card, port: port, rd: rd}
}

// qaHas reports whether err wraps every one of the targets.
func qaHas(err error, targets ...error) bool {
	for _, target := range targets {
		if !errors.Is(err, target) {
			return false
		}
	}
	return true
}

// qaHasNone reports whether err wraps none of the targets.
func qaHasNone(err error, targets ...error) bool {
	for _, target := range targets {
		if errors.Is(err, target) {
			return false
		}
	}
	return true
}

// qaClaimed is a device with one handle that holds the CCID interface, and the clock of the device.
func qaClaimed(t *testing.T, card usbccidtest.Card, spec usbccidtest.Spec) (*usbccidtest.Device, *usbccidtest.Port, *usbccidtest.Clock) {
	t.Helper()
	clock := usbccidtest.NewClock(qaStart)
	dev := usbccidtest.NewDevice(clock, card, spec)
	port, err := dev.Open()
	if err != nil {
		t.Fatal(err)
	}
	if err := port.Claim(2); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = port.Close() })
	return dev, port, clock
}

// qaMsg builds a CCID message with the fields written out: type, dwLength from the data, slot, seq, byte 7 and wLevelParameter.
func qaMsg(typ, seq byte, b7 byte, level uint16, data []byte) []byte {
	return msg(typ, seq, 0, b7, level, data)
}

// qaRead reads one whole transfer of at most 4096 bytes with a long timeout and returns the bytes.
func qaRead(t *testing.T, p *usbccidtest.Port) []byte {
	t.Helper()
	buf := make([]byte, 4096)
	n, err := p.BulkIn(epIn, buf, budget)
	if err != nil {
		t.Fatalf("BulkIn: %v", err)
	}
	return buf[:n]
}

// qaEqual reports whether two byte slices are equal (nil and empty are).
func qaEqual(a, b []byte) bool { return bytes.Equal(a, b) }

// qaShort says whether the long tests should trim their loops.
func qaShort() bool { return testing.Short() || qaRace }

// qaAs is errors.As to a *ccid.CommandError.
func qaAs(err error, target **ccid.CommandError) bool { return errors.As(err, target) }

// The conversions of the tests: every number is small, and each says so once, here.
func qaU16(n int) uint16 { return uint16(n) } //nolint:gosec // a packet size
func qaU32(n int) uint32 { return uint32(n) } //nolint:gosec // a message length
func qaU64(n int) uint64 { return uint64(n) } //nolint:gosec // a seed from a size
func qaByte(n int) byte  { return byte(n) }   //nolint:gosec // a byte of a test message
