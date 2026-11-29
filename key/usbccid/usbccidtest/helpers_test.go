package usbccidtest_test

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/truvity/atoom/key/usbccid"
	"github.com/truvity/atoom/key/usbccid/ccid"
	"github.com/truvity/atoom/key/usbccid/usbccidtest"
)

// This file holds what the tests of the simulator share. No test here sleeps or reads the machine's clock, and no Port is anything but a
// simulated one: nothing opens a device node or reads the sysfs tree of the machine.

const (
	budget = 10 * time.Second

	epOut = 0x02
	epIn  = 0x82

	// CCID message types, written out here on purpose: the tests describe the device independently of the code under test.
	cmdPowerOn    = 0x62
	cmdPowerOff   = 0x63
	cmdSlotStatus = 0x65
	cmdXfrBlock   = 0x6F
	rspDataBlock  = 0x80
	rspSlotStatus = 0x81
)

// recCard is a Card that records what the simulator asks of it and answers through its functions.
type recCard struct {
	atr    []byte
	calls  []string
	apdus  [][]byte
	answer func(apdu []byte) ([]byte, time.Duration)
}

func newRecCard() *recCard {
	return &recCard{atr: []byte{0x3B, 0x80, 0x01, 0x81}}
}

func (c *recCard) PowerOn() []byte { c.calls = append(c.calls, "on"); return c.atr }
func (c *recCard) PowerOff()       { c.calls = append(c.calls, "off") }
func (c *recCard) Exchange(apdu []byte) ([]byte, time.Duration) {
	c.calls = append(c.calls, "xfr")
	c.apdus = append(c.apdus, append([]byte(nil), apdu...))
	if c.answer == nil {
		return []byte{0x90, 0x00}, 0
	}
	return c.answer(apdu)
}

// fill returns n bytes that count up from 1 (mod 251), so that a part in the wrong place is seen.
func fill(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i%251 + 1)
	}
	return b
}

// withSW returns a response of n bytes in all: n-2 bytes of fill and 90 00.
func withSW(n int) []byte { return append(fill(n-2), 0x90, 0x00) }

// rig is a clock, a device with a card, and one handle that is claimed.
type rig struct {
	clock *usbccidtest.Clock
	dev   *usbccidtest.Device
	port  *usbccidtest.Port
}

func newRig(t *testing.T, card usbccidtest.Card, spec usbccidtest.Spec) *rig {
	t.Helper()
	clock := usbccidtest.NewDefaultClock()
	dev := usbccidtest.NewDevice(clock, card, spec)
	port, err := dev.Open()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = port.Close() })
	return &rig{clock: clock, dev: dev, port: port}
}

// claimed is newRig with the CCID interface claimed (interface 2 by default).
func claimed(t *testing.T, card usbccidtest.Card, spec usbccidtest.Spec) *rig {
	t.Helper()
	r := newRig(t, card, spec)
	if err := r.port.Claim(2); err != nil {
		t.Fatal(err)
	}
	return r
}

// reader opens the real ccid.Reader over a new device and powers nothing on.
func reader(t *testing.T, card usbccidtest.Card, spec usbccidtest.Spec) (*ccid.Reader, *rig) {
	t.Helper()
	r := newRig(t, card, spec)
	rd, err := ccid.Open(r.port, ccid.Options{Clock: r.clock})
	if err != nil {
		t.Fatalf("the real reader refuses the simulated device: %v", err)
	}
	return rd, r
}

// poweredReader is reader with the card powered on.
func poweredReader(t *testing.T, card usbccidtest.Card, spec usbccidtest.Spec) (*ccid.Reader, *rig) {
	t.Helper()
	rd, r := reader(t, card, spec)
	if _, err := rd.PowerOn(budget); err != nil {
		t.Fatalf("PowerOn: %v", err)
	}
	return rd, r
}

// msg is a CCID message as a host writes it: type, dwLength, slot, seq, b7 (bBWI or bPowerSelect), and two bytes (wLevelParameter or
// reserved).
func msg(typ, seq, slot, b7 byte, level uint16, data []byte) []byte {
	m := make([]byte, 10, 10+len(data))
	m[0] = typ
	binary.LittleEndian.PutUint32(m[1:], uint32(len(data))) //nolint:gosec // test data under 64 KiB
	m[5], m[6], m[7] = slot, seq, b7
	binary.LittleEndian.PutUint16(m[8:], level)
	return append(m, data...)
}

// answerOf is a parsed answer of the reader.
type answerOf struct {
	typ, slot, seq, status, errb, chain byte
	data                                []byte
	raw                                 []byte
}

func parse(t *testing.T, b []byte) answerOf {
	t.Helper()
	if len(b) < 10 {
		t.Fatalf("an answer of %d bytes has no header", len(b))
	}
	if n := binary.LittleEndian.Uint32(b[1:5]); int(n) != len(b)-10 {
		t.Fatalf("dwLength says %d, the message holds %d data bytes", n, len(b)-10)
	}
	return answerOf{typ: b[0], slot: b[5], seq: b[6], status: b[7], errb: b[8], chain: b[9], data: b[10:], raw: b}
}

// send writes one message to the bulk OUT endpoint of the rig's claimed port.
func (r *rig) send(t *testing.T, m []byte) {
	t.Helper()
	n, err := r.port.BulkOut(epOut, m, budget)
	if err != nil || n != len(m) {
		t.Fatalf("BulkOut: %d bytes, %v", n, err)
	}
}

// recv reads one transfer with a buffer large enough for any message and parses it. A message of a whole number of packets comes
// with its empty packet in the same call, which ends the transfer.
func (r *rig) recv(t *testing.T) answerOf {
	t.Helper()
	buf := make([]byte, 4096)
	n, err := r.port.BulkIn(epIn, buf, budget)
	if err != nil {
		t.Fatalf("BulkIn: %v", err)
	}
	return parse(t, buf[:n])
}

// ask sends a message and reads its answer.
func (r *rig) ask(t *testing.T, m []byte) answerOf {
	t.Helper()
	r.send(t, m)
	return r.recv(t)
}

// powerOn powers the card of a claimed rig on, directly.
func (r *rig) powerOn(t *testing.T) {
	t.Helper()
	if a := r.ask(t, msg(cmdPowerOn, 1, 0, 0, 0, nil)); a.typ != rspDataBlock || a.status != 0 {
		t.Fatalf("IccPowerOn answered type 0x%02X status 0x%02X", a.typ, a.status)
	}
}

// pipeIsEmpty reads with the shortest timeout and says whether nothing came.
func (r *rig) pipeIsEmpty(t *testing.T) bool {
	t.Helper()
	_, err := r.port.BulkIn(epIn, make([]byte, 1024), time.Millisecond)
	return errors.Is(err, usbccid.ErrTimeout)
}

// leakForms returns the ways a window of four bytes of s could be written in a text. A printed Device or Port shows the address of a
// func value, and %d, %x or %p of it is a number that could hold a run of digits by chance, so a form that could be part of a number is
// no needle: the plain hex forms (%x, %X) are left out, and every form here holds a character that no printed number or address holds
// (a space, a letter above f, a brace). TestNeedlesCannotBePartOfANumber holds this for the markers of the tests.
func leakForms(s []byte) []string {
	var out []string
	for i := 0; i+4 <= len(s); i++ {
		w := s[i : i+4]
		inner := func(v string) string { return strings.Trim(v, "[]{}\"") }
		out = append(out,
			fmt.Sprintf("% x", w), fmt.Sprintf("% X", w),
			inner(fmt.Sprintf("%v", w)), inner(fmt.Sprintf("%q", w)), inner(fmt.Sprintf("%#v", w)), string(w),
			fmt.Sprintf("0x%02x 0x%02x 0x%02x 0x%02x", w[0], w[1], w[2], w[3]),
			fmt.Sprintf("0x%02X, 0x%02X, 0x%02X, 0x%02X", w[0], w[1], w[2], w[3]),
		)
	}
	return out
}

// leaks reports the first window of the secret that the text shows, in any of the forms.
func leaks(text string, secret []byte) (string, bool) {
	for _, form := range leakForms(secret) {
		if form != "" && strings.Contains(text, form) {
			return form, true
		}
	}
	return "", false
}
