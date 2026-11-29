package usbccidtest

import (
	"fmt"
	"sync"
	"time"

	"github.com/truvity/atoom/key/usbccid"
)

// Dir is the direction of a bulk call.
type Dir uint8

const (
	// DirOut is a BulkOut call (host to device).
	DirOut Dir = iota
	// DirIn is a BulkIn call (device to host).
	DirIn
)

// String returns "out" or "in".
func (d Dir) String() string {
	switch d {
	case DirOut:
		return "out"
	case DirIn:
		return "in"
	}
	return "unknown"
}

// Entry is one line of the log of a Device: one bulk call, and never a byte of its payload (an APDU can carry a PIN). It holds no
// slice and no string, so that it can be printed whole.
type Entry struct {
	// Dir is the direction of the call.
	Dir Dir
	// Type and Seq are the message type and the sequence number of the CCID message the call carried: bMessageType and bSeq of its
	// header. For a BulkOut they are those of the message given, when it is as long as a header (else zero); for a BulkIn they are
	// those of the message that the first packet taken belongs to (zero when the call took no packet).
	Type, Seq byte
	// Length is the number of bytes the call moved: the length of the data of a BulkOut that was taken, the count that a BulkIn
	// returned. It is zero for a call that failed.
	Length int
	// Timeout is the timeout the call was given, as the caller gave it.
	Timeout time.Duration
	// At is the virtual time when the call returned: for a BulkIn that waited, the instant the message came or the deadline.
	At time.Time
	// Failed is true when the call returned an error.
	Failed bool
}

// Device is a simulated USB device with one CCID interface, on a virtual Clock: the reader, the bulk pipes and the card behind them.
// It is what several handles (Port) share: their claims, the IN pipe, the state of the card and the log. Make it with NewDevice.
//
// A Device holds APDU bytes (the card's state, the queued answers), and nothing that prints it can show them: the value holds one
// unexported function that returns its state, which package fmt never follows, and its Format method prints a fixed text for every
// verb. A copy of a Device value is therefore a second name of the same device, not a second device, and a Device is not comparable.
// All its methods are safe for use from several goroutines, but the simulator itself never starts one.
type Device struct {
	st func() *deviceState
}

// deviceState is what a Device and its Ports share. mu guards every field, and the fields of the handles too.
type deviceState struct {
	mu    sync.Mutex
	clock *Clock
	card  Card
	spec  Spec
	desc  []byte

	// The claim: holder is the handle that holds the interface, hold and busyUntil are the scripted other holders.
	holder    *handle
	hold      bool
	busyUntil time.Time
	attempts  int

	// The IN pipe: the packets of the queued messages, in order. lastDue is the due time of the last packet queued, so that the
	// pipe stays in order when a late answer is followed by an early one.
	pipe    []packet
	lastDue time.Time

	// The reader and the card: whether the slot is powered, a command in parts that was begun, and the rest of a response that is
	// handed out in parts.
	powered bool
	inCmd   bool
	cmd     []byte
	inRsp   bool
	rsp     []byte

	// The scripts and the log.
	outCost  time.Duration
	notQuiet bool
	stale    byte
	failNext [2][]error
	log      []Entry
}

// handle is one Port's own state. The device's mutex guards it.
type handle struct {
	claimed bool
	closed  bool
	gone    error // the first error that wraps ErrGone: latched
	stalled error // the first error that wraps ErrStalled: latched
}

// NewDevice returns a simulated device whose reader and card are on the virtual clock, with the descriptors of spec. A nil clock is a
// new default Clock (NewDefaultClock) and a nil card is an EchoCard. The slot is powered off, the IN pipe is empty and nothing holds
// the interface. It panics for a Spec that the simulator cannot honour: a MaxMessageLength below MinMessageLength (see there).
func NewDevice(clock *Clock, card Card, spec Spec) *Device {
	if clock == nil {
		clock = NewDefaultClock()
	}
	if card == nil {
		card = EchoCard{}
	}
	spec = spec.filled()
	if spec.MaxMessageLength < MinMessageLength {
		panic("usbccidtest: Spec.MaxMessageLength is below MinMessageLength (43): the simulator cannot send its header with the longest answer to reset")
	}
	s := &deviceState{clock: clock, card: card, spec: spec, desc: spec.descriptors()}
	return &Device{st: func() *deviceState { return s }}
}

// state is the one way to reach the state of a Device. It returns nil for the zero Device.
func (d *Device) state() *deviceState {
	if d == nil || d.st == nil {
		return nil
	}
	return d.st()
}

// must returns the state, or panics for a Device that NewDevice did not make: a test that scripts it has a mistake to fix.
func (d *Device) must() *deviceState {
	s := d.state()
	if s == nil {
		panic("usbccidtest: the Device is the zero value: make it with NewDevice")
	}
	return s
}

// Format prints a fixed text for every verb: a Device holds APDU bytes, and a test that logs it must not print a PIN.
func (Device) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte("usbccidtest.Device{}")) }

// Open returns a new handle of the device. Several handles of one device may be open at once: they share its claim, its IN pipe, its
// card and its log, and only one of them can hold the CCID interface.
func (d *Device) Open() (*Port, error) {
	s := d.state()
	if s == nil {
		return nil, fmt.Errorf("usbccidtest: the Device is the zero value, make it with NewDevice: %w", usbccid.ErrClosed)
	}
	ref := &portRef{dev: s, h: &handle{}}
	return &Port{st: func() *portRef { return ref }}, nil
}

// HoldInterface makes the CCID interface busy as if another program held it (a card daemon, say), until ReleaseInterface: every Claim
// returns an error that wraps usbccid.ErrBusy and syscall.EBUSY. A claim that a handle holds already is not taken away.
func (d *Device) HoldInterface() {
	s := d.must()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.hold = true
}

// ReleaseInterface ends HoldInterface.
func (d *Device) ReleaseInterface() {
	s := d.must()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.hold = false
}

// BusyUntil makes the CCID interface busy until the virtual instant t, as if another program held it and let go then: a Claim while
// the clock reads before t is refused as busy, and one at t or later is not. A zero t ends it.
func (d *Device) BusyUntil(t time.Time) {
	s := d.must()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.busyUntil = t
}

// ClaimAttempts returns how many Claim calls of the CCID interface reached the holder check, the refused ones (busy) and the taken
// ones alike. A call that is refused before (a closed handle, another interface number, a claim that the handle holds already) is
// not counted. A test that expects that nobody retried reads it after the first refusal and again later.
func (d *Device) ClaimAttempts() int {
	s := d.must()
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.attempts
}

// InjectLate puts a stale answer into the IN pipe, behind what is queued and due at once: an RDR_to_PC_DataBlock (type 0x80) for the
// sequence number seq, a successful one with no chain, whose data is message. It stands for the answer of an earlier command that
// came late, which the reader's drain and its sequence check must not take for an answer of the current one.
func (d *Device) InjectLate(seq byte, message []byte) {
	s := d.must()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.answer(respDataBlock, seq, statusActive, 0, chainWhole, message, 0)
}

// FailNext makes the next bulk call in direction op that passes the checks of its arguments fail with err, instead of its effect: a
// BulkOut then delivers nothing, a BulkIn takes nothing from the pipe, and the clock does not move. It stands for a stall or a
// protocol error from the kernel. An error that wraps usbccid.ErrStalled or usbccid.ErrGone is latched by the handle, as the
// Port's doc says. A device that goes wins over a stall, as the doc of ErrStalled says: when the next failure of the direction wraps
// ErrGone, a handle that is stalled takes it too (and is gone from then on), though its arguments would fail first with the stall.
// Calls add up: two calls fail the next two. A nil err is ignored.
func (d *Device) FailNext(op Dir, err error) {
	if err == nil || op > DirIn {
		return
	}
	s := d.must()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.failNext[op] = append(s.failNext[op], err)
}

// NotQuiet makes the device keep sending without being asked: whenever a BulkIn finds the IN pipe empty, a stale message (a
// DataBlock of three data bytes) is there at once. The reader's drain never meets two quiet reads, and its bound ends it.
func (d *Device) NotQuiet() {
	s := d.must()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.notQuiet = true
}

// OutCost sets the virtual time that every BulkOut costs, which the call adds to the clock. The default is zero. A cost is a time that
// passes, never one that is given back, and the reader needs a clock that does not go back: a negative dur is zero, as a negative wait
// of a card is.
func (d *Device) OutCost(dur time.Duration) {
	s := d.must()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.outCost = max(dur, 0)
}

// Log returns a copy of the log: one Entry for every bulk call of every handle, in order, and no payload byte.
func (d *Device) Log() []Entry {
	s := d.must()
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Entry(nil), s.log...)
}
