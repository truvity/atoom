package usbccidtest

import (
	"errors"
	"fmt"
	"syscall"
	"time"

	"github.com/truvity/atoom/key/usbccid"
)

// Port is one handle of a simulated Device, and implements usbccid.Port with the behaviour that interface documents: the claim of the
// CCID interface (plain, never retried), the checks of the bulk calls, the transfers of usbfs, the latched stall and gone errors, and
// the closed state. Get one from Device.Open.
//
// A Port is what its handle holds (the claim, the latches), and nothing that prints it can show APDU bytes: the value holds one
// unexported function that returns its state, which package fmt never follows, and its Format method prints a fixed text for every
// verb. A copy of a Port value is therefore a second name of the same handle, not a second handle (call Device.Open for another), and
// a Port is not comparable. Its methods are safe for use from several goroutines; the Port's doc asks for one at a time.
type Port struct {
	st func() *portRef
}

// portRef is the state of a Port: the device it belongs to and its own handle.
type portRef struct {
	dev *deviceState
	h   *handle
}

var _ usbccid.Port = (*Port)(nil)

// ref is the one way to reach the state of a Port. It returns nil for the zero Port.
func (p *Port) ref() *portRef {
	if p == nil || p.st == nil {
		return nil
	}
	return p.st()
}

// Format prints a fixed text for every verb: a Port is the way to a device that holds APDU bytes, and a test that logs it must not
// print a PIN.
func (Port) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte("usbccidtest.Port{}")) }

// state returns the error that every call but Release and Close returns, or nil: ErrClosed, which wins, or ErrGone. s.mu is held.
func (r *portRef) state() error {
	if r.h.closed {
		return usbccid.ErrClosed
	}
	if r.h.gone != nil {
		return fmt.Errorf("usbccidtest: %w", r.h.gone)
	}
	return nil
}

// Descriptors returns a copy of the descriptors of the device.
func (p *Port) Descriptors() ([]byte, error) {
	r := p.ref()
	if r == nil {
		return nil, usbccid.ErrClosed
	}
	r.dev.mu.Lock()
	defer r.dev.mu.Unlock()
	if err := r.state(); err != nil {
		return nil, err
	}
	return append([]byte(nil), r.dev.desc...), nil
}

// Claim takes the CCID interface, and only that one (ErrNoSuchInterface for another number). A handle that holds it already gets
// ErrAlreadyClaimed, and its claim stays. An interface that another handle holds, or that HoldInterface or BusyUntil holds, is refused
// with an error that wraps usbccid.ErrBusy and syscall.EBUSY. Nothing is retried.
func (p *Port) Claim(n int) error {
	r := p.ref()
	if r == nil {
		return usbccid.ErrClosed
	}
	s := r.dev
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := r.state(); err != nil {
		return err
	}
	if n != int(s.spec.Interface) {
		return fmt.Errorf("usbccidtest: claim interface %d: %w", n, usbccid.ErrNoSuchInterface)
	}
	if r.h.claimed {
		return fmt.Errorf("usbccidtest: claim interface %d: %w", n, usbccid.ErrAlreadyClaimed)
	}
	s.attempts++
	if s.hold || s.holder != nil || s.clock.Now().Before(s.busyUntil) {
		return fmt.Errorf("usbccidtest: claim interface %d: %w: %w", n, usbccid.ErrBusy, syscall.EBUSY)
	}
	r.h.claimed = true
	s.holder = r.h
	return nil
}

// Release gives the interface back. It returns nil in every case: not claimed, another number, after Close, after the device is gone.
func (p *Port) Release(n int) error {
	r := p.ref()
	if r == nil {
		return nil
	}
	r.dev.mu.Lock()
	defer r.dev.mu.Unlock()
	if n == int(r.dev.spec.Interface) {
		r.release()
	}
	return nil
}

// release drops the claim of the handle. s.mu is held.
func (r *portRef) release() {
	if r.h.claimed && r.dev.holder == r.h {
		r.dev.holder = nil
	}
	r.h.claimed = false
}

// Close releases the claim and closes the handle. It is safe to call twice. The IN pipe keeps what is queued, as a device does.
func (p *Port) Close() error {
	r := p.ref()
	if r == nil {
		return nil
	}
	r.dev.mu.Lock()
	defer r.dev.mu.Unlock()
	r.release()
	r.h.closed = true
	return nil
}

// check runs the checks of a bulk call in the order of the real Device: the state of the handle, a latched stall, the direction, the
// endpoint and its claim, and the length. A device that goes wins over a stall (the doc of ErrStalled): on a stalled handle, a failure
// that was scripted for the call and wraps ErrGone is taken before the stall is, and latches as gone. s.mu is held.
func (r *portRef) check(ep uint8, n int, in bool, dir Dir) error {
	if err := r.state(); err != nil {
		return err
	}
	what := fmt.Sprintf("usbccidtest: bulk transfer on endpoint 0x%02X", ep)
	if q := r.dev.failNext[dir]; r.h.stalled != nil && len(q) > 0 && errors.Is(q[0], usbccid.ErrGone) {
		return r.injected(dir)
	}
	if r.h.stalled != nil {
		return fmt.Errorf("%s: %w", what, r.h.stalled)
	}
	spec := r.dev.spec
	if (ep&0x80 != 0) != in {
		return fmt.Errorf("%s: the direction does not fit the call: %w", what, usbccid.ErrBadEndpoint)
	}
	if want := spec.BulkOut; (in && ep != spec.BulkIn) || (!in && ep != want) {
		return fmt.Errorf("%s: %w", what, usbccid.ErrBadEndpoint)
	}
	if !r.h.claimed {
		return fmt.Errorf("%s: %w", what, usbccid.ErrNotClaimed)
	}
	if n > maxTransfer || (in && n == 0) {
		return fmt.Errorf("%s of %d bytes: %w", what, n, usbccid.ErrBadLength)
	}
	return nil
}

// injected takes the next failure that was scripted for the direction, latches it when it is a stall or a gone device, and returns it.
func (r *portRef) injected(dir Dir) error {
	q := r.dev.failNext[dir]
	if len(q) == 0 {
		return nil
	}
	err := q[0]
	r.dev.failNext[dir] = q[1:]
	switch {
	case errors.Is(err, usbccid.ErrGone) && r.h.gone == nil:
		r.h.gone = err
	case errors.Is(err, usbccid.ErrStalled) && r.h.stalled == nil:
		r.h.stalled = err
	}
	return err
}

// clampTimeout is the timeout the Port's doc gives: zero or less is 1 ms, and more than ten minutes is ten minutes.
func clampTimeout(t time.Duration) time.Duration {
	return min(max(t, minTimeout), maxTimeout)
}

// BulkOut writes one CCID message to the bulk OUT endpoint and queues what the reader answers. The checks are those of the Port's
// doc (ErrBadEndpoint, ErrNotClaimed, ErrBadLength). The call costs the virtual time of OutCost and never times out. It returns
// len(data). An empty data is an empty packet, which the reader ignores.
func (p *Port) BulkOut(ep uint8, data []byte, timeout time.Duration) (n int, err error) {
	r := p.ref()
	if r == nil {
		return 0, usbccid.ErrClosed
	}
	s := r.dev
	s.mu.Lock()
	defer s.mu.Unlock()
	e := Entry{Dir: DirOut, Timeout: timeout}
	if len(data) >= headerLen { // a header is no payload
		e.Type, e.Seq = data[0], data[6]
	}
	defer func() {
		e.At, e.Failed, e.Length = s.clock.Now(), err != nil, n
		s.log = append(s.log, e)
	}()
	if err := r.check(ep, len(data), false, DirOut); err != nil {
		return 0, err
	}
	if err := r.injected(DirOut); err != nil {
		return 0, err
	}
	s.clock.Advance(s.outCost)
	s.out(data)
	return len(data), nil
}

// BulkIn reads one transfer from the bulk IN endpoint, on the virtual clock, as usbfs does. The transfer takes whole packets of the
// IN pipe and ends when the buffer is full, or when a packet is shorter than the packet size (an empty one too); a packet that does
// not fit what is left of the buffer is an error that wraps syscall.EOVERFLOW (the packet stays in the pipe). The timeout is clamped as
// the Port's doc says. When the next packet is due inside the window, the clock moves to its due instant and the packet is taken (a
// packet due exactly at the deadline is taken, unless Spec.DueAtDeadlineTimesOut says otherwise). When it is not (or the pipe is
// empty), the clock moves to the deadline, exactly the timeout later, and the error wraps usbccid.ErrTimeout and syscall.ETIMEDOUT;
// the packets that the call had taken are lost, as the Port's doc says of a timed-out read.
func (p *Port) BulkIn(ep uint8, buf []byte, timeout time.Duration) (n int, err error) {
	r := p.ref()
	if r == nil {
		return 0, usbccid.ErrClosed
	}
	s := r.dev
	s.mu.Lock()
	defer s.mu.Unlock()
	e := Entry{Dir: DirIn, Timeout: timeout}
	defer func() {
		e.At, e.Failed, e.Length = s.clock.Now(), err != nil, n
		s.log = append(s.log, e)
	}()
	if err := r.check(ep, len(buf), true, DirIn); err != nil {
		return 0, err
	}
	if err := r.injected(DirIn); err != nil {
		return 0, err
	}
	deadline := s.clock.Now().Add(clampTimeout(timeout))
	mps := int(s.spec.PacketSize)
	var got []byte
	for first := true; ; first = false {
		if len(s.pipe) == 0 && s.notQuiet {
			s.stale++
			s.answer(respDataBlock, s.stale, statusActive, 0, chainWhole, []byte{0xDE, 0xAD, 0xFF}, 0)
		}
		if len(s.pipe) == 0 {
			return 0, s.timedOut(ep, deadline)
		}
		pk := s.pipe[0]
		if pk.due.After(deadline) || (s.spec.DueAtDeadlineTimesOut && pk.due.Equal(deadline)) {
			return 0, s.timedOut(ep, deadline)
		}
		if d := pk.due.Sub(s.clock.Now()); d > 0 {
			s.clock.Advance(d)
		}
		if len(pk.data) > len(buf)-len(got) {
			return 0, fmt.Errorf("usbccidtest: bulk transfer on endpoint 0x%02X: %w", ep, syscall.EOVERFLOW)
		}
		if first {
			e.Type, e.Seq = pk.typ, pk.seq
		}
		s.pipe = s.pipe[1:]
		got = append(got, pk.data...)
		if len(pk.data) < mps || len(got) == len(buf) {
			break
		}
	}
	return copy(buf, got), nil
}

// timedOut moves the clock to the deadline and returns the error of a timed-out transfer.
func (s *deviceState) timedOut(ep uint8, deadline time.Time) error {
	if d := deadline.Sub(s.clock.Now()); d > 0 {
		s.clock.Advance(d)
	}
	return fmt.Errorf("usbccidtest: bulk transfer on endpoint 0x%02X: %w: %w", ep, usbccid.ErrTimeout, syscall.ETIMEDOUT)
}
