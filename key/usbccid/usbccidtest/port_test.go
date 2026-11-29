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

// These tests drive the simulated Port directly, with the CCID messages written out byte by byte.

func TestReadWithABufferThatIsTooSmallOverflows(t *testing.T) {
	t.Run("one packet that does not fit", func(t *testing.T) {
		r := claimed(t, nil, usbccidtest.Spec{})
		r.send(t, msg(cmdSlotStatus, 1, 0, 0, 0, nil))
		buf := bytes.Repeat([]byte{0xEE}, 5)
		n, err := r.port.BulkIn(epIn, buf, budget)
		if !errors.Is(err, syscall.EOVERFLOW) || errors.Is(err, usbccid.ErrGone) || errors.Is(err, usbccid.ErrTimeout) || n != 0 {
			t.Fatalf("BulkIn with a buffer of 5: %d, %v, want 0 and EOVERFLOW", n, err)
		}
		if !bytes.Equal(buf, bytes.Repeat([]byte{0xEE}, 5)) {
			t.Errorf("a failed read wrote into the buffer: % X", buf)
		}
		// The error is ordinary and latches nothing, and the packet that did not fit is still at the head of the pipe.
		if n, err := r.port.BulkIn(epIn, make([]byte, 64), budget); err != nil || n != 10 {
			t.Errorf("the next read: %d, %v, want the 10 bytes of the answer", n, err)
		}
	})
	t.Run("the second packet does not fit, and the first is lost", func(t *testing.T) {
		r := claimed(t, nil, usbccidtest.Spec{})
		r.powerOn(t)
		r.send(t, msg(cmdXfrBlock, 2, 0, 0, 0, append([]byte{0, 0xDB, 0x3F, 0xFF, 116}, fill(116)...)))
		if n, err := r.port.BulkIn(epIn, make([]byte, 100), budget); !errors.Is(err, syscall.EOVERFLOW) || n != 0 {
			t.Fatalf("BulkIn: %d, %v, want EOVERFLOW", n, err)
		}
		n, err := r.port.BulkIn(epIn, make([]byte, 512), budget)
		if err != nil || n != 64 { // the second packet, and the empty one after it that ends the transfer
			t.Errorf("the next read: %d, %v, want the 64 bytes of the second packet (the first was lost with the failed read)", n, err)
		}
	})
}

func TestQuietDeviceTimesOutByExactlyTheTimeout(t *testing.T) {
	tests := []struct {
		name string
		to   time.Duration
		want time.Duration
	}{
		{"20 ms", 20 * time.Millisecond, 20 * time.Millisecond},
		{"five seconds", 5 * time.Second, 5 * time.Second},
		{"1 ms", time.Millisecond, time.Millisecond},
		{"zero is the shortest the kernel takes, 1 ms", 0, time.Millisecond},
		{"a negative one is 1 ms too", -3 * time.Second, time.Millisecond},
		{"a nanosecond is 1 ms", time.Nanosecond, time.Millisecond},
		{"1.5 ms is not rounded", 1500 * time.Microsecond, 1500 * time.Microsecond},
		{"ten minutes", 10 * time.Minute, 10 * time.Minute},
		{"above ten minutes is ten minutes", time.Hour, 10 * time.Minute},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := claimed(t, nil, usbccidtest.Spec{})
			start := r.clock.Now()
			n, err := r.port.BulkIn(epIn, make([]byte, 64), tt.to)
			if !errors.Is(err, usbccid.ErrTimeout) || !errors.Is(err, syscall.ETIMEDOUT) || n != 0 {
				t.Fatalf("BulkIn: %d, %v, want a timeout that wraps ErrTimeout and ETIMEDOUT", n, err)
			}
			if got := r.clock.Now().Sub(start); got != tt.want {
				t.Errorf("the clock moved by %v, want exactly %v", got, tt.want)
			}
		})
	}
	t.Run("a transfer that timed out part-way loses what it had taken", func(t *testing.T) {
		r := claimed(t, nil, usbccidtest.Spec{NoZLP: true})
		r.powerOn(t)
		// A message of two whole packets with no empty packet after it: a read of 256 bytes sees no short packet and waits.
		r.send(t, msg(cmdXfrBlock, 2, 0, 0, 0, append([]byte{0, 0xDB, 0x3F, 0xFF, 116}, fill(116)...)))
		start := r.clock.Now()
		n, err := r.port.BulkIn(epIn, make([]byte, 256), 30*time.Millisecond)
		if !errors.Is(err, usbccid.ErrTimeout) || n != 0 {
			t.Fatalf("BulkIn: %d, %v, want a timeout", n, err)
		}
		if got := r.clock.Now().Sub(start); got != 30*time.Millisecond {
			t.Errorf("the clock moved by %v, want 30ms", got)
		}
		if !r.pipeIsEmpty(t) {
			t.Error("the packets of the timed-out read were not lost")
		}
	})
}

func TestDueAtTheDeadlineIsDeliveredAndTheOptionFlipsIt(t *testing.T) {
	const wait = 50 * time.Millisecond
	newCard := func() *recCard {
		c := newRecCard()
		c.answer = func([]byte) ([]byte, time.Duration) { return []byte{0x90, 0x00}, wait }
		return c
	}
	ask := func(t *testing.T, r *rig) { // writes the command, which the card answers wait later
		t.Helper()
		r.powerOn(t)
		r.send(t, msg(cmdXfrBlock, 3, 0, 0, 0, selectAPDU))
	}
	t.Run("a message due at the deadline comes", func(t *testing.T) {
		r := claimed(t, newCard(), usbccidtest.Spec{})
		ask(t, r)
		start := r.clock.Now()
		n, err := r.port.BulkIn(epIn, make([]byte, 64), wait)
		if err != nil || n != 12 {
			t.Fatalf("BulkIn: %d, %v, want the 12-byte answer", n, err)
		}
		if got := r.clock.Now().Sub(start); got != wait {
			t.Errorf("the clock moved by %v, want %v", got, wait)
		}
	})
	t.Run("a message due a nanosecond after the deadline does not, and comes later", func(t *testing.T) {
		r := claimed(t, newCard(), usbccidtest.Spec{})
		ask(t, r)
		start := r.clock.Now()
		if _, err := r.port.BulkIn(epIn, make([]byte, 64), wait-time.Nanosecond); !errors.Is(err, usbccid.ErrTimeout) {
			t.Fatalf("BulkIn: %v, want a timeout", err)
		}
		if got := r.clock.Now().Sub(start); got != wait-time.Nanosecond {
			t.Errorf("the clock moved by %v, want %v", got, wait-time.Nanosecond)
		}
		if n, err := r.port.BulkIn(epIn, make([]byte, 64), time.Millisecond); err != nil || n != 12 {
			t.Fatalf("the next BulkIn: %d, %v", n, err)
		}
		if got := r.clock.Now().Sub(start); got != wait {
			t.Errorf("after the second read the clock moved by %v, want %v", got, wait)
		}
	})
	t.Run("the option makes a message due at the deadline time out", func(t *testing.T) {
		r := claimed(t, newCard(), usbccidtest.Spec{DueAtDeadlineTimesOut: true})
		ask(t, r)
		start := r.clock.Now()
		if _, err := r.port.BulkIn(epIn, make([]byte, 64), wait); !errors.Is(err, usbccid.ErrTimeout) {
			t.Fatalf("BulkIn: %v, want a timeout", err)
		}
		if got := r.clock.Now().Sub(start); got != wait {
			t.Errorf("the clock moved by %v, want %v", got, wait)
		}
		// The message is due now: the next read takes it at once, with no further time.
		if n, err := r.port.BulkIn(epIn, make([]byte, 64), time.Millisecond); err != nil || n != 12 {
			t.Fatalf("the next BulkIn: %d, %v", n, err)
		}
		if got := r.clock.Now().Sub(start); got != wait {
			t.Errorf("the clock moved by %v in all, want %v", got, wait)
		}
	})
	t.Run("a message due before the deadline moves the clock only to its due instant", func(t *testing.T) {
		r := claimed(t, newCard(), usbccidtest.Spec{})
		ask(t, r)
		start := r.clock.Now()
		if _, err := r.port.BulkIn(epIn, make([]byte, 64), time.Hour); err != nil {
			t.Fatal(err)
		}
		if got := r.clock.Now().Sub(start); got != wait {
			t.Errorf("the clock moved by %v, want %v", got, wait)
		}
	})
}

func TestBusyClaimWrapsErrBusyAndEBUSYAndIsNotRetried(t *testing.T) {
	t.Run("another program holds the interface", func(t *testing.T) {
		clock := usbccidtest.NewDefaultClock()
		dev := usbccidtest.NewDevice(clock, nil, usbccidtest.Spec{})
		dev.HoldInterface()
		port, err := dev.Open()
		if err != nil {
			t.Fatal(err)
		}
		_, err = ccid.Open(port, ccid.Options{Clock: clock})
		if !errors.Is(err, usbccid.ErrBusy) || !errors.Is(err, syscall.EBUSY) {
			t.Fatalf("ccid.Open: %v, want ErrBusy and EBUSY", err)
		}
		if got := dev.ClaimAttempts(); got != 1 {
			t.Errorf("ClaimAttempts = %d after the refusal, want exactly 1: the reader does not retry", got)
		}
		if got := len(dev.Log()); got != 0 {
			t.Errorf("%d bulk calls after a refused claim", got)
		}
		if _, err := port.Descriptors(); !errors.Is(err, usbccid.ErrClosed) {
			t.Errorf("the failed Open leaves the port open: %v", err)
		}
		dev.ReleaseInterface()
		p2, _ := dev.Open()
		if _, err := ccid.Open(p2, ccid.Options{Clock: clock}); err != nil {
			t.Fatalf("after ReleaseInterface: %v", err)
		}
		if got := dev.ClaimAttempts(); got != 2 {
			t.Errorf("ClaimAttempts = %d, want 2", got)
		}
	})
	t.Run("busy until a virtual instant", func(t *testing.T) {
		r := newRig(t, nil, usbccidtest.Spec{})
		free := r.clock.Now().Add(5 * time.Second)
		r.dev.BusyUntil(free)
		for _, advance := range []time.Duration{0, 5*time.Second - time.Nanosecond} {
			r.clock.Advance(advance)
			if err := r.port.Claim(2); !errors.Is(err, usbccid.ErrBusy) || !errors.Is(err, syscall.EBUSY) {
				t.Fatalf("at %v before the instant: %v, want ErrBusy and EBUSY", free.Sub(r.clock.Now()), err)
			}
		}
		if got := r.dev.ClaimAttempts(); got != 2 {
			t.Errorf("ClaimAttempts = %d, want 2", got)
		}
		r.clock.Advance(time.Nanosecond) // exactly the instant: free
		if err := r.port.Claim(2); err != nil {
			t.Fatalf("at the instant: %v", err)
		}
	})
	t.Run("a claim that a handle holds is not taken away", func(t *testing.T) {
		r := claimed(t, nil, usbccidtest.Spec{})
		r.dev.HoldInterface()
		r.send(t, msg(cmdSlotStatus, 1, 0, 0, 0, nil))
		if a := r.recv(t); a.typ != rspSlotStatus {
			t.Errorf("type 0x%02X", a.typ)
		}
	})
}

func TestSecondHandleIsBusyAndSecondClaimIsAlreadyClaimed(t *testing.T) {
	r := newRig(t, nil, usbccidtest.Spec{})
	p2, err := r.dev.Open()
	if err != nil {
		t.Fatal(err)
	}
	if err := r.port.Claim(2); err != nil {
		t.Fatal(err)
	}
	if err := r.port.Claim(2); !errors.Is(err, usbccid.ErrAlreadyClaimed) || errors.Is(err, usbccid.ErrBusy) {
		t.Errorf("a second claim by the holder: %v, want ErrAlreadyClaimed and not ErrBusy", err)
	}
	if got := r.dev.ClaimAttempts(); got != 1 {
		t.Errorf("ClaimAttempts = %d: the refusal of the holder is not an attempt at the interface", got)
	}
	if err := p2.Claim(2); !errors.Is(err, usbccid.ErrBusy) || !errors.Is(err, syscall.EBUSY) || errors.Is(err, usbccid.ErrAlreadyClaimed) {
		t.Errorf("a claim by another handle: %v, want ErrBusy and EBUSY", err)
	}
	// The other handle's Release does not give the holder's claim away.
	if err := p2.Release(2); err != nil {
		t.Errorf("Release of a claim that is not held: %v", err)
	}
	p3, _ := r.dev.Open()
	if err := p3.Claim(2); !errors.Is(err, usbccid.ErrBusy) {
		t.Errorf("after another handle's Release: %v, want ErrBusy", err)
	}
	// A reader that opens a port that is claimed already is refused, and leaves it.
	if _, err := ccid.Open(r.port, ccid.Options{Clock: r.clock}); !errors.Is(err, usbccid.ErrAlreadyClaimed) {
		t.Errorf("ccid.Open on a claimed port: %v, want ErrAlreadyClaimed", err)
	}
	if _, err := r.port.Descriptors(); err != nil {
		t.Errorf("the refused Open closed the port: %v", err)
	}
	// Release gives it back, and so does Close.
	if err := r.port.Release(2); err != nil {
		t.Fatal(err)
	}
	if err := p2.Claim(2); err != nil {
		t.Fatalf("after the holder's Release: %v", err)
	}
	if err := p2.Close(); err != nil {
		t.Fatal(err)
	}
	if err := p3.Claim(2); err != nil {
		t.Fatalf("after the holder's Close: %v", err)
	}
	if got := r.dev.ClaimAttempts(); got != 5 {
		t.Errorf("ClaimAttempts = %d, want 5 (holder, busy, busy, p2, p3)", got)
	}
}

func TestClaimOfAnotherInterfaceIsRefused(t *testing.T) {
	r := newRig(t, nil, usbccidtest.Spec{})
	for _, n := range []int{0, 1, 3, 4, 255, 256, -1, 1 << 40} { // 0 and 1 are the HID interfaces
		err := r.port.Claim(n)
		if !errors.Is(err, usbccid.ErrNoSuchInterface) || errors.Is(err, usbccid.ErrBusy) {
			t.Errorf("Claim(%d): %v, want ErrNoSuchInterface", n, err)
		}
	}
	if got := r.dev.ClaimAttempts(); got != 0 {
		t.Errorf("ClaimAttempts = %d, want 0", got)
	}
	// A device with its CCID interface at another number claims that number only.
	r2 := newRig(t, nil, usbccidtest.Spec{Interface: 4})
	if err := r2.port.Claim(2); !errors.Is(err, usbccid.ErrNoSuchInterface) {
		t.Errorf("Claim(2) on a device whose CCID interface is 4: %v", err)
	}
	if err := r2.port.Claim(4); err != nil {
		t.Errorf("Claim(4): %v", err)
	}
}

func TestBulkCallsCheckTheirArguments(t *testing.T) {
	r := newRig(t, nil, usbccidtest.Spec{})
	status := msg(cmdSlotStatus, 1, 0, 0, 0, nil)
	// Not claimed: the endpoints of the CCID interface are refused as not claimed, the others as bad endpoints.
	if _, err := r.port.BulkOut(epOut, status, budget); !errors.Is(err, usbccid.ErrNotClaimed) {
		t.Errorf("BulkOut before the claim: %v, want ErrNotClaimed", err)
	}
	if _, err := r.port.BulkIn(epIn, make([]byte, 64), budget); !errors.Is(err, usbccid.ErrNotClaimed) {
		t.Errorf("BulkIn before the claim: %v, want ErrNotClaimed", err)
	}
	if err := r.port.Claim(2); err != nil {
		t.Fatal(err)
	}
	bad := []struct {
		name string
		call func() error
	}{
		{"OUT to an IN address", func() error { _, err := r.port.BulkOut(epIn, status, budget); return err }},
		{"IN from an OUT address", func() error { _, err := r.port.BulkIn(epOut, make([]byte, 64), budget); return err }},
		{"IN from the interrupt endpoint of the CCID interface", func() error { _, err := r.port.BulkIn(0x83, make([]byte, 64), budget); return err }},
		{"IN from a HID endpoint", func() error { _, err := r.port.BulkIn(0x81, make([]byte, 64), budget); return err }},
		{"IN from the other HID endpoint", func() error { _, err := r.port.BulkIn(0x84, make([]byte, 64), budget); return err }},
		{"OUT to an endpoint that is not there", func() error { _, err := r.port.BulkOut(0x05, status, budget); return err }},
		{"IN from an endpoint that is not there", func() error { _, err := r.port.BulkIn(0x8F, make([]byte, 64), budget); return err }},
	}
	for _, b := range bad {
		if err := b.call(); !errors.Is(err, usbccid.ErrBadEndpoint) {
			t.Errorf("%s: %v, want ErrBadEndpoint", b.name, err)
		}
	}
	if _, err := r.port.BulkOut(epOut, make([]byte, 64<<10+1), budget); !errors.Is(err, usbccid.ErrBadLength) {
		t.Errorf("BulkOut of 64 KiB + 1: %v, want ErrBadLength", err)
	}
	if _, err := r.port.BulkIn(epIn, nil, budget); !errors.Is(err, usbccid.ErrBadLength) {
		t.Errorf("BulkIn with no buffer: %v, want ErrBadLength", err)
	}
	if _, err := r.port.BulkIn(epIn, make([]byte, 64<<10+1), budget); !errors.Is(err, usbccid.ErrBadLength) {
		t.Errorf("BulkIn of 64 KiB + 1: %v, want ErrBadLength", err)
	}
	// 64 KiB exactly is allowed, and so is an empty write: an empty packet, which the reader ignores (R19).
	if n, err := r.port.BulkOut(epOut, msg(cmdSlotStatus, 1, 0, 0, 0, make([]byte, 64<<10-10)), budget); err != nil || n != 64<<10 {
		t.Errorf("BulkOut of 64 KiB: %d, %v", n, err)
	}
	if a := r.recv(t); a.typ != rspSlotStatus || a.errb != 0x01 || a.status != 0x41 {
		t.Errorf("a message of 64 KiB: type 0x%02X status 0x%02X error %d, want a failed SlotStatus, error 1 (dwLength)", a.typ, a.status, a.errb)
	}
	if n, err := r.port.BulkOut(epOut, nil, budget); err != nil || n != 0 {
		t.Errorf("an empty BulkOut: %d, %v", n, err)
	}
	if !r.pipeIsEmpty(t) {
		t.Error("an empty packet got an answer")
	}
	if got := len(r.dev.Log()); got == 0 {
		t.Error("the log is empty")
	}
}

func TestCallsAfterClose(t *testing.T) {
	r := claimed(t, nil, usbccidtest.Spec{})
	other, _ := r.dev.Open()
	if err := r.port.Close(); err != nil {
		t.Fatal(err)
	}
	if err := r.port.Close(); err != nil {
		t.Errorf("second Close: %v", err)
	}
	if err := r.port.Release(2); err != nil {
		t.Errorf("Release after Close: %v", err)
	}
	if _, err := r.port.Descriptors(); !errors.Is(err, usbccid.ErrClosed) {
		t.Errorf("Descriptors: %v, want ErrClosed", err)
	}
	if err := r.port.Claim(2); !errors.Is(err, usbccid.ErrClosed) {
		t.Errorf("Claim: %v, want ErrClosed", err)
	}
	if _, err := r.port.BulkOut(epOut, msg(cmdSlotStatus, 1, 0, 0, 0, nil), budget); !errors.Is(err, usbccid.ErrClosed) {
		t.Errorf("BulkOut: %v, want ErrClosed", err)
	}
	if _, err := r.port.BulkIn(epIn, make([]byte, 64), budget); !errors.Is(err, usbccid.ErrClosed) {
		t.Errorf("BulkIn: %v, want ErrClosed", err)
	}
	// Close released the claim.
	if err := other.Claim(2); err != nil {
		t.Errorf("another handle after the Close of the holder: %v", err)
	}
	// ErrClosed wins over a latched gone device.
	r2 := claimed(t, nil, usbccidtest.Spec{})
	r2.dev.FailNext(usbccidtest.DirIn, usbccid.ErrGone)
	if _, err := r2.port.BulkIn(epIn, make([]byte, 64), budget); !errors.Is(err, usbccid.ErrGone) {
		t.Fatalf("the injected failure: %v", err)
	}
	_ = r2.port.Close()
	if _, err := r2.port.BulkIn(epIn, make([]byte, 64), budget); !errors.Is(err, usbccid.ErrClosed) || errors.Is(err, usbccid.ErrGone) {
		t.Errorf("BulkIn after Close of a gone device: %v, want ErrClosed alone", err)
	}
	// The closed Reader, over the same port.
	rd, _ := reader(t, nil, usbccidtest.Spec{})
	if err := rd.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := rd.PowerOn(budget); !errors.Is(err, usbccid.ErrClosed) {
		t.Errorf("PowerOn after Close: %v, want ErrClosed", err)
	}
}

func TestZeroPortAndDeviceAreSafe(t *testing.T) {
	var p usbccidtest.Port
	if _, err := p.Descriptors(); !errors.Is(err, usbccid.ErrClosed) {
		t.Errorf("Descriptors: %v", err)
	}
	if err := p.Claim(2); !errors.Is(err, usbccid.ErrClosed) {
		t.Errorf("Claim: %v", err)
	}
	if _, err := p.BulkOut(epOut, nil, budget); !errors.Is(err, usbccid.ErrClosed) {
		t.Errorf("BulkOut: %v", err)
	}
	if _, err := p.BulkIn(epIn, make([]byte, 1), budget); !errors.Is(err, usbccid.ErrClosed) {
		t.Errorf("BulkIn: %v", err)
	}
	if err := p.Release(2); err != nil {
		t.Errorf("Release: %v", err)
	}
	if err := p.Close(); err != nil {
		t.Errorf("Close: %v", err)
	}
	var d usbccidtest.Device
	if _, err := d.Open(); !errors.Is(err, usbccid.ErrClosed) {
		t.Errorf("Open of a zero Device: %v", err)
	}
	var np *usbccidtest.Port
	if err := np.Close(); err != nil {
		t.Errorf("Close of a nil Port: %v", err)
	}
}

func TestDescriptorsAreACopy(t *testing.T) {
	r := newRig(t, nil, usbccidtest.Spec{})
	a, err := r.port.Descriptors()
	if err != nil {
		t.Fatal(err)
	}
	want := append([]byte(nil), a...)
	clear(a)
	b, _ := r.port.Descriptors()
	if !bytes.Equal(b, want) {
		t.Error("the descriptors of the device were changed through a returned slice")
	}
	if got := uint16(want[18+2]) | uint16(want[18+3])<<8; int(got) != len(want)-18 {
		t.Errorf("wTotalLength is %d, the configuration holds %d bytes", got, len(want)-18)
	}
	// The same handle's descriptors do not change between calls, and another handle's are the same bytes.
	p2, _ := r.dev.Open()
	if c, _ := p2.Descriptors(); !bytes.Equal(c, want) {
		t.Error("two handles see different descriptors")
	}
}

func TestTwoHandlesShareThePipeAndTheCard(t *testing.T) {
	card := newRecCard()
	r := claimed(t, card, usbccidtest.Spec{})
	r.send(t, msg(cmdPowerOn, 5, 0, 0, 0, nil))
	if err := r.port.Close(); err != nil {
		t.Fatal(err)
	}
	// The answer is a thing of the device, not of the handle that asked: a handle that comes later reads it, and finds the card on.
	p2, _ := r.dev.Open()
	if err := p2.Claim(2); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 64)
	n, err := p2.BulkIn(epIn, buf, budget)
	if err != nil {
		t.Fatal(err)
	}
	if a := parse(t, buf[:n]); a.typ != rspDataBlock || a.seq != 5 || !bytes.Equal(a.data, card.atr) {
		t.Errorf("the answer: type 0x%02X seq %d data % X", a.typ, a.seq, a.data)
	}
	if _, err := p2.BulkOut(epOut, msg(cmdXfrBlock, 6, 0, 0, 0, selectAPDU), budget); err != nil {
		t.Fatal(err)
	}
	if n, err := p2.BulkIn(epIn, buf, budget); err != nil || n != 12 {
		t.Errorf("the card is no longer on after a handle was closed: %d, %v", n, err)
	}
}

func TestRefusedMessagesAreAnsweredNotErrored(t *testing.T) {
	r := claimed(t, nil, usbccidtest.Spec{})
	tests := []struct {
		name       string
		m          []byte
		typ        byte
		status     byte
		errb, seq  byte
		afterPower bool
	}{
		{"an unknown type (SetParameters)", msg(0x61, 11, 0, 0, 0, nil), rspSlotStatus, 0x41, 0, 11, false},
		{"an unknown type (Escape) with data", msg(0x6B, 12, 0, 0, 0, []byte{1, 2, 3}), rspSlotStatus, 0x41, 0, 12, false},
		{"an unknown type that holds only its first bytes", []byte{0x6B, 0, 0}, rspSlotStatus, 0x41, 0, 0, false},
		{"a wrong slot for GetSlotStatus", msg(cmdSlotStatus, 13, 1, 0, 0, nil), rspSlotStatus, 0x41, 5, 13, false},
		{"a wrong slot for IccPowerOn", msg(cmdPowerOn, 14, 3, 0, 0, nil), rspDataBlock, 0x41, 5, 14, false},
		{"a wrong slot for XfrBlock", msg(cmdXfrBlock, 15, 1, 0, 0, selectAPDU), rspDataBlock, 0x41, 5, 15, false},
		{"a wrong slot for IccPowerOff", msg(cmdPowerOff, 16, 2, 0, 0, nil), rspSlotStatus, 0x41, 5, 16, false},
		{"a dwLength that says more than there is", func() []byte { m := msg(cmdSlotStatus, 17, 0, 0, 0, nil); m[1] = 5; return m }(), rspSlotStatus, 0x41, 1, 17, false},
		{"a dwLength that says less than there is", func() []byte { m := msg(cmdXfrBlock, 18, 0, 0, 0, selectAPDU); m[1] = 2; return m }(), rspDataBlock, 0x41, 1, 18, false},
		{"a message shorter than a header", []byte{cmdSlotStatus, 0, 0, 0, 0, 0, 19}, rspSlotStatus, 0x41, 1, 19, false},
		{"data with GetSlotStatus", msg(cmdSlotStatus, 20, 0, 0, 0, []byte{1}), rspSlotStatus, 0x41, 1, 20, false},
		{"data with IccPowerOn", msg(cmdPowerOn, 21, 0, 0, 0, []byte{1}), rspDataBlock, 0x41, 1, 21, false},
		{"data with IccPowerOff", msg(cmdPowerOff, 22, 0, 0, 0, []byte{1}), rspSlotStatus, 0x41, 1, 22, false},
		{"a bPowerSelect that is none", msg(cmdPowerOn, 23, 0, 9, 0, nil), rspDataBlock, 0x41, 7, 23, false},
		{"XfrBlock to a slot that is not powered", msg(cmdXfrBlock, 24, 0, 0, 0, selectAPDU), rspDataBlock, 0x41, 0xFE, 24, false},
		{"XfrBlock after the card is on, with a level that is none", msg(cmdXfrBlock, 25, 0, 0, 0x7777, selectAPDU), rspDataBlock, 0x40, 8, 25, true},
	}
	for _, tt := range tests {
		if tt.afterPower {
			r.powerOn(t)
		}
		if n, err := r.port.BulkOut(epOut, tt.m, budget); err != nil || n != len(tt.m) {
			t.Errorf("%s: BulkOut returned %d, %v: a refused message is answered, not errored", tt.name, n, err)
			continue
		}
		a := r.recv(t)
		if a.typ != tt.typ || a.status != tt.status || a.errb != tt.errb || a.seq != tt.seq || a.slot != 0 || len(a.data) != 0 {
			t.Errorf("%s: type 0x%02X status 0x%02X error 0x%02X seq %d slot %d, want type 0x%02X status 0x%02X error 0x%02X seq %d",
				tt.name, a.typ, a.status, a.errb, a.seq, a.slot, tt.typ, tt.status, tt.errb, tt.seq)
		}
	}
}

func TestSlotStatusAndPowerOffAnswers(t *testing.T) {
	card := newRecCard()
	r := claimed(t, card, usbccidtest.Spec{})
	if a := r.ask(t, msg(cmdSlotStatus, 30, 0, 0, 0, nil)); a.typ != rspSlotStatus || a.status != 0x01 || a.errb != 0 || a.seq != 30 || a.chain != 0 || len(a.data) != 0 {
		t.Errorf("GetSlotStatus before power: type 0x%02X status 0x%02X seq %d, want SlotStatus, present and inactive", a.typ, a.status, a.seq)
	}
	a := r.ask(t, msg(cmdPowerOn, 31, 0, 0, 0, nil))
	if a.typ != rspDataBlock || a.status != 0 || a.seq != 31 || a.chain != 0 || !bytes.Equal(a.data, card.atr) {
		t.Errorf("IccPowerOn: type 0x%02X status 0x%02X seq %d data % X", a.typ, a.status, a.seq, a.data)
	}
	if a := r.ask(t, msg(cmdSlotStatus, 32, 0, 0, 0, nil)); a.status != 0x00 {
		t.Errorf("GetSlotStatus after power: status 0x%02X, want present and active", a.status)
	}
	if a := r.ask(t, msg(cmdPowerOff, 33, 0, 0, 0, nil)); a.typ != rspSlotStatus || a.status != 0x01 || a.seq != 33 {
		t.Errorf("IccPowerOff: type 0x%02X status 0x%02X seq %d, want SlotStatus, present and inactive", a.typ, a.status, a.seq)
	}
	if a := r.ask(t, msg(cmdPowerOff, 34, 0, 0, 0, nil)); a.status != 0x01 {
		t.Errorf("a second IccPowerOff: status 0x%02X", a.status)
	}
	// IccPowerOn is a power cycle of the card, and IccPowerOff goes to the card every time.
	if got, want := card.calls, []string{"off", "on", "off", "off"}; !equalStrings(got, want) {
		t.Errorf("calls on the card %v, want %v", got, want)
	}
}

func TestLogRecordsEachBulkCall(t *testing.T) {
	r := claimed(t, nil, usbccidtest.Spec{})
	start := r.clock.Now()
	r.send(t, msg(cmdSlotStatus, 7, 0, 0, 0, nil))
	r.recv(t)
	if _, err := r.port.BulkIn(epIn, make([]byte, 64), 25*time.Millisecond); err == nil {
		t.Fatal("the pipe was not quiet")
	}
	if _, err := r.port.BulkOut(0x05, msg(cmdSlotStatus, 8, 0, 0, 0, nil), budget); err == nil {
		t.Fatal("a bad endpoint was taken")
	}
	got := r.dev.Log()
	want := []usbccidtest.Entry{
		{Dir: usbccidtest.DirOut, Type: cmdSlotStatus, Seq: 7, Length: 10, Timeout: budget, At: start},
		{Dir: usbccidtest.DirIn, Type: rspSlotStatus, Seq: 7, Length: 10, Timeout: budget, At: start},
		{Dir: usbccidtest.DirIn, Timeout: 25 * time.Millisecond, At: start.Add(25 * time.Millisecond), Failed: true},
		{Dir: usbccidtest.DirOut, Type: cmdSlotStatus, Seq: 8, Timeout: budget, At: start.Add(25 * time.Millisecond), Failed: true},
	}
	if len(got) != len(want) {
		t.Fatalf("%d entries %+v, want %d", len(got), got, len(want))
	}
	for i := range want {
		if got[i].Dir != want[i].Dir || got[i].Type != want[i].Type || got[i].Seq != want[i].Seq || got[i].Length != want[i].Length ||
			got[i].Timeout != want[i].Timeout || !got[i].At.Equal(want[i].At) || got[i].Failed != want[i].Failed {
			t.Errorf("entry %d is %+v, want %+v", i, got[i], want[i])
		}
	}
	// The log is a copy.
	got[0].Seq = 99
	if r.dev.Log()[0].Seq != 7 {
		t.Error("Log returned the device's own slice")
	}
	if usbccidtest.DirOut.String() != "out" || usbccidtest.DirIn.String() != "in" || usbccidtest.Dir(9).String() != "unknown" {
		t.Error("Dir.String")
	}
}
