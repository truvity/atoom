package usbccidtest_test

import (
	"errors"
	"fmt"
	"math/rand/v2"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/truvity/atoom/key/usbccid"
	"github.com/truvity/atoom/key/usbccid/usbccidtest"
)

// qaTranscript runs a seeded sequence of raw Port calls on a new device whose clock starts at start, and returns everything that came
// back as text, with every time as an offset from the start, so that two runs can be compared.
func qaTranscript(t *testing.T, seed uint64, start time.Time, steps int) string {
	t.Helper()
	s := qaSeqSpec{seed: seed, mps: 16, mml: 300, cost: 2 * time.Millisecond}
	card := &qaMCard{}
	clock := usbccidtest.NewClock(start)
	dev := usbccidtest.NewDevice(clock, card, usbccidtest.Spec{PacketSize: qaU16(s.mps), MaxMessageLength: qaU32(s.mml)})
	dev.OutCost(s.cost)
	port, err := dev.Open()
	if err != nil {
		t.Fatal(err)
	}
	if err := port.Claim(2); err != nil {
		t.Fatal(err)
	}
	r := &qaRun{t: t, spec: s, g: rand.New(rand.NewPCG(seed, 0xA70031))} //nolint:gosec // a generator with a fixed seed is the point
	var out strings.Builder
	for i := range steps {
		if r.g.IntN(5) < 2 {
			d := r.qaMessage()
			n, err := port.BulkOut(0x02, d, qaBudgetOut)
			fmt.Fprintf(&out, "%d out %d %v @%v\n", i, n, err, clock.Now().Sub(start))
			continue
		}
		size, to := r.readSize(), r.qaTimeout()
		buf := make([]byte, size)
		n, err := port.BulkIn(0x82, buf, to)
		fmt.Fprintf(&out, "%d in %d %v %x @%v\n", i, n, err, buf[:n], clock.Now().Sub(start))
	}
	for _, e := range dev.Log() {
		fmt.Fprintf(&out, "%v %02x %02x %d %v @%v %v\n", e.Dir, e.Type, e.Seq, e.Length, e.Timeout, e.At.Sub(start), e.Failed)
	}
	fmt.Fprintf(&out, "%v %d", card.calls, dev.ClaimAttempts())
	return out.String()
}

// D: two devices with the same inputs give the same bytes, errors, log and clock readings, and the start of the clock changes nothing
// but the instants themselves.
func TestQaTwoDevicesWithTheSameInputsAgree(t *testing.T) {
	steps := 3000
	if qaShort() {
		steps = 600
	}
	for seed := uint64(1); seed <= 5; seed++ {
		a := qaTranscript(t, seed, qaStart, steps)
		b := qaTranscript(t, seed, qaStart, steps)
		c := qaTranscript(t, seed, qaStart2, steps)
		if a != b {
			t.Errorf("seed %d: two runs from the same start differ", seed)
		}
		if a != c {
			t.Errorf("seed %d: the run depends on the start of the clock", seed)
		}
		if len(a) < 1000 || !strings.Contains(a, "ETIMEDOUT") && !strings.Contains(a, "timed out") {
			t.Errorf("seed %d: the transcript (%d bytes) shows no timeout: the sequence is too tame to prove anything", seed, len(a))
		}
	}
	if qaTranscript(t, 1, qaStart, 300) == qaTranscript(t, 2, qaStart, 300) {
		t.Error("two seeds give one transcript: the generator is not in use")
	}
}

// D: two handles of one device share the claim, the pipe, the card, the log and the count of claims; each has its own closed state and latches.
func TestQaTwoHandlesShareTheDeviceAndOnlyTheDevice(t *testing.T) {
	card := &qaCard{atr: qaAtr(), resp: []byte{0x90, 0x00}}
	clock := usbccidtest.NewClock(qaStart)
	dev := usbccidtest.NewDevice(clock, card, usbccidtest.Spec{})
	a, _ := dev.Open()
	b, _ := dev.Open()
	if err := a.Claim(2); err != nil {
		t.Fatal(err)
	}
	// B cannot claim, so B cannot use the pipe: not claimed, though A's claim is on the same endpoints.
	if _, err := b.BulkOut(epOut, qaMsg(0x65, 1, 0, 0, nil), budget); !errors.Is(err, usbccid.ErrNotClaimed) {
		t.Errorf("a handle that holds nothing: %v, want ErrNotClaimed", err)
	}
	// A writes, gives the interface back; B claims and reads A's answer, and the card is the same card.
	_, _ = a.BulkOut(epOut, qaMsg(0x62, 1, 0, 0, nil), budget)
	_, _ = a.BulkOut(epOut, qaMsg(0x6F, 2, 0, 0, []byte{0, 0xCA, 0, 0}), budget)
	_ = a.Release(2)
	if err := b.Claim(2); err != nil {
		t.Fatal(err)
	}
	m1, m2 := qaRead(t, b), qaRead(t, b)
	if m1[0] != 0x80 || m1[6] != 1 || m2[0] != 0x80 || m2[6] != 2 || len(m2) != 12 {
		t.Errorf("B read % X and % X: the answers A asked for, in order", m1, m2)
	}
	if card.on != 1 || len(card.apdus) != 1 {
		t.Errorf("the card saw %d power-ons and %d commands", card.on, len(card.apdus))
	}
	// The log is one list of the calls of both handles, in order, and shows each call once.
	l := dev.Log()
	var kinds []string
	for _, e := range l {
		kinds = append(kinds, fmt.Sprintf("%v%t", e.Dir, e.Failed))
	}
	if got, want := strings.Join(kinds, " "), "outtrue outfalse outfalse infalse infalse"; got != want {
		t.Errorf("log %q, want %q", got, want)
	}
	// The count of claims is the device's, not a handle's: A, B (busy) and B again (taken).
	if err := a.Claim(2); !errors.Is(err, usbccid.ErrBusy) {
		t.Errorf("A's claim while B holds: %v", err)
	}
	if got := dev.ClaimAttempts(); got != 3 {
		t.Errorf("ClaimAttempts %d, want 3 (A taken, B taken, A busy)", got)
	}
	// B's stall is B's: A, once it holds the interface, is not stalled. The scripted failure is the device's: whoever calls next takes it.
	dev.FailNext(usbccidtest.DirIn, fmt.Errorf("stall: %w", usbccid.ErrStalled))
	if _, err := b.BulkIn(epIn, make([]byte, 64), budget); !errors.Is(err, usbccid.ErrStalled) {
		t.Fatalf("B: %v", err)
	}
	if _, err := b.BulkOut(epOut, qaMsg(0x65, 3, 0, 0, nil), budget); !errors.Is(err, usbccid.ErrStalled) {
		t.Errorf("B after its stall: %v", err)
	}
	_ = b.Close()
	if err := a.Claim(2); err != nil {
		t.Fatal(err)
	}
	if n, err := a.BulkOut(epOut, qaMsg(0x65, 4, 0, 0, nil), budget); err != nil || n != 10 {
		t.Errorf("A after B's stall and Close: %d, %v", n, err)
	}
	// A scripted failure goes to the handle that calls first, whichever handle the test meant.
	dev.FailNext(usbccidtest.DirOut, fmt.Errorf("gone: %w", usbccid.ErrGone))
	if _, err := a.BulkOut(epOut, qaMsg(0x65, 5, 0, 0, nil), budget); !errors.Is(err, usbccid.ErrGone) {
		t.Errorf("A took the failure: %v", err)
	}
	c, _ := dev.Open()
	if _, err := c.Descriptors(); err != nil {
		t.Errorf("a new handle of a device that A saw go: %v", err)
	}
	// A is gone, but it has not been closed, and its claim is the device's until it is: the claim is a thing of the open handle.
	if err := c.Claim(2); !errors.Is(err, usbccid.ErrBusy) {
		t.Errorf("a new handle claims what a gone handle that is not closed holds: %v", err)
	}
	_ = a.Close()
	if err := c.Claim(2); err != nil {
		t.Errorf("after the Close of the gone handle: %v", err)
	}
}

// D, under -race: calls from several goroutines on one device and one handle, on the handle's Port and on the Device, do not race and
// lose nothing. A Port's doc asks for one goroutine at a time; the simulator is safe for more, which the doc of Device and Port says.
func TestQaSeveralGoroutinesDoNotRaceAndLoseNothing(t *testing.T) {
	const writers, perWriter = 4, 120
	card := &qaCard{atr: qaAtr(), resp: []byte{0x90, 0x00}}
	clock := usbccidtest.NewClock(qaStart)
	dev := usbccidtest.NewDevice(clock, card, usbccidtest.Spec{})
	port, _ := dev.Open()
	if err := port.Claim(2); err != nil {
		t.Fatal(err)
	}
	var read atomic.Int64
	var wg, rd sync.WaitGroup
	done := make(chan struct{})
	for w := range writers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range perWriter {
				if n, err := port.BulkOut(epOut, qaMsg(0x65, qaByte(w), 0, 0, nil), budget); err != nil || n != 10 {
					t.Errorf("BulkOut: %d, %v", n, err)
					return
				}
			}
		}()
	}
	for range 3 {
		rd.Add(1)
		go func() {
			defer rd.Done()
			for i := 0; i < 100000 && read.Load() < writers*perWriter; i++ { // bounded: a device that loses answers fails the test, it does not hang it
				n, err := port.BulkIn(epIn, make([]byte, 64), time.Millisecond)
				switch {
				case err == nil && n == 10:
					read.Add(1)
				case errors.Is(err, usbccid.ErrTimeout):
				default:
					t.Errorf("BulkIn: %d, %v", n, err)
					return
				}
			}
		}()
	}
	// Others: the device and the clock, the handle's other methods, a second handle that contends for the claim, and printing.
	var others sync.WaitGroup
	for range 3 {
		others.Add(1)
		go func() {
			defer others.Done()
			p2, _ := dev.Open()
			for {
				select {
				case <-done:
					return
				default:
				}
				_ = dev.Log()
				_ = dev.ClaimAttempts()
				_, _ = port.Descriptors()
				if err := p2.Claim(2); err != nil && !errors.Is(err, usbccid.ErrBusy) {
					t.Errorf("Claim: %v", err)
				}
				_ = fmt.Sprintf("%v %+v %v", dev, port, p2)
				_ = clock.Now()
				dev.HoldInterface()
				dev.ReleaseInterface()
				dev.OutCost(0)
			}
		}()
	}
	wg.Wait()
	rd.Wait()
	close(done)
	others.Wait()
	if got := read.Load(); got != writers*perWriter {
		t.Errorf("%d answers were read, want %d", got, writers*perWriter)
	}
	// Every write is one log entry and one answer; every read that returned is an entry too, and nothing was counted twice.
	outs, ins := 0, 0
	for _, e := range dev.Log() {
		switch {
		case e.Dir == usbccidtest.DirOut && !e.Failed:
			outs++
		case e.Dir == usbccidtest.DirIn && !e.Failed:
			ins++
		}
	}
	if outs != writers*perWriter || ins != writers*perWriter {
		t.Errorf("the log shows %d writes and %d reads that succeeded, want %d of each", outs, ins, writers*perWriter)
	}
	if got := dev.ClaimAttempts(); got < 1 {
		t.Errorf("ClaimAttempts %d", got)
	}
	// Close from several goroutines: safe twice, and once.
	var cw sync.WaitGroup
	for range 4 {
		cw.Add(1)
		go func() {
			defer cw.Done()
			if err := port.Close(); err != nil {
				t.Errorf("Close: %v", err)
			}
		}()
	}
	cw.Wait()
	if _, err := port.BulkIn(epIn, make([]byte, 8), time.Second); !errors.Is(err, usbccid.ErrClosed) {
		t.Errorf("after Close: %v", err)
	}
}

// The doc of Clock: safe from several goroutines, and the simulator's own moves are the only moves: with a reader on the clock and the
// device, the reading never goes back.
func TestQaClockNeverGoesBackWhileTheDeviceRuns(t *testing.T) {
	clock := usbccidtest.NewClock(qaStart)
	dev := usbccidtest.NewDevice(clock, nil, usbccidtest.Spec{})
	port, _ := dev.Open()
	_ = port.Claim(2)
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		last := qaStart
		for {
			select {
			case <-stop:
				return
			default:
			}
			now := clock.Now()
			if now.Before(last) {
				t.Errorf("the clock went back from %v to %v", last, now)
				return
			}
			last = now
		}
	}()
	for i := range 2000 {
		_, _ = port.BulkOut(epOut, qaMsg(0x65, byte(i), 0, 0, nil), budget)
		_, _ = port.BulkIn(epIn, make([]byte, 64), time.Duration(i%7)*time.Millisecond)
		_, _ = port.BulkIn(epIn, make([]byte, 64), time.Duration(i%5)*time.Millisecond)
	}
	close(stop)
	wg.Wait()
}
