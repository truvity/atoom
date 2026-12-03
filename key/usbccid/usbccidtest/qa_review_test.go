package usbccidtest_test

import (
	"errors"
	"fmt"
	"go/build"
	"os"
	"path"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/truvity/atoom/key/usbccid"
	"github.com/truvity/atoom/key/usbccid/ccid"
	"github.com/truvity/atoom/key/usbccid/usbccidtest"
)

// What the review round decided, held from the reader's side and at the edges of each decision. The tests of fixes_test.go hold the
// decisions at the Port; these hold them through the real reader, across two handles, and at the boundaries.

// A cost is never negative: the clock a reader sees does not go back, whatever the setting, and the last setting is the one that counts.
func TestQaNegativeOutCostIsZeroThroughTheReader(t *testing.T) {
	for _, cost := range []time.Duration{-time.Hour, -1, 0, 1} {
		card := &qaCard{atr: qaAtr(), resp: []byte{0x90, 0x00}, wait: 7 * time.Millisecond}
		rig := qaOpen(t, qaStart, card, usbccidtest.Spec{}, ccid.Options{})
		if _, err := rig.rd.PowerOn(budget); err != nil {
			t.Fatal(err)
		}
		rig.dev.OutCost(cost)
		t0 := rig.clock.Now()
		if _, err := rig.rd.Transmit([]byte{0, 0xCA, 0, 0}, budget); err != nil {
			t.Fatalf("cost %v: %v", cost, err)
		}
		if got, want := rig.clock.Now().Sub(t0), 7*time.Millisecond+max(cost, 0); got != want {
			t.Errorf("a cost of %v: the exchange took %v on the clock, want %v", cost, got, want)
		}
		for _, e := range rig.dev.Log() {
			if e.At.Before(qaStart) {
				t.Errorf("an entry of the log is dated before the start: %+v", e)
			}
		}
	}
	// Positive, then negative: zero, and a clock that only moves forward from the reads.
	dev, port, clock := qaClaimed(t, nil, usbccidtest.Spec{})
	dev.OutCost(3 * time.Second)
	dev.OutCost(-3 * time.Second)
	t0 := clock.Now()
	_, _ = port.BulkOut(epOut, qaMsg(0x65, 1, 0, 0, nil), budget)
	if !clock.Now().Equal(t0) {
		t.Errorf("a negative setting after a positive one moved the clock by %v", clock.Now().Sub(t0))
	}
}

// R27: a response that does not fit one message at short level is refused with XFR_OVERRUN after the card's wait. The reader sees the
// card's time on the clock, and a budget that ends before the card does is a timeout, as for any answer of that card.
func TestQaOverrunComesAfterTheCardsWaitThroughTheReader(t *testing.T) {
	const wait = 3 * time.Second
	card := &qaCard{atr: qaAtr(), resp: make([]byte, 400), wait: wait}
	spec := usbccidtest.Spec{ShortAPDU: true}
	t.Run("a budget that holds the wait", func(t *testing.T) {
		rig := qaOpen(t, qaStart, card, spec, ccid.Options{})
		if _, err := rig.rd.PowerOn(budget); err != nil {
			t.Fatal(err)
		}
		t0 := rig.clock.Now()
		_, err := rig.rd.Transmit([]byte{0, 0xCA, 0, 0}, 5*time.Second)
		var ce *ccid.CommandError
		if !errors.As(err, &ce) || ce.Code != 0xFC || !errors.Is(err, ccid.ErrReaderFault) || errors.Is(err, ccid.ErrSessionLost) {
			t.Fatalf("Transmit: %v, want a CommandError with XFR_OVERRUN that keeps the session", err)
		}
		if got := rig.clock.Now().Sub(t0); got != wait {
			t.Errorf("the refusal came after %v, want the card's %v", got, wait)
		}
	})
	t.Run("a budget that ends first", func(t *testing.T) {
		rig := qaOpen(t, qaStart, card, spec, ccid.Options{})
		if _, err := rig.rd.PowerOn(budget); err != nil {
			t.Fatal(err)
		}
		t0 := rig.clock.Now()
		_, err := rig.rd.Transmit([]byte{0, 0xCA, 0, 0}, 2*time.Second)
		if !qaHas(err, ccid.ErrSessionLost, ccid.ErrBudgetExhausted, usbccid.ErrTimeout) {
			t.Fatalf("Transmit: %v, want the budget ended while the card was busy", err)
		}
		if got := rig.clock.Now().Sub(t0); got != 2*time.Second {
			t.Errorf("the clock moved by %v, want the budget", got)
		}
	})
}

// "A device that goes wins over a stall", with two handles: the scripted failure is the device's and goes to whoever calls next, a stalled
// handle takes it as gone, and a handle that does not call is not touched.
func TestQaGoneOverAStallWithTwoHandles(t *testing.T) {
	stall := fmt.Errorf("stall: %w: %w", usbccid.ErrStalled, syscall.EPIPE)
	gone := fmt.Errorf("unplugged: %w: %w", usbccid.ErrGone, syscall.ENODEV)
	dev, a, clock := qaClaimed(t, nil, usbccidtest.Spec{})
	b, _ := dev.Open()
	dev.FailNext(usbccidtest.DirIn, stall)
	if _, err := a.BulkIn(epIn, make([]byte, 8), budget); !qaHas(err, usbccid.ErrStalled) {
		t.Fatal(err)
	}
	dev.FailNext(usbccidtest.DirOut, gone)
	t0, logN := clock.Now(), len(dev.Log())
	// The stalled handle takes it, as gone: the cause is the device's, the stall is not reported, and nothing moves.
	_, err := a.BulkOut(epOut, qaMsg(0x65, 1, 0, 0, nil), budget)
	if !qaHas(err, usbccid.ErrGone, syscall.ENODEV) || !qaHasNone(err, usbccid.ErrStalled, syscall.EPIPE) {
		t.Fatalf("the stalled handle: %v, want ErrGone and ENODEV alone", err)
	}
	if !clock.Now().Equal(t0) || len(dev.Log()) != logN+1 || !dev.Log()[logN].Failed {
		t.Errorf("the failed write moved the clock or is not in the log as failed")
	}
	// The failure is used up: the second handle is not gone. Once A lets go, B claims and works.
	if _, err := b.Descriptors(); err != nil {
		t.Errorf("the other handle: %v", err)
	}
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	if err := b.Claim(2); err != nil {
		t.Fatalf("the other handle after the first was closed: %v", err)
	}
	if n, err := b.BulkOut(epOut, qaMsg(0x65, 2, 0, 0, nil), budget); err != nil || n != 10 {
		t.Errorf("the other handle: %d, %v", n, err)
	}
	// And the other way: the healthy handle calls first and takes the failure; the stalled one stays stalled until it is asked.
	dev2, a2, _ := qaClaimed(t, nil, usbccidtest.Spec{})
	b2, _ := dev2.Open()
	dev2.FailNext(usbccidtest.DirIn, stall)
	_, _ = a2.BulkIn(epIn, make([]byte, 8), budget)
	_ = a2.Release(2)
	if err := b2.Claim(2); err != nil {
		t.Fatal(err)
	}
	dev2.FailNext(usbccidtest.DirOut, gone)
	if _, err := b2.BulkOut(epOut, qaMsg(0x65, 1, 0, 0, nil), budget); !qaHas(err, usbccid.ErrGone) {
		t.Errorf("the healthy handle: %v", err)
	}
	if _, err := a2.BulkOut(epOut, qaMsg(0x65, 2, 0, 0, nil), budget); !qaHas(err, usbccid.ErrStalled) || !qaHasNone(err, usbccid.ErrGone) {
		t.Errorf("the stalled handle, the failure used up by the other: %v, want the stall", err)
	}
}

// The failure that a stalled handle takes is the one of its own direction: a failure that is scripted for the other direction stays where
// it is, for the call that it was scripted for.
func TestQaGoneOverAStallTakesOnlyItsOwnDirection(t *testing.T) {
	stall := fmt.Errorf("stall: %w", usbccid.ErrStalled)
	gone := fmt.Errorf("unplugged: %w", usbccid.ErrGone)
	boom := errors.New("boom")
	dev, a, _ := qaClaimed(t, nil, usbccidtest.Spec{})
	b, _ := dev.Open()
	dev.FailNext(usbccidtest.DirIn, stall)
	_, _ = a.BulkIn(epIn, make([]byte, 8), budget)
	_ = a.Release(2)
	if err := b.Claim(2); err != nil {
		t.Fatal(err)
	}
	dev.FailNext(usbccidtest.DirIn, boom)
	dev.FailNext(usbccidtest.DirOut, gone)
	if _, err := a.BulkOut(epOut, qaMsg(0x65, 1, 0, 0, nil), budget); !qaHas(err, usbccid.ErrGone) || errors.Is(err, boom) {
		t.Errorf("the stalled handle's write: %v, want ErrGone", err)
	}
	if _, err := b.BulkIn(epIn, make([]byte, 8), budget); !errors.Is(err, boom) {
		t.Errorf("the read of the other handle: %v, want the failure that was scripted for reads", err)
	}
}

// MinMessageLength: the panic for every value below it, the device at exactly it and one above, and the refusal of an answer to reset
// that does not fit, at the edge.
func TestQaMinMessageLengthAndTheAnswerToResetThatDoesNotFit(t *testing.T) {
	for n := uint32(1); n < usbccidtest.MinMessageLength; n++ {
		func() {
			defer func() {
				if p := recover(); p == nil {
					t.Errorf("MaxMessageLength %d: no panic", n)
				}
			}()
			usbccidtest.NewDevice(nil, nil, usbccidtest.Spec{MaxMessageLength: n})
		}()
	}
	for _, mml := range []uint32{usbccidtest.MinMessageLength, usbccidtest.MinMessageLength + 1, 100} {
		room := int(mml) - 10
		for _, atrLen := range []int{2, 33, room - 1, room, room + 1, room + 40} {
			if atrLen < 2 {
				continue
			}
			atr := make([]byte, atrLen)
			atr[0] = 0x3B
			card := &qaCard{atr: atr}
			_, port, _ := qaClaimed(t, card, usbccidtest.Spec{MaxMessageLength: mml})
			_, _ = port.BulkOut(epOut, qaMsg(0x62, 1, 0, 0, nil), budget)
			a := qaRead(t, port)
			_, _ = port.BulkOut(epOut, qaMsg(0x65, 2, 0, 0, nil), budget)
			st := qaRead(t, port)
			if atrLen <= room {
				if a[7] != 0 || len(a) != 10+atrLen || st[7] != 0 {
					t.Errorf("mml %d, answer to reset of %d: status 0x%02X, %d bytes, slot 0x%02X: want it whole and the slot active", mml, atrLen, a[7], len(a), st[7])
				}
				continue
			}
			if a[7] != 0x41 || a[8] != 0xFC || len(a) != 10 || st[7] != 0x01 {
				t.Errorf("mml %d, answer to reset of %d: status 0x%02X error 0x%02X, %d bytes, slot 0x%02X: want XFR_OVERRUN and a slot that stays inactive", mml, atrLen, a[7], a[8], len(a), st[7])
			}
			// the slot is not powered, so a command is refused as to a slot with no card on
			_, _ = port.BulkOut(epOut, qaMsg(0x6F, 3, 0, 0, []byte{0, 0xCA, 0, 0}), budget)
			if x := qaRead(t, port); x[8] != 0xFE {
				t.Errorf("mml %d: a command after the refusal: error 0x%02X, want ICC_MUTE", mml, x[8])
			}
		}
	}
	// The reader's own refusal below 271 stays the reader's, and a device at the default length takes a long answer to reset whole.
	clock := usbccidtest.NewDefaultClock()
	small := usbccidtest.NewDevice(clock, nil, usbccidtest.Spec{MaxMessageLength: usbccidtest.MinMessageLength})
	p, _ := small.Open()
	if _, err := ccid.Open(p, ccid.Options{Clock: clock}); !errors.Is(err, ccid.ErrBadClass) {
		t.Errorf("ccid.Open on a device of %d: %v, want ErrBadClass", usbccidtest.MinMessageLength, err)
	}
	long := &qaCard{atr: append([]byte{0x3B}, make([]byte, 300)...)}
	rig := qaOpen(t, qaStart, long, usbccidtest.Spec{}, ccid.Options{})
	_, err := rig.rd.PowerOn(budget)
	var ce *ccid.CommandError
	if !errors.As(err, &ce) || ce.Code != 0xFC || !errors.Is(err, ccid.ErrReaderFault) {
		t.Errorf("an answer to reset of 301 bytes at the default length, through the reader: %v, want XFR_OVERRUN", err)
	}
}

// F1: the file-name rule refuses every name that go/build reads as a system or an architecture, and each name of the package passes.
func TestQaFileNamesAreLowerCaseLettersOnly(t *testing.T) {
	names := []string{"aix", "android", "darwin", "dragonfly", "freebsd", "hurd", "illumos", "ios", "js", "linux", "nacl", "netbsd", "openbsd", "plan9", "solaris", "wasip1", "windows", "zos",
		"386", "amd64", "amd64p32", "arm", "armbe", "arm64", "arm64be", "loong64", "mips", "mipsle", "mips64", "mips64le", "mips64p32", "mips64p32le", "ppc", "ppc64",
		"ppc64le", "riscv", "riscv64", "s390", "s390x", "sparc", "sparc64", "wasm", "unix", "x", "test"}
	dir := t.TempDir()
	for _, n := range names {
		file := "x_" + n + ".go"
		if got := scanSource(file, []byte(qaHead), allowList); len(got) == 0 {
			t.Errorf("%s is taken", file)
		}
		// the proof that go/build leaves out what the rule refuses, for the names it knows
		if err := os.WriteFile(path.Join(dir, file), []byte(qaHead), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, file := range qaSourceFiles(t) {
		if got := scanSource(file, []byte(qaHead), allowList); len(got) != 0 {
			t.Errorf("the name %s is refused: %v", file, got)
		}
	}
	for _, bad := range []string{"Card.go", "card2.go", "card.go.orig", "card.go~", ".go", "x-y.go", "x_.go", "ünï.go", "card.GO", "a.b.go", "x_test.go.go"} {
		if got := scanSource(bad, []byte(qaHead), allowList); len(got) == 0 {
			t.Errorf("the name %q is taken", bad)
		}
	}
	// go/build leaves some of the refused files out of the build on linux/amd64, which is why a rule that lists names was not enough.
	ctx := build.Default
	ctx.GOOS, ctx.GOARCH = "linux", "amd64"
	for _, n := range []string{"zos", "riscv", "s390", "sparc64", "hurd"} {
		if ok, _ := ctx.MatchFile(dir, "x_"+n+".go"); ok {
			t.Errorf("go/build takes x_%s.go on linux/amd64: the proof of the rule is gone", n)
		}
	}
}

// F2 and F3: the write rule and the selector rule, on the forms of the qa pass, and what they must leave alone.
func TestQaScannerRefusesWritesAndTheZoneSelectors(t *testing.T) {
	refused := map[string]string{
		"a sentinel of the module":   qaHead + "import \"github.com/truvity/atoom/key/usbccid\"\nfunc f() { usbccid.ErrBusy = nil }\n",
		"the location UTC":           qaHead + "import \"time\"\nfunc f() { time.UTC = nil }\n",
		"what the location holds":    qaHead + "import \"time\"\nfunc f() { *time.UTC = *time.UTC }\n",
		"the address of a sentinel":  qaHead + "import \"github.com/truvity/atoom/key/usbccid\"\nvar p = &usbccid.ErrTimeout\n",
		"a swap":                     qaHead + "import \"github.com/truvity/atoom/key/usbccid\"\nfunc f() { usbccid.ErrBusy, usbccid.ErrGone = usbccid.ErrGone, usbccid.ErrBusy }\n",
		"a declaration with a write": qaHead + "import \"time\"\nfunc f() { var x int; x, time.UTC = 1, nil; _ = x }\n",
		"Local, a call":              qaHead + "import \"time\"\nfunc f() int { return time.Date(1, 1, 1, 0, 0, 0, 0, time.UTC).Local().Hour() }\n",
		"Local, a method value":      qaHead + "import \"time\"\nvar t time.Time\nvar _ = t.Local\n",
		"Local, a method expression": qaHead + "import \"time\"\nvar _ = time.Time.Local\n",
		"Local, an embedded field":   qaHead + "import \"time\"\ntype X struct{ time.Time }\nfunc f(x X) { _ = x.Local() }\n",
		"In, a type alias":           qaHead + "import \"time\"\ntype T = time.Time\nfunc f(x T) { _ = x.In(nil) }\n",
		"Zone in a closure":          qaHead + "import \"time\"\nfunc f(t time.Time) { func() { _, _ = t.Zone() }() }\n",
		"ZoneBounds in a generic":    qaHead + "import \"time\"\nfunc f[T interface{ ZoneBounds() (time.Time, time.Time) }](t T) { _, _ = t.ZoneBounds() }\n",
		"Location through a field":   qaHead + "import \"time\"\ntype X struct{ t time.Time }\nfunc f(x X) { _ = x.t.Location() }\n",
	}
	for name, src := range refused {
		if got := scanSource("a.go", []byte(src), allowList); len(got) == 0 {
			t.Errorf("%s: the scanner takes it", name)
		}
	}
	// A read, a comparison, a map key and a local of the type are not refused.
	for name, src := range map[string]string{
		"a read":              qaHead + "import \"github.com/truvity/atoom/key/usbccid\"\nvar e = usbccid.ErrBusy\n",
		"a comparison":        qaHead + "import \"github.com/truvity/atoom/key/usbccid\"\nfunc f(err error) bool { return err == usbccid.ErrBusy }\n",
		"a map key":           qaHead + "import \"time\"\nvar m = map[time.Duration]int{time.Millisecond: 1}\nfunc f() { m[time.Millisecond]++ }\n",
		"a local of the type": qaHead + "import \"time\"\nfunc f() time.Time { var t time.Time; t = t.Add(time.Millisecond); return t }\n",
	} {
		if got := scanSource("a.go", []byte(src), allowList); len(got) != 0 {
			t.Errorf("%s: refused: %v", name, got)
		}
	}
	// A method that is only DECLARED with such a name is no selector.
	if got := scanSource("a.go", []byte(qaHead+"type T struct{}\nfunc (T) Local() {}\n"), allowList); len(got) != 0 {
		t.Errorf("a method that is only declared: %v", got)
	}
}

// F4, RULED (not fixed): the scanner's own comment says it is syntactic. A path built in pieces passes the string check, and what keeps it
// from being used is the import list: the same source with any import that could open a file is refused by it.
func TestQaPathInPiecesPassesTheStringCheckAndTheImportListHoldsTheLine(t *testing.T) {
	pieces := map[string]struct{ imports, body string }{
		"constants": {"", "const a = \"/de\"\nconst b = \"v\"\nvar p = a + b\n"},
		"Sprintf":   {"\t\"fmt\"\n", "var p = fmt.Sprintf(\"%s%s\", \"/de\", \"v\")\n"},
		"bytes":     {"", "var p = string([]byte{'/', 'd', 'e', 'v'})\n"},
		"relative":  {"", "var p = \"dev/bus/usb\"\n"},
	}
	for name, c := range pieces {
		source := func(extraImport, use string) string {
			src := qaHead + "import (\n" + c.imports
			if extraImport != "" {
				src += fmt.Sprintf("\t%q\n", extraImport)
			}
			src += ")\n\n" + c.body
			if use != "" {
				src += "\nfunc f() { _ = " + use + " }\n"
			}
			return src
		}
		if got := scanSource("a.go", []byte(source("", "")), allowList); len(got) != 0 {
			t.Errorf("%s: the string check was widened (good, and this test is to be updated): %v", name, got)
		}
		// each way to open that path, with its import
		for _, open := range []struct{ imp, use string }{
			{"os", "os.Open(p)"},
			{"os", "os.ReadFile(p)"},
			{"syscall", "syscall.Open(p, 0, 0)"},
			{"io/ioutil", "ioutil.ReadFile(p)"},
			{"io/fs", "fs.ReadFile(nil, p)"},
			{"golang.org/x/sys/unix", "unix.Open(p, 0, 0)"},
			{"net", "net.Dial(\"unix\", p)"},
			{"os/exec", "exec.Command(p)"},
		} {
			got := scanSource("a.go", []byte(source(open.imp, open.use)), allowList)
			if len(got) == 0 || !strings.Contains(strings.Join(got, "\n"), "is not on the allow-list") {
				t.Errorf("%s with %s: %v, want the import list to refuse it", name, open.use, got)
			}
		}
	}
}

// R1, the exact end of the budget, as decided (#82; the package comment of ccid, "Calls and the budget"): the budget is the time by which
// every transfer must have started with time left. An answer that the Port delivers exactly at the deadline is heard by the reader when
// its message is one read, and ends the session when the message needs a second read (a header in two packets of 8, or a message longer
// than a packet), because the reader makes no transfer with nothing left, though the rest is in the pipe. One nanosecond earlier it is
// heard in both cases.
func TestQaReaderAtTheExactEndOfTheBudget(t *testing.T) {
	const b = 5 * time.Second
	for _, tt := range []struct {
		name  string
		mps   int
		resp  int
		heard bool
	}{
		{"one packet of 64", 64, 2, true},
		{"a header in two packets of 8", 8, 2, false},
		{"a message longer than a packet", 16, 40, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			for _, early := range []bool{true, false} {
				wait := b
				if early {
					wait = b - 1
				}
				card := &qaCard{atr: qaAtr(), resp: append(make([]byte, tt.resp-2), 0x90, 0x00), wait: wait}
				rig := qaOpen(t, qaStart, card, usbccidtest.Spec{PacketSize: qaU16(tt.mps)}, ccid.Options{})
				if _, err := rig.rd.PowerOn(b); err != nil {
					t.Fatal(err)
				}
				t0 := rig.clock.Now()
				_, err := rig.rd.Transmit([]byte{0, 0xCA, 0, 0}, b)
				if got := err == nil; got != (early || tt.heard) {
					t.Errorf("wait %v: heard %v (%v), want %v", wait, got, err, early || tt.heard)
				}
				if err != nil && (!qaHas(err, ccid.ErrSessionLost, ccid.ErrBudgetExhausted) || !qaHasNone(err, usbccid.ErrTimeout)) {
					t.Errorf("wait %v: %v, want the budget ended by the reader, with no timeout of the port", wait, err)
				}
				if got := rig.clock.Now().Sub(t0); got != wait {
					t.Errorf("wait %v: the clock moved by %v", wait, got)
				}
			}
		})
	}
}

// R2, a declared message length above 64 KiB, as decided (#83): Open refuses the device (ErrBadClass, naming MaxMessageLength), closes
// the Port and makes no bulk call, because such a device may send a message as long as it declared, which one transfer cannot read. A
// device that declares exactly 64 KiB is opened and a response that fills one message of that size is read.
func TestQaReaderAndADeclaredMessageLengthAbove64KiB(t *testing.T) {
	for _, declared := range []uint32{65537, 70000} {
		t.Run(fmt.Sprint(declared), func(t *testing.T) {
			dev := usbccidtest.NewDevice(usbccidtest.NewClock(qaStart), &qaCard{atr: qaAtr()}, usbccidtest.Spec{MaxMessageLength: declared})
			raw, err := dev.Open()
			if err != nil {
				t.Fatal(err)
			}
			rd, err := ccid.Open(raw, ccid.Options{Clock: usbccidtest.NewClock(qaStart)})
			if rd != nil || !errors.Is(err, ccid.ErrBadClass) || !strings.Contains(err.Error(), "MaxMessageLength") || !strings.Contains(err.Error(), fmt.Sprint(declared)) {
				t.Fatalf("ccid.Open: %v, want ErrBadClass that names MaxMessageLength and %d", err, declared)
			}
			if n := len(dev.Log()); n != 0 {
				t.Errorf("Open made %d bulk calls", n)
			}
			if got := dev.ClaimAttempts(); got != 0 {
				t.Errorf("Open tried to claim %d times", got)
			}
		})
	}
	t.Run("65536", func(t *testing.T) {
		// one message of 64 KiB: the header and 65526 data bytes, of which the last two are the status word
		card := &qaCard{atr: qaAtr(), resp: append(qaBytes(1, ccid.MaxMessageLength-10-2), 0x90, 0)}
		rig := qaOpen(t, qaStart, card, usbccidtest.Spec{MaxMessageLength: ccid.MaxMessageLength}, ccid.Options{})
		if info := rig.rd.Info(); info.MaxMessageLength != ccid.MaxMessageLength {
			t.Errorf("the reader holds %d, want %d", info.MaxMessageLength, ccid.MaxMessageLength)
		}
		if _, err := rig.rd.PowerOn(budget); err != nil {
			t.Fatal(err)
		}
		if resp, err := rig.rd.Transmit([]byte{0, 0xCA, 0, 0}, budget); err != nil || len(resp) != ccid.MaxMessageLength-10 {
			t.Errorf("a response of %d bytes: %d, %v", ccid.MaxMessageLength-10, len(resp), err)
		}
	})
}

// The zone rule of the scanner: besides Local, In, Location, Zone and ZoneBounds, the methods of an allowed time.Time that parse an offset
// (UnmarshalText, UnmarshalJSON, UnmarshalBinary and GobDecode) look it up in the Local location, which loads the zone of the machine from
// TZ and the disk, so a source that calls one of them is refused.
func TestQaScannerRefusesTheUnmarshalMethodsOfTime(t *testing.T) {
	for _, m := range []string{"UnmarshalText", "UnmarshalJSON", "UnmarshalBinary", "GobDecode"} {
		src := qaHead + "import \"time\"\n\nfunc f() error { var t time.Time; return t." + m + "(nil) }\n"
		if got := scanSource("a.go", []byte(src), allowList); len(got) == 0 {
			t.Errorf("the scanner takes time.Time.%s, which looks an offset up in the local zone", m)
		}
	}
}
