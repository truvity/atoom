package usbccidtest_test

import (
	"bytes"
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/truvity/atoom/key/usbccid"
	"github.com/truvity/atoom/key/usbccid/ccid"
	"github.com/truvity/atoom/key/usbccid/usbccidtest"
)

// E: the secret surface. APDUs that carry marker bytes (as a PIN would be carried) go through every path of the package, and everything
// the package gives out other than the bytes of a bulk read is searched for them: the log, the text of every error and of what it
// wraps, and what every print of a Device, a Port, an Entry, a Spec and of the things that hold them shows.
//
// The search is its own (qaSpell), not the one of print_test.go, and a test of its own proves that it sees each spelling.

// The secrets: a PIN as text, and bytes that are no text. Each is 16 bytes, so that every window of four is a needle.
var (
	qaPIN    = []byte("PIN=7-zetaQX-!kp")
	qaBin    = qaBytes(555, 16)
	qaAnswer = []byte("RESP=5-omegaYz-!")
	qaBin2   = qaBytes(556, 16)
)

// qaSpell returns the ways a window of bytes can be written in a text by package fmt or by hand, with no brackets, so that the spelling
// of a window is found inside the spelling of the whole.
func qaSpell(w []byte) []string {
	var out []string
	add := func(s string) {
		if s != "" && !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	trim := func(s string) string { return strings.Trim(s, "[]{}") }
	join := func(sep, format string) string {
		parts := make([]string, len(w))
		for i, b := range w {
			parts[i] = fmt.Sprintf(format, b)
		}
		return strings.Join(parts, sep)
	}
	add(string(w))
	for _, v := range []string{"%x", "%X", "% x", "% X", "%v", "%d", "%o", "%b", "%c", "%U", "%s", "%08b", "%#x", "%+d", "%03d", "%03o"} {
		add(trim(fmt.Sprintf(v, w)))
		add(trim(fmt.Sprintf(v, w[:len(w):len(w)])))
	}
	for _, v := range []string{"%q", "%+q", "%#q", "%x", "%X", "% x", "%#x", "%s"} {
		add(strings.Trim(fmt.Sprintf(v, string(w)), "\"`"))
	}
	add(strings.Trim(fmt.Sprintf("%#v", w), "[]byte{}"))
	add(strings.TrimPrefix(strings.Trim(fmt.Sprintf("%#v", w), "}"), "[]byte{"))
	for _, sep := range []string{" ", ",", ", ", ":", "-", "", "\\x"} {
		for _, f := range []string{"%02x", "%02X", "0x%02x", "0x%02X", "%d", "%o", "\\x%02x", "%08b", "U+%04X"} {
			add(join(sep, f))
		}
	}
	add(fmt.Sprintf("%x", string(w)))
	// the same bytes in reverse, in the usual spellings: a byte order that a number would give
	r := slices.Clone(w)
	slices.Reverse(r)
	add(fmt.Sprintf("%x", r))
	add(fmt.Sprintf("% x", r))
	return out
}

// qaMaybeANumber says that a needle is made only of the characters of a printed number (decimal, hexadecimal, octal or binary, with the
// prefix letters), and is short: such a needle can be inside the address of a function or a pointer by chance (a Device and a Port hold
// func values, and a bad verb or %d prints their addresses as numbers). A long run of them is a specific one and cannot be chance.
func qaMaybeANumber(n string) bool {
	return len(n) < 16 && strings.Trim(n, "0123456789abcdefABCDEFxXoO") == ""
}

// qaNeedles are the spellings of the windows of four and of eight bytes of every secret, that do not overlap, but those that a number
// could hold by chance. The hexadecimal and the decimal spellings of a secret that are made of digits only are found by the windows of
// eight bytes (16 characters and more); the ones with spaces, commas, a prefix per byte or letters outside a to f, by those of four.
var qaNeedles = func() []string {
	var out []string
	for _, s := range [][]byte{qaPIN, qaBin, qaAnswer, qaBin2} {
		for _, size := range []int{4, 8} {
			for i := 0; i+size <= len(s); i += size { // windows that do not overlap: a leak of fifteen bytes in a row holds one of each size
				for _, n := range qaSpell(s[i : i+size]) {
					if len(n) >= 4 && !qaMaybeANumber(n) && !slices.Contains(out, n) {
						out = append(out, n)
					}
				}
			}
		}
	}
	return out
}()

// The markers hold no run of four or more characters that are all decimal digits or all hexadecimal digits, as bytes read as text: such a
// run could be found in a number that is printed by chance, and the search would call it a leak.
func TestQaMarkersHoldNoRunThatANumberCouldHold(t *testing.T) {
	for _, s := range [][]byte{qaPIN, qaBin, qaAnswer, qaBin2} {
		run := 0
		for _, c := range s {
			if strings.IndexByte("0123456789abcdefABCDEF", c) >= 0 {
				run++
			} else {
				run = 0
			}
			if run >= 4 {
				t.Errorf("the marker %q holds a run of four characters of a number", s)
				break
			}
		}
	}
}

// Numbers that a print may show by chance (the address of a func or a pointer, a count, a size), in decimal, hexadecimal, octal and
// binary, with flags and widths, are no finding.
func TestQaSearchIsNotFooledByNumbers(t *testing.T) {
	g := rand.New(rand.NewPCG(31, 41)) //nolint:gosec // a generator with a fixed seed is the point
	formats := []string{"%d", "%x", "%X", "%o", "%b", "%#x", "%#X", "%#o", "%#b", "%O", "%08x", "%20d", "%-20d", "%+d", "% d", "%020b", "%v", "%p", "%#v", "%U", "%c", "%e", "%g"}
	vals := []uint64{0, 1, 0xc000000000, 0x7fffffffffff, ^uint64(0)}
	count := 1000
	if qaShort() {
		count = 150
	}
	for range count {
		switch g.IntN(3) {
		case 0:
			vals = append(vals, 0xc000000000+g.Uint64N(1<<32)) // the heap of a Go program
		case 1:
			vals = append(vals, 0x400000+g.Uint64N(1<<24)) // the code
		default:
			vals = append(vals, g.Uint64())
		}
	}
	for _, v := range vals {
		for _, f := range formats {
			for _, text := range []string{fmt.Sprintf(f, v), fmt.Sprintf(f, uintptr(v)), fmt.Sprintf(f, int64(v)), "func(0x" + fmt.Sprintf("%x", v) + ") {" + fmt.Sprintf(f, v) + "}"} { //nolint:gosec // a bit pattern
				if n, ok := qaSees(text); ok {
					t.Fatalf("the search sees %q in %q: a number is no payload", n, text)
				}
			}
		}
	}
	// and the real addresses of a Device and a Port, in every number format
	dev := usbccidtest.NewDevice(nil, nil, usbccidtest.Spec{})
	p, _ := dev.Open()
	for name, arg := range qaHolders(dev, p) {
		for _, f := range []string{"%d", "%x", "%o", "%b", "%v", "%+v", "%#v", "%p", "%s", "%08d", "%-30x"} {
			if n, ok := qaSees(fmt.Sprintf(f, arg)); ok {
				t.Errorf("%s with %s: the search sees %q", name, f, n)
			}
		}
	}
}

// qaSees returns the first needle that the text holds.
func qaSees(text string) (string, bool) {
	for _, n := range qaNeedles {
		if strings.Contains(text, n) {
			return n, true
		}
	}
	return "", false
}

// A search that cannot see a spelling proves nothing. Each spelling of the whole of each secret, put inside a longer text, must be seen.
func TestQaSecretSearchSeesEverySpelling(t *testing.T) {
	spellings := map[string]func(s []byte) string{
		"raw":            func(s []byte) string { return string(s) },
		"%x":             func(s []byte) string { return fmt.Sprintf("%x", s) },
		"%X":             func(s []byte) string { return fmt.Sprintf("%X", s) },
		"% x":            func(s []byte) string { return fmt.Sprintf("% x", s) },
		"% X":            func(s []byte) string { return fmt.Sprintf("% X", s) },
		"%#x":            func(s []byte) string { return fmt.Sprintf("%#x", s) },
		"%v":             func(s []byte) string { return fmt.Sprintf("%v", s) },
		"%d":             func(s []byte) string { return fmt.Sprintf("%d", s) },
		"%o":             func(s []byte) string { return fmt.Sprintf("%o", s) },
		"%b":             func(s []byte) string { return fmt.Sprintf("%b", s) },
		"%c":             func(s []byte) string { return fmt.Sprintf("%c", s) },
		"%U":             func(s []byte) string { return fmt.Sprintf("%U", s) },
		"%s":             func(s []byte) string { return string(s) },
		"%q":             func(s []byte) string { return fmt.Sprintf("%q", s) },
		"%+q":            func(s []byte) string { return fmt.Sprintf("%+q", string(s)) },
		"%#q":            func(s []byte) string { return fmt.Sprintf("%#q", string(s)) },
		"%#v":            func(s []byte) string { return fmt.Sprintf("%#v", s) },
		"%+v of a field": func(s []byte) string { return fmt.Sprintf("%+v", struct{ Data []byte }{s}) },
		"%v of a struct": func(s []byte) string { return fmt.Sprintf("%v", struct{ A, B []byte }{s, nil}) },
		"%x of a string": func(s []byte) string { return fmt.Sprintf("%x", string(s)) },
		"0x list":        func(s []byte) string { return fmt.Sprintf("%#v", [16]byte(s)) },
		"colon hex":      func(s []byte) string { return strings.ReplaceAll(fmt.Sprintf("% x", s), " ", ":") },
		"\\x escapes":    func(s []byte) string { return fmt.Sprintf("%+q", string(s)) },
		"in an error":    func(s []byte) string { return fmt.Errorf("x: %w", fmt.Errorf("%x", s)).Error() },
		"in an any":      func(s []byte) string { var a any = s; return fmt.Sprint(a) },
		"in a map":       func(s []byte) string { return fmt.Sprint(map[string][]byte{"k": s}) },
		"in a slice":     func(s []byte) string { return fmt.Sprintf("%v", [][]byte{s, s}) },
		"in an array":    func(s []byte) string { return fmt.Sprintf("%v", [1][16]byte{[16]byte(s)}) },
		"reversed hex":   func(s []byte) string { r := slices.Clone(s); slices.Reverse(r); return fmt.Sprintf("%x", r) },
	}
	for name, f := range spellings {
		for _, s := range [][]byte{qaPIN, qaBin, qaAnswer, qaBin2} {
			text := "prefix 0123 " + f(s) + " suffix xyz"
			if _, ok := qaSees(text); !ok {
				t.Errorf("the search is blind to the spelling %q of % X: %.80q", name, s, text)
			}
		}
	}
	// What it must not see: the texts that the package prints in place of a payload.
	for _, text := range []string{"usbccidtest.Device{}", "usbccidtest.Port{}", "{Dir:out Type:111 Seq:1 Length:14 Timeout:10s At:2030-01-01 00:00:00 +0000 UTC Failed:false}",
		"usbccid: the transfer timed out", "ccid: session lost", "0xc000012345 0x1 0x2 0x3 0x4"} {
		if n, ok := qaSees(text); ok {
			t.Errorf("the search sees %q in %q, which holds no payload", n, text)
		}
	}
	if len(qaNeedles) < 300 {
		t.Errorf("only %d needles", len(qaNeedles))
	}
}

// qaOutputs collects what the package gives out, other than bytes that a bulk read returned.
type qaOutputs struct {
	t     *testing.T
	texts []string
	where []string
	errs  int
	seen  map[string]bool
}

func (o *qaOutputs) add(where, text string) {
	if o.seen == nil {
		o.seen = map[string]bool{}
	}
	if o.seen[text] {
		return
	}
	o.seen[text] = true
	o.texts = append(o.texts, text)
	o.where = append(o.where, where)
}

// err adds the error and everything it wraps, under every way of printing an error.
func (o *qaOutputs) err(where string, err error) {
	if err == nil {
		return
	}
	o.errs++
	var walk func(e error)
	walk = func(e error) {
		for _, v := range []string{"%v", "%+v", "%#v", "%q", "%s", "%x", "%d", "%T", "%w"} {
			o.add(where+" "+v, fmt.Sprintf(v, e)) // built at run time: go vet judges no verb
		}
		o.add(where+" Error()", e.Error())
		var ce *ccid.CommandError
		if errors.As(e, &ce) {
			o.add(where+" CommandError", fmt.Sprintf("%+v %#v", *ce, ce))
		}
		switch u := e.(type) { //nolint:errorlint // this walks the whole tree of what an error wraps
		case interface{ Unwrap() error }:
			if w := u.Unwrap(); w != nil {
				walk(w)
			}
		case interface{ Unwrap() []error }:
			for _, w := range u.Unwrap() {
				walk(w)
			}
		}
	}
	walk(err)
}

// log adds the log of a device: whole, and entry by entry, in every verb.
func (o *qaOutputs) log(where string, dev *usbccidtest.Device) {
	l := dev.Log()
	for _, v := range []string{"%v", "%+v", "%#v", "%s", "%d", "%x", "%X", "%q", "%o", "%b", "% x"} {
		o.add(where+" log "+v, fmt.Sprintf(v, l))
		for _, e := range l {
			o.add(where+" entry "+v, fmt.Sprintf(v, e))
		}
	}
}

// qaHolders makes the things that hold a Device, a Port, an Entry or a Spec, in every way the package says a print must survive.
func qaHolders(dev *usbccidtest.Device, port *usbccidtest.Port) map[string]any {
	type exported struct {
		D usbccidtest.Device
		P *usbccidtest.Port
		E []usbccidtest.Entry
		S usbccidtest.Spec
	}
	type hidden struct {
		d usbccidtest.Device
		p *usbccidtest.Port
		e usbccidtest.Entry
		s usbccidtest.Spec
	}
	ch := make(chan *usbccidtest.Device, 1)
	ch <- dev
	entries := dev.Log()
	var e0 usbccidtest.Entry
	if len(entries) > 0 {
		e0 = entries[0]
	}
	return map[string]any{
		"Device":          dev,
		"Device by value": *dev,
		"Port":            port,
		"Port by value":   *port,
		"Entry":           e0,
		"Entry pointer":   &e0,
		"entries":         entries,
		"Spec":            usbccidtest.Spec{PacketSize: 64, ShortAPDU: true},
		"exported":        exported{*dev, port, entries, usbccidtest.Spec{}},
		"exported ptr":    &exported{*dev, port, entries, usbccidtest.Spec{}},
		"hidden":          hidden{*dev, port, e0, usbccidtest.Spec{}},
		"hidden ptr":      &hidden{*dev, port, e0, usbccidtest.Spec{}},
		"any":             []any{dev, port, e0},
		"slice":           []*usbccidtest.Device{dev, dev},
		"array":           [2]*usbccidtest.Port{port, port},
		"map value":       map[string]*usbccidtest.Port{"p": port},
		"map of values":   map[int]usbccidtest.Device{1: *dev},
		"channel":         ch,
		"channel slice":   []chan *usbccidtest.Device{ch},
		"func":            func() *usbccidtest.Device { return dev },
		"func in struct":  struct{ F func() *usbccidtest.Port }{func() *usbccidtest.Port { return port }},
		"pointer to ptr":  &dev,
		"nested":          map[string][]any{"x": {exported{*dev, port, entries, usbccidtest.Spec{}}, &hidden{*dev, port, e0, usbccidtest.Spec{}}}},
	}
}

// prints adds every print of the holders: every verb letter, each flag, a width, and the bad-verb paths.
func (o *qaOutputs) prints(dev *usbccidtest.Device, port *usbccidtest.Port) {
	verbs := "vVsdqxXobcUeEfFgGtTpwWaAhHiIjJkKlLmMnNrRuyYzZ"
	flags := []string{"", "+", "#", "-", " ", "8.3"}
	for name, arg := range qaHolders(dev, port) {
		for _, v := range verbs {
			for _, fl := range flags {
				f := "%" + fl + string(v)
				o.add(name+" "+f, fmt.Sprintf(f, arg))
			}
		}
		o.add(name+" Sprint", fmt.Sprint("a", arg, 1, arg))
		o.add(name+" Sprintln", fmt.Sprintln(arg, arg))
		o.add(name+" no verb", fmt.Sprintf(formatOf("no verb"), arg))
		o.add(name+" too few", fmt.Sprintf(formatOf("%s %d %v"), arg))
		o.add(name+" %!", fmt.Sprintf(formatOf("%!"), arg))
		o.add(name+" Errorf %w", fmt.Errorf(string([]byte{'%', 'w'}), arg).Error())
		o.add(name+" Errorf %w %w", fmt.Errorf(string([]byte{'%', 'w', ' ', '%', 'w'}), arg, arg).Error())
		o.add(name+" Errorf %v", fmt.Errorf("wrapped: %v", arg).Error())
		if e, ok := arg.(error); ok { // none is
			o.err(name, e)
		}
	}
}

// every path that a marker APDU can take through the package
func qaWalkThePaths(t *testing.T) (*qaOutputs, *usbccidtest.Device, *usbccidtest.Port) {
	t.Helper()
	o := &qaOutputs{t: t}
	cmd := func(n int) []byte { // an APDU whose data carries the secret over and over
		data := bytes.Repeat(append(slices.Clone(qaPIN), qaBin...), n/32+1)[:n]
		return append([]byte{0x00, 0x20, 0x00, 0x80, qaByte(min(n, 255))}, data...)
	}
	secretResp := func(n int) []byte {
		return append(bytes.Repeat(append(slices.Clone(qaAnswer), qaBin2...), n/32+1)[:n], 0x90, 0x00)
	}
	var last *usbccidtest.Device
	var lastPort *usbccidtest.Port
	run := func(name string, spec usbccidtest.Spec, card *qaCard, f func(r *qaRig)) {
		t.Helper()
		if card == nil {
			card = &qaCard{atr: qaAtr(), resp: secretResp(40)}
		}
		r := qaOpen(t, qaStart, card, spec, ccid.Options{})
		if _, err := r.rd.PowerOn(time.Second); err != nil {
			t.Fatalf("%s: PowerOn: %v", name, err)
		}
		f(r)
		o.log(name, r.dev)
		last, lastPort = r.dev, nil
		if p, err := r.dev.Open(); err == nil {
			lastPort = p
		}
	}
	tx := func(name string, r *qaRig, c []byte, to time.Duration) {
		_, err := r.rd.Transmit(c, to)
		o.err(name, err)
		if err != nil {
			// a lost session says the same to every later call
			_, err = r.rd.Transmit(c, to)
			o.err(name+" again", err)
		}
	}
	// whole
	run("whole", usbccidtest.Spec{}, nil, func(r *qaRig) { tx("whole", r, cmd(60), 5*time.Second) })
	// chained, in both directions, at every packet size that the reader takes
	for _, mps := range []uint16{8, 64, 512} {
		card := &qaCard{atr: qaAtr(), resp: secretResp(700)}
		run(fmt.Sprintf("chained %d", mps), usbccidtest.Spec{PacketSize: mps}, card, func(r *qaRig) { tx("chained", r, cmd(900), 5*time.Second) })
	}
	// refused: by the reader, by the simulator (wrong slot, too long, an unknown type, overrun at short level, a chain that breaks)
	run("refused", usbccidtest.Spec{ShortAPDU: true}, &qaCard{atr: qaAtr(), resp: secretResp(400)}, func(r *qaRig) {
		tx("too long", r, cmd(300), time.Second) // above the short level
		tx("overrun", r, cmd(40), time.Second)   // the response does not fit one message
	})
	run("raw refusals", usbccidtest.Spec{}, nil, func(r *qaRig) {
		_ = r.rd.Close()
		dev := r.dev
		p, _ := dev.Open()
		_ = p.Claim(2)
		for _, m := range [][]byte{
			msg(0x6F, 1, 3, 0, 0, cmd(40)),                                              // a wrong slot with the secret
			msg(0x6B, 2, 0, 0, 0, cmd(40)),                                              // an unknown type
			msg(0x6F, 3, 0, 0, 0x55, cmd(40)),                                           // a level that is none
			msg(0x6F, 4, 0, 0, 0, bytes.Repeat(cmd(40), 8)),                             // more than a message
			append(msg(0x6F, 5, 0, 0, 0, cmd(40))[:30], 1),                              // a length that lies
			msg(0x6F, 6, 0, 0, 3, cmd(40)),                                              // a middle block with no chain
			msg(0x62, 7, 0, 0, 0, cmd(40)),                                              // data to a power-on
			append([]byte{0x6F, 9}, cmd(20)...),                                         // a message that is shorter than its header
			append(msg(0x6F, 8, 0, 0, 0, nil), cmd(30)...),                              // a header and a tail
			append(msg(0x62, 10, 0, 7, 0, nil), qaPIN...),                               // a bad power select with data after it
			append(msg(0x6F, 11, 0, 0, 1, cmd(40)), qaBin...),                           // a begin with a tail
			msg(0x6F, 12, 0, 0, 0x10, cmd(40)),                                          // a continue with data
			append(msg(0x63, 13, 0, 0, 0, nil), qaAnswer...),                            // a power-off with a tail
			append(msg(0x65, 14, 0, 0, 0, nil)[:9], qaBin2...),                          // a cut one
			append([]byte{0x65, 0, 0, 0, 0, 0, 15}, qaPIN...),                           // a header without its end, and data
			append(msg(0x6F, 16, 0, 0, 0, cmd(60)), qaPIN...),                           // too many bytes
			msg(0x6F, 17, 0, 0, 0, cmd(60)),                                             // not powered (the reader closed; the card is on, never mind)
			append(msg(0x6F, 18, 0, 0, 1, cmd(60)), msg(0x6F, 19, 0, 0, 2, cmd(60))...), // two messages in one write
		} {
			_, err := p.BulkOut(epOut, m, time.Second)
			o.err("raw", err)
			buf := make([]byte, 4096)
			_, err = p.BulkIn(epIn, buf, 5*time.Millisecond)
			o.err("raw read", err)
		}
		// a chain whose command grows past the limit
		pp, _ := dev.Open()
		_ = p.Close()
		_ = pp.Claim(2)
		_, _ = pp.BulkOut(epOut, msg(0x62, 1, 0, 0, 0, nil), time.Second)
		_, _ = pp.BulkIn(epIn, make([]byte, 4096), time.Second)
		chunk := cmd(255)
		for i := 0; i < 260; i++ {
			lv := uint16(3)
			if i == 0 {
				lv = 1
			}
			_, err := pp.BulkOut(epOut, msg(0x6F, byte(i), 0, 0, lv, bytes.Repeat(chunk, 1)), time.Second)
			o.err("chain", err)
			_, err = pp.BulkIn(epIn, make([]byte, 4096), 5*time.Millisecond)
			o.err("chain read", err)
		}
	})
	// late: stale answers with the secret in the pipe, a few and too many
	for _, stale := range []int{1, 3, 5} {
		run(fmt.Sprintf("late %d", stale), usbccidtest.Spec{}, nil, func(r *qaRig) {
			for i := range stale {
				r.dev.InjectLate(byte(i), secretResp(30))
			}
			tx("late", r, cmd(40), time.Second)
		})
	}
	// after a stall, and after the device is gone
	for _, kind := range []error{usbccid.ErrStalled, usbccid.ErrGone} {
		run("after "+kind.Error(), usbccidtest.Spec{}, nil, func(r *qaRig) {
			r.dev.FailNext(usbccidtest.DirIn, fmt.Errorf("scripted: %w", kind))
			tx("fail", r, cmd(40), time.Second)
			_, err := r.port.Descriptors()
			o.err("descriptors", err)
			o.err("claim", r.port.Claim(2))
			o.err("release", r.port.Release(2))
		})
	}
	// a read that timed out part-way: the answer of whole packets with the secret, then a late one
	run("timed out part-way", usbccidtest.Spec{NoZLP: true}, &qaCard{atr: qaAtr(), resp: secretResp(40), wait: 3 * time.Second}, func(r *qaRig) {
		tx("part-way", r, cmd(40), time.Second)
	})
	run("timed out part-way, raw", usbccidtest.Spec{NoZLP: true}, nil, func(r *qaRig) {
		_ = r.rd.Close()
		p, _ := r.dev.Open()
		_ = p.Claim(2)
		r.dev.InjectLate(1, secretResp(54)) // exactly one packet of 64 bytes
		_, err := p.BulkIn(epIn, make([]byte, 4096), 20*time.Millisecond)
		o.err("timed out", err)
		r.dev.InjectLate(2, secretResp(54))
		_, err = p.BulkIn(epIn, make([]byte, 30), 20*time.Millisecond)
		o.err("overflow", err)
		_, err = p.BulkIn(epIn, make([]byte, 4096), 20*time.Millisecond)
		o.err("after", err)
	})
	// an overflow of a read that is too small, in the reader's own terms: the Port is asked for a buffer that does not hold the packet
	run("overflow", usbccidtest.Spec{}, nil, func(r *qaRig) {
		_ = r.rd.Close()
		p, _ := r.dev.Open()
		_ = p.Claim(2)
		_, _ = p.BulkOut(epOut, msg(0x6F, 1, 0, 0, 0, cmd(40)), time.Second)
		_, err := p.BulkIn(epIn, make([]byte, 20), time.Second)
		o.err("overflow", err)
	})
	// the response of the card that is too long for the reader, and one with no status word
	run("too long", usbccidtest.Spec{}, &qaCard{atr: qaAtr(), resp: bytes.Repeat(secretResp(30), 2200)}, func(r *qaRig) { tx("too long", r, cmd(40), 5*time.Second) })
	run("no status", usbccidtest.Spec{}, &qaCard{atr: qaAtr(), resp: qaAnswer[:1]}, func(r *qaRig) { tx("short", r, cmd(40), time.Second) })
	if last == nil || lastPort == nil {
		t.Fatal("no device")
	}
	return o, last, lastPort
}

func TestQaNothingThePackageGivesOutShowsAPayload(t *testing.T) {
	o, dev, port := qaWalkThePaths(t)
	// the prints of the holders, on a device that holds secrets in every place it keeps bytes
	card := &qaCard{atr: qaAtr(), resp: append(slices.Clone(qaAnswer), qaBin2...)}
	r := qaOpen(t, qaStart, card, usbccidtest.Spec{}, ccid.Options{})
	_, _ = r.rd.PowerOn(time.Second)
	_, _ = r.rd.Transmit(append([]byte{0, 0x20, 0, 0x80, 32}, append(slices.Clone(qaPIN), qaBin...)...), time.Second)
	r.dev.InjectLate(9, qaAnswer)
	r.dev.FailNext(usbccidtest.DirOut, fmt.Errorf("scripted"))
	_ = r.rd.Close()
	p2, _ := r.dev.Open()
	o.prints(r.dev, p2)
	o.prints(dev, port)
	if o.errs < 15 {
		t.Errorf("only %d errors were collected: the paths do not fail where they should", o.errs)
	}
	if len(o.texts) < 1500 {
		t.Errorf("only %d texts were searched", len(o.texts))
	}
	for i, text := range o.texts {
		if n, ok := qaSees(text); ok {
			t.Fatalf("%s shows a payload as %q: %.300q", o.where[i], n, text)
		}
	}
	// What is printed is a fixed text, whatever the verb, and the error values that the package wraps are the documented ones.
	for _, v := range []string{"%v", "%+v", "%#v", "%s", "%d", "%x", "%q", "%T"} {
		if got := fmt.Sprintf(v, r.dev); !strings.Contains(got, "usbccidtest.Device") && v != "%T" {
			t.Errorf("a Device prints %q with %s", got, v)
		}
	}
	_ = errors.Is
}
