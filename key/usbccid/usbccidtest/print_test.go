package usbccidtest_test

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/truvity/atoom/key/usbccid/usbccidtest"
)

// secret is a made-up PIN in a command, and the answer to it: the bytes that nothing printed may show. They are words, with no run of
// digits and no run of hex digits: a printed func value is an address, and %d, %x or %p of it is a number that could hold such a run by
// chance (a "leak" of exactly this kind failed a test of a sibling package). Every window of four bytes of them holds a letter above f,
// so no needle made from one can be part of a number; TestNeedlesCannotBePartOfANumber holds that.
var (
	secretCmd  = []byte("mighty-sturgeon-wrangler")
	secretResp = []byte("silky-tigers-hunt-zigzag")
)

// loaded returns a device and two handles that hold the secret in every place the simulator keeps bytes: the card has seen the
// command, the IN pipe holds the answer, and a stale answer is queued.
func loaded(t *testing.T) (*usbccidtest.Device, *usbccidtest.Port, *usbccidtest.Port) {
	t.Helper()
	card := newRecCard()
	card.answer = func([]byte) ([]byte, time.Duration) { return secretResp, 0 }
	r := claimed(t, card, usbccidtest.Spec{})
	r.powerOn(t)
	r.send(t, msg(cmdXfrBlock, 9, 0, 0, 0, secretCmd))
	r.dev.InjectLate(0x31, secretResp)
	r.dev.FailNext(usbccidtest.DirIn, fmt.Errorf("boom: %q", "no payload here"))
	p2, err := r.dev.Open()
	if err != nil {
		t.Fatal(err)
	}
	return r.dev, r.port, p2
}

// formatOf returns its argument: a format that go vet and staticcheck cannot see through, to test what a bad format prints.
func formatOf(s string) string { return s }

type exported struct {
	D usbccidtest.Device
	P *usbccidtest.Port
	Q usbccidtest.Port
	E []usbccidtest.Entry
}

type unexported struct {
	d usbccidtest.Device
	p *usbccidtest.Port
	q usbccidtest.Port
}

func TestNoPrintOfADeviceOrAPortShowsAPayload(t *testing.T) {
	dev, port, port2 := loaded(t)
	// Values by copy: a copy of a Device or a Port is another name of the same thing, which the doc says.
	devValue, portValue := *dev, *port
	args := map[string]any{
		"device by pointer":   dev,
		"device by value":     devValue,
		"port by pointer":     port,
		"port by value":       portValue,
		"second port":         port2,
		"exported fields":     exported{D: *dev, P: port, Q: *port2, E: dev.Log()},
		"exported pointer":    &exported{D: *dev, P: port, Q: *port2},
		"unexported fields":   unexported{d: *dev, p: port, q: *port2},
		"unexported pointer":  &unexported{d: *dev, p: port, q: *port2},
		"in a slice":          []any{dev, port, devValue, portValue},
		"slice of pointers":   []*usbccidtest.Port{port, port2},
		"slice of values":     []usbccidtest.Port{portValue},
		"array of devices":    [2]usbccidtest.Device{devValue, devValue},
		"map value":           map[string]*usbccidtest.Device{"d": dev},
		"map of values":       map[string]usbccidtest.Port{"p": portValue},
		"map key":             map[any]int{port: 1},
		"pointer to pointer":  &port,
		"any holding a value": portValue,
		"the log":             dev.Log(),
		"an entry":            dev.Log()[0],
	}
	// Every verb letter, with and without every flag, a width and a precision. The formats are built at run time, so go vet does not
	// judge them: the point is what a bad verb prints, too.
	verbs := "vVsdqxXobcUeEfFgGtTpwWaAhHiIjJkKlLmMnNrRuyYzZ"
	flags := []string{"", "+", "-", "#", " ", "0", "+#", "-+", "# ", "8", "-8", ".2", "8.2", "+8.3", "#08"}
	check := func(what, text string) {
		t.Helper()
		for _, secret := range [][]byte{secretCmd, secretResp} {
			if form, found := leaks(text, secret); found {
				t.Errorf("%s shows the payload as %q: %.300q", what, form, text)
				return
			}
		}
	}
	for name, arg := range args {
		for _, v := range verbs {
			for _, fl := range flags {
				format := "%" + fl + string(v)
				check(name+" "+format, fmt.Sprintf(format, arg))
			}
		}
		check(name+" Sprint", fmt.Sprint(arg))
		check(name+" Sprintln", fmt.Sprintln(arg, arg))
		check(name+" Sprint with a string next to it", fmt.Sprint("x", arg, 3))
		wrap := string([]byte{'%', 'w'}) // built at run time: go vet would refuse a %w of a value that is no error
		check(name+" Errorf %w", fmt.Errorf(wrap, arg).Error())
		check(name+" Errorf %v", fmt.Errorf("wrapped: %v", arg).Error())
		check(name+" Errorf %s %w", fmt.Errorf(string([]byte{'%', 's', ' ', '%', 'w'}), arg, arg).Error())
		check(name+" Errorf two %w", fmt.Errorf(string([]byte{'%', 'w', ' ', '%', 'w'}), arg, arg).Error())
		check(name+" a text with no verb and an argument", fmt.Sprintf(formatOf("no verb here"), arg))
		check(name+" too few arguments", fmt.Sprintf(formatOf("%s %s %s"), arg))
	}
	// What is printed is a fixed text with no payload, and says what it is.
	for name, text := range map[string]string{"Device": fmt.Sprintf("%v", dev), "Port": fmt.Sprintf("%v", port)} {
		if !strings.HasPrefix(text, "usbccidtest."+name) {
			t.Errorf("%s prints %q", name, text)
		}
		for _, v := range []string{"%s", "%+v", "%#v", "%d", "%x", "%q"} {
			if got := fmt.Sprintf(v, map[string]any{"Device": dev, "Port": port}[name]); got != text {
				t.Errorf("%s prints %q with %s, and %q with %%v: the text is not fixed", name, got, v, text)
			}
		}
	}
	// Not comparable: a type that holds a function cannot be compared, so a copy cannot be tested for being the same value.
	for _, v := range []any{devValue, portValue} {
		if reflect.TypeOf(v).Comparable() {
			t.Errorf("%T is comparable", v)
		}
	}
}

// A copy of a Device or a Port is a second name of the same thing.
func TestACopyOfADeviceOrAPortIsTheSameThing(t *testing.T) {
	dev := usbccidtest.NewDevice(usbccidtest.NewDefaultClock(), nil, usbccidtest.Spec{})
	cp := *dev
	port, err := cp.Open()
	if err != nil {
		t.Fatal(err)
	}
	pc := *port
	if err := pc.Claim(2); err != nil {
		t.Fatal(err)
	}
	if err := port.Claim(2); err == nil {
		t.Error("the original handle claimed again, but its copy holds the claim")
	}
	if got := dev.ClaimAttempts(); got != 1 {
		t.Errorf("ClaimAttempts through the original = %d, want 1: the copy is the same device", got)
	}
	cp.HoldInterface()
	other, _ := dev.Open()
	if err := other.Claim(2); err == nil {
		t.Error("a hold through the copy was not seen by the original")
	}
}

func TestLogHoldsNoPayload(t *testing.T) {
	card := newRecCard()
	card.answer = func([]byte) ([]byte, time.Duration) { return secretResp, 0 }
	rd, r := poweredReader(t, card, usbccidtest.Spec{})
	got, err := rd.Transmit(secretCmd, budget)
	if err != nil || string(got) != string(secretResp) {
		t.Fatalf("Transmit: % X, %v", got, err)
	}
	r.dev.InjectLate(0x31, secretResp)
	if _, err := r.port.BulkIn(epIn, make([]byte, 64), time.Millisecond); err != nil {
		t.Fatal(err)
	}
	log := r.dev.Log()
	if len(log) < 4 {
		t.Fatalf("only %d entries", len(log))
	}
	var text strings.Builder
	for _, e := range log {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%d", "%x", "%q"} {
			fmt.Fprintf(&text, verb, e)
		}
	}
	fmt.Fprintf(&text, "%v %+v %#v", log, log, log)
	for _, secret := range [][]byte{secretCmd, secretResp} {
		if form, found := leaks(text.String(), secret); found {
			t.Errorf("the log shows the payload as %q", form)
		}
	}
	// An Entry holds no slice, no string, no map, no pointer and no interface: only numbers, a duration, a time and a flag.
	et := reflect.TypeOf(usbccidtest.Entry{})
	for i := range et.NumField() {
		f := et.Field(i)
		switch f.Type.Kind() {
		case reflect.Slice, reflect.String, reflect.Map, reflect.Pointer, reflect.Interface, reflect.Array, reflect.Func, reflect.Chan:
			t.Errorf("Entry.%s is a %s: it could hold a payload", f.Name, f.Type.Kind())
		case reflect.Struct:
			if f.Type != reflect.TypeOf(time.Time{}) {
				t.Errorf("Entry.%s is a %s", f.Name, f.Type)
			}
		}
	}
	// The sizes of the messages are in the log, which is all that a test of the reader needs of the APDUs.
	var lengths []int
	for _, e := range log {
		if e.Dir == usbccidtest.DirOut && e.Type == cmdXfrBlock {
			lengths = append(lengths, e.Length)
		}
	}
	if len(lengths) != 1 || lengths[0] != 10+len(secretCmd) {
		t.Errorf("XfrBlock lengths in the log: %v, want [%d]", lengths, 10+len(secretCmd))
	}
}

// The detector of the print tests must see a payload in every form a print can give it, or those tests prove nothing.
func TestLeakDetectorSeesEveryForm(t *testing.T) {
	forms := []string{
		fmt.Sprintf("% x", secretCmd), fmt.Sprintf("% X", secretCmd), fmt.Sprintf("%v", secretCmd),
		fmt.Sprintf("%d", secretCmd), fmt.Sprintf("%#v", secretCmd), fmt.Sprintf("%q", secretCmd), string(secretCmd),
		fmt.Sprintf("{%v}", secretCmd[3:]), "x " + string(secretCmd[8:]) + " y",
	}
	for _, text := range forms {
		if _, found := leaks(text, secretCmd); !found {
			t.Errorf("the detector misses the payload in %.60q", text)
		}
	}
	if _, found := leaks("usbccidtest.Device{} usbccidtest.Port{} 0xc000123456", secretCmd); found {
		t.Error("the detector sees a payload in a fixed text")
	}
}

// No needle of the print tests can be part of a printed number or address: no run of four or more hex digits, and a character that no
// number holds (the characters of a hex, octal, binary, unicode, exponent or signed number, and its quoting, are 0-9 a-f A-F x X o O p P
// u U + - . _ ' and backslash).
func TestNeedlesCannotBePartOfANumber(t *testing.T) {
	const numberChars = "0123456789abcdefABCDEFxXoOpPuU+-._'\\"
	for _, secret := range [][]byte{secretCmd, secretResp} {
		forms := leakForms(secret)
		if len(forms) == 0 {
			t.Fatal("no needles")
		}
		for _, needle := range forms {
			run, longest := 0, 0
			for _, c := range needle {
				if strings.ContainsRune("0123456789abcdefABCDEF", c) {
					run++
					longest = max(longest, run)
				} else {
					run = 0
				}
			}
			if longest >= 4 {
				t.Errorf("the needle %q holds a run of %d hex digits", needle, longest)
			}
			if strings.Trim(needle, numberChars) == "" {
				t.Errorf("the needle %q holds no character that a printed number lacks", needle)
			}
		}
	}
}
