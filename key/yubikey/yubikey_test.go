package yubikey

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"

	"github.com/truvity/atoom/key/conformance"
	keyv1alpha1 "github.com/truvity/atoom/key/gen/atoom/key/v1alpha1"
	"github.com/truvity/atoom/key/pivattest/attesttest"
	"github.com/truvity/atoom/key/pivattest/pivtest"
	"github.com/truvity/atoom/key/purpose"
	"github.com/truvity/atoom/key/usbccid"
	"github.com/truvity/atoom/key/usbccid/usbccidtest"
)

const factoryPIN = "123456"

var (
	holdOperation = keyv1alpha1.PinHold_PIN_HOLD_OPERATION
	holdSession   = keyv1alpha1.PinHold_PIN_HOLD_SESSION
)

// kitDeclaration is the kit's declaration without its RS256 purpose: this driver holds no RSA key yet, and refuses a declaration that
// names one.
func kitDeclaration() []purpose.Declaration {
	var out []purpose.Declaration
	for _, d := range conformance.Declaration() {
		if d.Algorithm != purpose.RS256 {
			out = append(out, d)
		}
	}
	return out
}

// The kit of the port passes against the driver over a simulated card in factory state, once it is unlocked: the RS256 cases are
// skipped, as Capabilities does not list RS256.
func TestTheKitPassesOverASimulatedCard(t *testing.T) {
	w := newWorld(t)
	w.addCard(pivtest.Options{}, attestAs{})
	r := w.run(Options{Purposes: kitDeclaration(), AllowFactoryDefaults: true})
	if err := r.doUnlock(factoryPIN, holdOperation); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := conformance.Run(context.Background(), r.key, &out); err != nil {
		t.Fatalf("the kit failed: %v\n%s", err, out.String())
	}
	if !strings.Contains(out.String(), "15 cases, 13 ok, 0 failed, 2 skipped") {
		t.Fatalf("report:\n%s", out.String())
	}
}

func TestTheDeclarationIsHeldBeforeTheCardIsOpened(t *testing.T) {
	w := newWorld(t)
	w.addCard(pivtest.Options{}, attestAs{})
	if _, err := newService(Options{Purposes: kitDeclaration()}, deps{bus: w.bus, verifier: w.ver}); !errors.Is(err, ErrSerial) {
		t.Fatalf("no serial: %v", err)
	}
	cases := []struct {
		name  string
		decls []purpose.Declaration
		want  string
	}{
		{"RS256", []purpose.Declaration{decl("a", purpose.RS256, "90", "", "")}, "purposes[0].algorithm"},
		{"pin-release in another slot", []purpose.Declaration{decl("pin-release", ES384, "90", "", "", []purpose.Operation{}...)}, "purposes[0].slot"},
		{"pin-release with a PIN", []purpose.Declaration{{Name: "pin-release", Algorithm: ES384, Operations: []purpose.Operation{}, PINPolicy: "once"}}, "PIN policy never"},
		{"pin-release ES256", []purpose.Declaration{{Name: "pin-release", Algorithm: ES256, Operations: []purpose.Operation{}}}, "purposes[0].algorithm"},
	}
	for _, c := range cases {
		_, err := w.start(Options{Purposes: c.decls})
		var p *Problems
		if !errors.As(err, &p) || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
	if w.bus.lists != 0 {
		t.Errorf("the bus was listed %d times for declarations that are refused", w.bus.lists)
	}
}

// The search tries each card, and a card that is not the one asked for gets the power-on, SELECT and GET SERIAL, and is released.
func TestTheSearchFindsTheCardBySerialAndLeavesTheOthers(t *testing.T) {
	w := newWorld(t)
	other := w.addCard(pivtest.Options{Serial: 1111}, attestAs{})
	mine := w.addCard(pivtest.Options{Serial: 2222}, attestAs{})
	r := w.run(Options{Serial: 2222, Purposes: []purpose.Declaration{decl("a", ES384, "90", "", "")}, AllowFactoryDefaults: true})
	r.ensure(t, "a", ES384)
	for _, e := range other.card.Log() {
		if e.INS != 0xA4 && e.INS != 0xF8 {
			t.Errorf("the other card got INS %02X", e.INS)
		}
	}
	if len(mine.card.Log()) == 0 {
		t.Fatal("the card was not used")
	}
	// The other card is free again: a second instance takes it.
	r2 := w.run(Options{Serial: 1111, Purposes: []purpose.Declaration{decl("a", ES384, "90", "", "")}})
	if _, err := r2.key.Capabilities(context.Background(), connect.NewRequest(&keyv1alpha1.CapabilitiesRequest{})); err != nil {
		t.Fatal(err)
	}
	// And the card the first instance holds is busy for a third one, which does not retry.
	attempts := mine.dev.ClaimAttempts()
	_, err := w.start(Options{Serial: 2222, Purposes: []purpose.Declaration{decl("a", ES384, "90", "", "")}})
	if !errors.Is(err, errInterfaceBusy) {
		t.Fatalf("a card held by another instance: %v", err)
	}
	if got := mine.dev.ClaimAttempts() - attempts; got != 1 {
		t.Errorf("claims of a busy card: %d, want 1", got)
	}
}

func TestACardNotFoundSaysWhy(t *testing.T) {
	w := newWorld(t)
	c := w.addCard(pivtest.Options{Serial: 1111}, attestAs{})
	ds := []purpose.Declaration{decl("a", ES384, "90", "", "")}
	if _, err := w.start(Options{Serial: 2222, Purposes: ds}); !errors.Is(err, errNoCard) {
		t.Fatalf("wrong serial: %v", err)
	}
	c.dev.HoldInterface()
	if _, err := w.start(Options{Serial: 2222, Purposes: ds}); !errors.Is(err, errInterfaceBusy) {
		t.Fatalf("a busy candidate: %v", err)
	}
	c.dev.ReleaseInterface()
	if _, err := w.start(Options{Serial: 1111, PortPath: "1-9", Purposes: ds}); !errors.Is(err, errNoCard) {
		t.Fatalf("another port: %v", err)
	}
}

func TestACardBelowTheFirmwareFloorIsRefused(t *testing.T) {
	w := newWorld(t)
	w.addCard(pivtest.Options{Firmware: [3]byte{5, 4, 3}}, attestAs{})
	_, err := w.start(Options{Purposes: []purpose.Declaration{decl("a", ES384, "90", "", "")}})
	var p *Problems
	if !errors.As(err, &p) || !strings.Contains(err.Error(), "firmware") {
		t.Fatalf("firmware 5.4.3: %v", err)
	}
}

// A reader at short APDU level and a card that answers in parts of 256 bytes: the driver chains what it sends and reads the rest of
// each answer with GET RESPONSE.
func TestShortAPDUsAndAnswersInParts(t *testing.T) {
	w := newWorld(t)
	w.short = true
	w.addCard(pivtest.Options{ResponseMode: pivtest.Short61xx, NoExtendedAPDU: true}, attestAs{})
	r := w.run(Options{Purposes: kitDeclaration(), AllowFactoryDefaults: true})
	if err := r.doUnlock(factoryPIN, holdOperation); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := conformance.Run(context.Background(), r.key, &out); err != nil {
		t.Fatalf("the kit failed: %v\n%s", err, out.String())
	}
	if _, err := r.key.Attest(context.Background(), connect.NewRequest(&keyv1alpha1.AttestRequest{Purpose: conformance.PurposeES384})); err != nil {
		t.Fatal(err)
	}
}

// Ensure makes a key only when the host allows factory defaults; a key made is adopted by the next instance on its attestation.
func TestEnsureMakesKeysOnlyWithFactoryDefaultsAndTheNextStartAdoptsThem(t *testing.T) {
	w := newWorld(t)
	w.addCard(pivtest.Options{}, attestAs{})
	ds := []purpose.Declaration{decl("a", ES384, "90", "always", "always"), decl("b", ES256, "91", "never", ""), decl("c", ECDHP384, "92", "", "", purpose.Agree)}
	r := w.run(Options{Purposes: ds})
	_, err := r.key.Ensure(context.Background(), connect.NewRequest(&keyv1alpha1.EnsureRequest{Purpose: "a", Algorithm: ES384}))
	wantRefusal(t, "Ensure without factory defaults", err, connect.CodeNotFound, reasonAbsent)
	_ = r.s.Close()

	r = w.run(Options{Purposes: ds, AllowFactoryDefaults: true})
	made := map[string][]byte{}
	for _, d := range ds {
		res := r.ensure(t, d.Name, d.Algorithm)
		if !res.GetCreated() {
			t.Fatalf("%s: not created", d.Name)
		}
		made[d.Name] = res.GetSpkiDer()
	}
	_ = r.s.Close()

	r = w.run(Options{Purposes: ds})
	if got := r.s.Present(); len(got) != 3 {
		t.Fatalf("adopted %v", got)
	}
	for _, d := range ds {
		res := r.ensure(t, d.Name, d.Algorithm)
		if res.GetCreated() || !bytes.Equal(res.GetSpkiDer(), made[d.Name]) {
			t.Fatalf("%s: not the key made before", d.Name)
		}
	}
	caps, err := r.key.Capabilities(context.Background(), connect.NewRequest(&keyv1alpha1.CapabilitiesRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	if !caps.Msg.GetAttests() || caps.Msg.GetStore() != StoreName {
		t.Errorf("capabilities %v", caps.Msg)
	}
	for _, p := range caps.Msg.GetPurposes() {
		if p.GetTouch() != (p.GetName() == "a") {
			t.Errorf("purpose %s: touch %v", p.GetName(), p.GetTouch())
		}
	}
}

// A key whose card or attestation does not say what the host declares is refused at the start, whatever differs.
func TestAKeyThatDoesNotMatchTheDeclarationIsRefused(t *testing.T) {
	ds := []purpose.Declaration{decl("a", ES384, "90", "", "")}
	other, err := attesttest.NewPKI(attesttest.PKIOptions{})
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name  string
		as    attestAs
		later []purpose.Declaration
		want  string
	}{
		{"a PIN policy that is not declared", attestAs{}, []purpose.Declaration{decl("a", ES384, "90", "always", "")}, "pin_policy"},
		{"a touch policy that is not declared", attestAs{}, []purpose.Declaration{decl("a", ES384, "90", "", "always")}, "touch_policy"},
		{"another algorithm", attestAs{}, []purpose.Declaration{decl("a", ES256, "90", "", "")}, "algorithm"},
		{"an attestation of another card", attestAs{serial: 99}, ds, "serial"},
		{"an attestation that states another PIN policy", attestAs{pin: 3}, ds, "pin_policy"},
		{"an attestation below the floor", attestAs{firmware: [3]byte{5, 2, 7}}, ds, "firmware"},
		{"an attestation of another vendor", attestAs{pki: other}, ds, "chain"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			w := newWorld(t)
			w.addCard(pivtest.Options{}, c.as)
			var logs bytes.Buffer
			s, err := w.start(Options{Purposes: ds, AllowFactoryDefaults: true, Logger: slog.New(slog.NewTextHandler(&logs, nil))})
			if err != nil {
				t.Fatal(err)
			}
			_, err = s.Ensure(context.Background(), connect.NewRequest(&keyv1alpha1.EnsureRequest{Purpose: "a", Algorithm: ES384}))
			_ = s.Close()
			if c.as != (attestAs{}) {
				// The key made does not attest what was declared: it is not served, and the journal says why.
				wantRefusal(t, "Ensure", err, connect.CodeFailedPrecondition, reasonCard)
				if !strings.Contains(logs.String(), c.want) {
					t.Fatalf("journal %q, want %q", logs.String(), c.want)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			_, err = w.start(Options{Purposes: c.later})
			var p *Problems
			if !errors.As(err, &p) || !strings.Contains(err.Error(), "slots.90: "+c.want) {
				t.Fatalf("got %v, want %q", err, c.want)
			}
		})
	}
}

func TestEnsureRefusesACardWhoseManagementKeyIsNotTheFactoryOne(t *testing.T) {
	w := newWorld(t)
	w.addCard(pivtest.Options{ManagementKey: bytes.Repeat([]byte{7}, 24)}, attestAs{})
	r := w.run(Options{Purposes: []purpose.Declaration{decl("a", ES384, "90", "", "")}, AllowFactoryDefaults: true})
	_, err := r.key.Ensure(context.Background(), connect.NewRequest(&keyv1alpha1.EnsureRequest{Purpose: "a", Algorithm: ES384}))
	wantRefusal(t, "Ensure", err, connect.CodeFailedPrecondition, reasonCard)
}

func TestTheKeysWaitForThePIN(t *testing.T) {
	w := newWorld(t)
	w.addCard(pivtest.Options{}, attestAs{})
	r := w.run(Options{Purposes: []purpose.Declaration{decl("once", ES384, "90", "", ""), decl("never", ES256, "91", "never", "")}, AllowFactoryDefaults: true})
	r.ensure(t, "once", ES384)
	r.ensure(t, "never", ES256)
	wantRefusal(t, "PIN once, locked", r.sign("once", ES384), connect.CodeFailedPrecondition, reasonLocked)
	if err := r.sign("never", ES256); err != nil {
		t.Fatalf("PIN never: %v", err)
	}
	if st := r.status(t); !st.GetLocked() || st.GetPinRetries() != 3 {
		t.Fatalf("status %v", st)
	}
	if err := r.doUnlock(factoryPIN, holdOperation); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := r.sign("once", ES384); err != nil {
			t.Fatalf("PIN once, unlocked: %v", err)
		}
	}
	if _, err := r.unlock.Lock(context.Background(), connect.NewRequest(&keyv1alpha1.LockRequest{})); err != nil {
		t.Fatal(err)
	}
	wantRefusal(t, "after Lock", r.sign("once", ES384), connect.CodeFailedPrecondition, reasonLocked)
}

func TestAWrongPINIsNeverTriedAgainAndTheLastTryIsKept(t *testing.T) {
	w := newWorld(t)
	c := w.addCard(pivtest.Options{}, attestAs{})
	r := w.run(Options{Purposes: []purpose.Declaration{decl("a", ES384, "90", "", "")}, AllowFactoryDefaults: true})
	wantRefusal(t, "short", r.doUnlock("123", holdOperation), connect.CodeInvalidArgument, reasonPIN)
	wantRefusal(t, "wrong", r.doUnlock("654321", holdOperation), connect.CodePermissionDenied, reasonPIN)
	if st := r.status(t); !st.GetLocked() || st.GetPinRetries() != 2 {
		t.Fatalf("status %v", st)
	}
	wantRefusal(t, "wrong", r.doUnlock("654321", holdOperation), connect.CodePermissionDenied, reasonPIN)
	n := len(c.card.Log())
	wantRefusal(t, "at the last try", r.doUnlock(factoryPIN, holdOperation), connect.CodeFailedPrecondition, reasonRetries)
	for _, e := range c.card.Log()[n:] {
		if e.INS == 0x20 && e.DataLen > 0 {
			t.Fatal("a PIN was sent with one try left")
		}
	}
}

// A key with the PIN policy always: one unlock serves one operation by default, and the session form is refused unless the key needs a touch.
func TestPINAlwaysServesOneOperationPerUnlock(t *testing.T) {
	w := newWorld(t)
	w.addCard(pivtest.Options{}, attestAs{})
	r := w.run(Options{Purposes: []purpose.Declaration{decl("a", ES384, "90", "always", "")}, AllowFactoryDefaults: true})
	r.ensure(t, "a", ES384)
	wantRefusal(t, "session form", r.doUnlock(factoryPIN, holdSession), connect.CodeFailedPrecondition, reasonPINSession)
	if err := r.doUnlock(factoryPIN, holdOperation); err != nil {
		t.Fatal(err)
	}
	if err := r.sign("a", ES384); err != nil {
		t.Fatal(err)
	}
	wantRefusal(t, "the second operation", r.sign("a", ES384), connect.CodeFailedPrecondition, reasonLocked)
	if !r.status(t).GetLocked() {
		t.Fatal("the PIN is held after its one operation")
	}
}

func TestTheSessionFormWithTouchAndItsIdleTime(t *testing.T) {
	w := newWorld(t)
	c := w.addCard(pivtest.Options{}, attestAs{})
	r := w.run(Options{Purposes: []purpose.Declaration{decl("a", ES384, "90", "always", "always")}, AllowFactoryDefaults: true, PINIdle: time.Minute})
	r.ensure(t, "a", ES384)
	if err := r.doUnlock(factoryPIN, holdSession); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		c.card.Touch(2 * time.Second)
		if err := r.sign("a", ES384); err != nil {
			t.Fatal(err)
		}
	}
	c.card.NoTouch()
	wantRefusal(t, "no touch", r.sign("a", ES384), connect.CodeFailedPrecondition, reasonTouch)
	if r.status(t).GetLocked() {
		t.Fatal("a touch not given locked the driver")
	}
	w.clock.Advance(2 * time.Minute)
	if !r.status(t).GetLocked() {
		t.Fatal("the PIN outlived its idle time")
	}
	c.card.Touch(time.Second)
	wantRefusal(t, "after the idle time", r.sign("a", ES384), connect.CodeFailedPrecondition, reasonLocked)
}

// A lost session (the device gone, the card unplugged) drops the PIN; the next call finds the card again and the driver is locked.
func TestALostSessionLocksTheDriverAndTheNextCallFindsTheCard(t *testing.T) {
	w := newWorld(t)
	c := w.addCard(pivtest.Options{}, attestAs{})
	r := w.run(Options{Purposes: []purpose.Declaration{decl("a", ES384, "90", "", "")}, AllowFactoryDefaults: true})
	spki := r.ensure(t, "a", ES384).GetSpkiDer()
	if err := r.doUnlock(factoryPIN, holdOperation); err != nil {
		t.Fatal(err)
	}
	c.dev.FailNext(usbccidtest.DirOut, usbccid.ErrGone)
	wantRefusal(t, "the device gone", r.sign("a", ES384), connect.CodeUnavailable, reasonCard)
	wantRefusal(t, "a new session", r.sign("a", ES384), connect.CodeFailedPrecondition, reasonLocked)
	if !bytes.Equal(r.ensure(t, "a", ES384).GetSpkiDer(), spki) {
		t.Fatal("the key adopted again differs")
	}
	if err := r.doUnlock(factoryPIN, holdOperation); err != nil {
		t.Fatal(err)
	}
	if err := r.sign("a", ES384); err != nil {
		t.Fatal(err)
	}
}

func TestAttestAndVerifyAttestation(t *testing.T) {
	w := newWorld(t)
	w.addCard(pivtest.Options{}, attestAs{})
	r := w.run(Options{Purposes: []purpose.Declaration{decl("a", ES384, "9c", "always", "always")}, AllowFactoryDefaults: true})
	spki := r.ensure(t, "a", ES384).GetSpkiDer()
	at, err := r.key.Attest(context.Background(), connect.NewRequest(&keyv1alpha1.AttestRequest{Purpose: "a"}))
	if err != nil {
		t.Fatal(err)
	}
	v, err := r.key.VerifyAttestation(context.Background(), connect.NewRequest(&keyv1alpha1.VerifyAttestationRequest{
		Attestation: at.Msg.GetAttestation(), AttestationSigner: at.Msg.GetAttestationSigner()}))
	if err != nil {
		t.Fatal(err)
	}
	m := v.Msg
	if !bytes.Equal(m.GetSpkiDer(), spki) || m.GetSlot() != "9c" || m.GetPinPolicy() != "always" || m.GetTouchPolicy() != "always" || m.GetSerial() != pivtest.DefaultSerial {
		t.Fatalf("verified %v", m)
	}
	_, err = r.key.VerifyAttestation(context.Background(), connect.NewRequest(&keyv1alpha1.VerifyAttestationRequest{
		Attestation: at.Msg.GetAttestation(), AttestationSigner: at.Msg.GetAttestation()}))
	wantRefusal(t, "a slot certificate as its own signer", err, connect.CodeInvalidArgument, reasonAttestation)
}

// The queue in front of the card is bounded: a call beyond it is refused at once, and a caller that goes while it waits is refused too.
func TestTheQueueIsBounded(t *testing.T) {
	w := newWorld(t)
	w.addCard(pivtest.Options{}, attestAs{})
	r := w.run(Options{Purposes: []purpose.Declaration{decl("a", ES384, "90", "never", "")}, AllowFactoryDefaults: true, Queue: 1})
	r.ensure(t, "a", ES384)
	r.s.queue <- struct{}{} // a call on the card
	wantRefusal(t, "beyond the queue", r.sign("a", ES384), connect.CodeResourceExhausted, reasonBusy)
	<-r.s.queue
	r.s.card <- struct{}{}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	_, err := r.s.PublicKey(ctx, connect.NewRequest(&keyv1alpha1.PublicKeyRequest{Purpose: "a"}))
	<-r.s.card
	wantRefusal(t, "a caller that went", err, connect.CodeCanceled, reasonCanceled)
	if err := r.sign("a", ES384); err != nil {
		t.Fatal(err)
	}
}

// The driver never writes the card's attestation key, never resets the application and never sets a PIN, a PUK or a management key.
func TestTheDriverNeverSendsTheForbiddenCommands(t *testing.T) {
	w := newWorld(t)
	c := w.addCard(pivtest.Options{}, attestAs{})
	r := w.run(Options{Purposes: kitDeclaration(), AllowFactoryDefaults: true})
	if err := r.doUnlock(factoryPIN, holdOperation); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	_ = conformance.Run(context.Background(), r.key, &out)
	for _, e := range c.card.Log() {
		switch e.INS {
		case 0xFB, 0xFE, 0x24, 0x2C, 0xFF, 0xDB:
			t.Errorf("INS %02X sent", e.INS)
		case 0x47:
			if e.P2 == 0xF9 {
				t.Error("GENERATE of slot f9")
			}
		}
	}
	if f := c.card.Forbidden(); len(f) != 0 {
		t.Errorf("forbidden: %v", f)
	}
}
