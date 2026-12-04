//go:build atoom_card && linux

package yubikey

// The tests against a REAL YubiKey, by hand. They build only with the tag atoom_card and skip unless ATOOM_YUBIKEY_SERIAL names the
// card; they refuse to run when CI is set. The card must be in factory state (PIN 123456, PUK 12345678, the factory management key) and
// at firmware 5.7 or later. They write keys to slots 87, 90, 91, 93 and 94 (and 95 for the touch test); they never change a PIN, a PUK
// or a management key, and never reset the card. Run them as a user who may open the card's usbfs node, with no smart-card service
// holding its CCID interface (pcscd, scdaemon): the driver claims the interface for itself and refuses a busy one as interface_busy.
//
//	cd key/yubikey
//	ATOOM_YUBIKEY_SERIAL=<serial> go test -tags atoom_card -count=1 -v -run 'TestRealCard$' .
//	ATOOM_YUBIKEY_SERIAL=<serial> ATOOM_YUBIKEY_TOUCH=1 go test -tags atoom_card -count=1 -v -run 'TestRealCardTouch$' .
//
// ATOOM_YUBIKEY_PORT, when set, narrows the search to a USB port path (for example 1-2.4).

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"

	"connectrpc.com/connect"

	"github.com/truvity/atoom/key/conformance"
	keyv1alpha1 "github.com/truvity/atoom/key/gen/atoom/key/v1alpha1"
	"github.com/truvity/atoom/key/gen/atoom/key/v1alpha1/keyv1alpha1connect"
	"github.com/truvity/atoom/key/purpose"
)

// realCard returns the options of the card the person named, or skips.
func realCard(t *testing.T) Options {
	t.Helper()
	switch os.Getenv("CI") {
	case "", "false", "0":
	default:
		t.Fatal("refused: CI is set; the tests against a real card are run by hand")
	}
	text := os.Getenv("ATOOM_YUBIKEY_SERIAL")
	if text == "" {
		t.Skip("ATOOM_YUBIKEY_SERIAL is not set: no real card is named")
	}
	n, err := strconv.ParseUint(text, 10, 32)
	if err != nil || n == 0 {
		t.Fatal("ATOOM_YUBIKEY_SERIAL is not a serial number")
	}
	return Options{Serial: uint32(n), PortPath: os.Getenv("ATOOM_YUBIKEY_PORT")}
}

func serveReal(t *testing.T, o Options) running {
	t.Helper()
	s, err := New(o)
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	mux := http.NewServeMux()
	mux.Handle(s.Handler())
	mux.Handle(s.UnlockHandler())
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return running{s: s, key: keyv1alpha1connect.NewKeyStoreServiceClient(srv.Client(), srv.URL),
		unlock: keyv1alpha1connect.NewUnlockServiceClient(srv.Client(), srv.URL)}
}

// The kit against the real card, with the keys made from factory defaults; the attestation of a key, checked against the vendor's pinned
// certificates; a second start without factory defaults adopts every key; Lock locks it.
func TestRealCard(t *testing.T) {
	o := realCard(t)
	o.Purposes, o.AllowFactoryDefaults = kitDeclaration(), true
	r := serveReal(t, o)
	if st := r.status(t); st.GetPinRetries() < 2 {
		t.Fatalf("the card has %d PIN tries left: not in factory state; stop here", st.GetPinRetries())
	}
	if err := r.doUnlock(factoryPIN, holdOperation); err != nil {
		t.Fatalf("unlock with the factory PIN: %v", err)
	}
	var out bytes.Buffer
	if err := conformance.Run(context.Background(), r.key, &out); err != nil {
		t.Fatalf("the kit failed: %v\n%s", err, out.String())
	}
	t.Log(out.String())
	if !strings.Contains(out.String(), "0 failed") {
		t.Fatalf("report:\n%s", out.String())
	}
	at, err := r.key.Attest(context.Background(), connect.NewRequest(&keyv1alpha1.AttestRequest{Purpose: conformance.PurposeES384}))
	if err != nil {
		t.Fatal(err)
	}
	v, err := r.key.VerifyAttestation(context.Background(), connect.NewRequest(&keyv1alpha1.VerifyAttestationRequest{
		Attestation: at.Msg.GetAttestation(), AttestationSigner: at.Msg.GetAttestationSigner()}))
	if err != nil {
		t.Fatal(err)
	}
	if v.Msg.GetSerial() != o.Serial || v.Msg.GetSlot() != "90" || v.Msg.GetPinPolicy() != "once" || v.Msg.GetTouchPolicy() != "never" {
		t.Fatalf("the attestation states %v", v.Msg)
	}
	_ = r.s.Close()

	o.AllowFactoryDefaults = false
	r = serveReal(t, o)
	if got := r.s.Present(); len(got) != len(o.Purposes) {
		t.Fatalf("adopted %v of %d purposes", got, len(o.Purposes))
	}
	if err := r.doUnlock(factoryPIN, holdOperation); err != nil {
		t.Fatal(err)
	}
	if err := r.sign(conformance.PurposeES384, ES384); err != nil {
		t.Fatal(err)
	}
	if _, err := r.unlock.Lock(context.Background(), connect.NewRequest(&keyv1alpha1.LockRequest{})); err != nil {
		t.Fatal(err)
	}
	wantRefusal(t, "after Lock", r.sign(conformance.PurposeES384, ES384), connect.CodeFailedPrecondition, reasonLocked)
}

// A key with PIN always and touch always in slot 95, unlocked in the session form: each signature waits for a touch. Touch the card
// when it blinks: twice, then leave the third blink alone (the card gives up after about 15 seconds).
func TestRealCardTouch(t *testing.T) {
	o := realCard(t)
	if os.Getenv("ATOOM_YUBIKEY_TOUCH") != "1" {
		t.Skip("ATOOM_YUBIKEY_TOUCH=1 is not set: nobody is at the card to touch it")
	}
	o.Purposes = []purpose.Declaration{decl("touch", ES384, "95", purpose.PolicyAlways, purpose.PolicyAlways)}
	o.AllowFactoryDefaults = true
	r := serveReal(t, o)
	r.ensure(t, "touch", ES384)
	if err := r.doUnlock(factoryPIN, holdSession); err != nil {
		t.Fatal(err)
	}
	for i := range 2 {
		t.Logf("signature %d: touch the card now", i+1)
		if err := r.sign("touch", ES384); err != nil {
			t.Fatal(err)
		}
	}
	t.Log("signature 3: do NOT touch the card")
	wantRefusal(t, "no touch", r.sign("touch", ES384), connect.CodeFailedPrecondition, reasonTouch)
}
