package yubikey

import (
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"runtime"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"

	"github.com/truvity/atoom/common/refusal"
	keyv1alpha1 "github.com/truvity/atoom/key/gen/atoom/key/v1alpha1"
	"github.com/truvity/atoom/key/gen/atoom/key/v1alpha1/keyv1alpha1connect"
	"github.com/truvity/atoom/key/pivattest"
	"github.com/truvity/atoom/key/pivattest/attesttest"
	"github.com/truvity/atoom/key/pivattest/pivtest"
	"github.com/truvity/atoom/key/purpose"
	"github.com/truvity/atoom/key/usbccid"
	"github.com/truvity/atoom/key/usbccid/usbccidtest"
)

// The world of a test: simulated YubiKeys (pivtest cards behind usbccidtest devices) on a simulated bus, a test PKI of the vendor's
// attestation in place of the pinned one, and one virtual clock for the readers and the driver.

const productYubiKey5 = 0x0407

// fakeCard is one card in its device, as the bus lists it.
type fakeCard struct {
	card *pivtest.Card
	dev  *usbccidtest.Device
	cand usbccid.Candidate
}

// fakeBus is the bus of the test.
type fakeBus struct {
	mu    sync.Mutex
	cards []*fakeCard
	lists int // how many times the driver listed the candidates
}

func (b *fakeBus) candidates(portPath string) ([]usbccid.Candidate, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.lists++
	var out []usbccid.Candidate
	for _, c := range b.cards {
		if portPath == "" || c.cand.PortPath == portPath {
			out = append(out, c.cand)
		}
	}
	return out, nil
}

func (b *fakeBus) open(cand usbccid.Candidate) (usbccid.Port, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, c := range b.cards {
		if c.cand == cand {
			p, err := c.dev.Open()
			if err != nil {
				return nil, err
			}
			return p, nil
		}
	}
	return nil, usbccid.ErrGone
}

type world struct {
	t     *testing.T
	clock *usbccidtest.Clock
	pki   *attesttest.PKI
	ver   *pivattest.Verifier
	bus   *fakeBus
	short bool // the next devices are readers at short APDU level
}

func newWorld(t *testing.T) *world {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("the driver is for Linux: the PIN is held in locked memory there")
	}
	pki, err := attesttest.NewPKI(attesttest.PKIOptions{})
	if err != nil {
		t.Fatal(err)
	}
	return &world{t: t, clock: usbccidtest.NewDefaultClock(), pki: pki, ver: verifierOf(t, pki), bus: &fakeBus{}}
}

// verifierOf is a verifier that anchors on the test PKI, as the pinned one anchors on the vendor's.
func verifierOf(t *testing.T, pki *attesttest.PKI) *pivattest.Verifier {
	t.Helper()
	enc := func(ders ...[]byte) []byte {
		var b []byte
		for _, d := range ders {
			b = append(b, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: d})...)
		}
		return b
	}
	sum := sha256.Sum256(pki.Root.Raw)
	v, err := pivattest.NewVerifierFromPEM(enc(pki.Root.Raw), enc(pki.Inter.Raw, pki.PIV.Raw), hex.EncodeToString(sum[:]))
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// attestAs shapes what the attestation of a card states: zero fields state the truth.
type attestAs struct {
	serial   uint32
	pin      byte
	firmware [3]byte
	pki      *attesttest.PKI // another vendor
}

func (w *world) attester(a attestAs) func(pivtest.Statement) []byte {
	return func(st pivtest.Statement) []byte {
		serial, pin, fw, pki := st.Serial, st.PIN, st.Firmware, w.pki
		if a.serial != 0 {
			serial = a.serial
		}
		if a.pin != 0 {
			pin = a.pin
		}
		if a.firmware != [3]byte{} {
			fw = a.firmware
		}
		if a.pki != nil {
			pki = a.pki
		}
		der, err := pki.SlotDER(attesttest.SlotOptions{
			CommonName: fmt.Sprintf("YubiKey PIV Attestation %02x", st.Slot), PublicKey: st.PublicKey,
			Extensions: []pkix.Extension{attesttest.Firmware(fw[0], fw[1], fw[2]), attesttest.Serial(int64(serial)), attesttest.Policy(pin, st.Touch), attesttest.FormFactor(4)},
		})
		if err != nil {
			panic(err)
		}
		return der
	}
}

// addCard puts a card on the bus, with the card's attestation certificate of the test PKI.
func (w *world) addCard(o pivtest.Options, a attestAs) *fakeCard {
	w.t.Helper()
	if o.Attest == nil {
		o.Attest = w.attester(a)
	}
	c := pivtest.New(o)
	c.PutObject(pivtest.ObjectAttestation, pivtest.CertificateObject(w.pki.F9.Raw))
	dev := usbccidtest.NewDevice(w.clock, c, usbccidtest.Spec{VendorID: VendorYubico, ProductID: productYubiKey5, ShortAPDU: w.short})
	w.bus.mu.Lock()
	defer w.bus.mu.Unlock()
	n := len(w.bus.cards) + 1
	fc := &fakeCard{card: c, dev: dev, cand: usbccid.Candidate{
		VendorID: VendorYubico, ProductID: productYubiKey5, Bus: 1, Address: n + 1, NodePath: fmt.Sprintf("/dev/bus/usb/001/%03d", n+1),
		PortPath: fmt.Sprintf("1-%d", n), Interface: 2, BulkOut: 0x02, BulkIn: 0x82, InterruptIn: 0x83,
	}}
	w.bus.cards = append(w.bus.cards, fc)
	return fc
}

// start starts the driver over the world. A zero serial is pivtest.DefaultSerial.
func (w *world) start(o Options) (*Service, error) {
	if o.Serial == 0 {
		o.Serial = pivtest.DefaultSerial
	}
	return newService(o, deps{bus: w.bus, verifier: w.ver, clock: w.clock, transfer: 20 * time.Second, now: w.clock.Now})
}

// running is a driver served over HTTP, with its two clients.
type running struct {
	s      *Service
	key    keyv1alpha1connect.KeyStoreServiceClient
	unlock keyv1alpha1connect.UnlockServiceClient
}

func (w *world) run(o Options) running {
	w.t.Helper()
	s, err := w.start(o)
	if err != nil {
		w.t.Fatalf("start: %v", err)
	}
	w.t.Cleanup(func() { _ = s.Close() })
	mux := http.NewServeMux()
	mux.Handle(s.Handler())
	mux.Handle(s.UnlockHandler())
	srv := httptest.NewServer(mux)
	w.t.Cleanup(srv.Close)
	return running{s: s, key: keyv1alpha1connect.NewKeyStoreServiceClient(srv.Client(), srv.URL),
		unlock: keyv1alpha1connect.NewUnlockServiceClient(srv.Client(), srv.URL)}
}

// decl is one purpose of a test declaration.
func decl(name, alg, slot, pin, touch string, ops ...purpose.Operation) purpose.Declaration {
	if ops == nil {
		ops = []purpose.Operation{purpose.Sign}
	}
	return purpose.Declaration{Name: name, Algorithm: alg, Operations: ops, Slot: slot, PINPolicy: pin, TouchPolicy: touch}
}

func (r running) ensure(t *testing.T, name, alg string) *keyv1alpha1.EnsureResponse {
	t.Helper()
	res, err := r.key.Ensure(context.Background(), connect.NewRequest(&keyv1alpha1.EnsureRequest{Purpose: name, Algorithm: alg}))
	if err != nil {
		t.Fatalf("Ensure %s: %v", name, err)
	}
	return res.Msg
}

func (r running) sign(name, alg string) error {
	var d []byte
	if alg == ES256 {
		s := sha256.Sum256([]byte("atoom"))
		d = s[:]
	} else {
		s := sha512.Sum384([]byte("atoom"))
		d = s[:]
	}
	_, err := r.key.Sign(context.Background(), connect.NewRequest(&keyv1alpha1.SignRequest{Purpose: name, Algorithm: alg, Digest: d}))
	return err
}

func (r running) doUnlock(pin string, hold keyv1alpha1.PinHold) error {
	_, err := r.unlock.Unlock(context.Background(), connect.NewRequest(&keyv1alpha1.UnlockRequest{Pin: []byte(pin), Hold: hold}))
	return err
}

func (r running) status(t *testing.T) *keyv1alpha1.StatusResponse {
	t.Helper()
	res, err := r.unlock.Status(context.Background(), connect.NewRequest(&keyv1alpha1.StatusRequest{}))
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	return res.Msg
}

// wantRefusal fails the test unless err is a refusal with the code and the reason.
func wantRefusal(t *testing.T, what string, err error, code connect.Code, reason string) {
	t.Helper()
	got, _ := refusal.Reason(err)
	if connect.CodeOf(err) != code || got != reason {
		t.Fatalf("%s: got %v (reason %q), want %s with reason %q", what, err, got, code, reason)
	}
}
