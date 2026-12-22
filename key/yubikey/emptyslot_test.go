package yubikey

import (
	"encoding/binary"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/truvity/atoom/key/conformance"
	"github.com/truvity/atoom/key/pivattest/pivtest"
	"github.com/truvity/atoom/key/usbccid/usbccidtest"
)

// emptySlotCard is a simulated card that answers GET METADATA of an empty key slot with a status word of the test's.
type emptySlotCard struct {
	*pivtest.Card
	sw uint16
}

func (c emptySlotCard) Exchange(apdu []byte) ([]byte, time.Duration) {
	resp, wait := c.Card.Exchange(apdu)
	if len(apdu) >= 4 && apdu[1] == 0xF7 && apdu[3] != 0x9B && len(resp) == 2 && resp[0] == 0x6A && resp[1] == 0x88 {
		return binary.BigEndian.AppendUint16(nil, c.sw), wait
	}
	return resp, wait
}

// A card of firmware 5.8.0 says 6A88 for a slot with no key: the driver starts and makes the key there. 6A82 says the same. Any other
// word refuses the start, names the command and the slot, and nothing is written.
func TestASlotIsWrittenOnlyWhenTheCardSaysItIsEmpty(t *testing.T) {
	for _, c := range []struct {
		sw    uint16
		empty bool
	}{{0x6A88, true}, {0x6A82, true}, {0x6982, false}, {0x6985, false}, {0x6A80, false}, {0x6D00, false}} {
		w := newWorld(t)
		fc := w.addCard(pivtest.Options{}, attestAs{})
		fc.dev = usbccidtest.NewDevice(w.clock, emptySlotCard{fc.card, c.sw}, usbccidtest.Spec{VendorID: VendorYubico, ProductID: productYubiKey5})
		o := Options{Purposes: kitDeclaration(), AllowFactoryDefaults: true}
		s, err := w.start(o)
		if c.empty {
			if err != nil {
				t.Fatalf("%04X: start: %v", c.sw, err)
			}
			_ = s.Close()
			r := w.run(o)
			if !r.ensure(t, conformance.PurposeES384, ES384).GetCreated() {
				t.Errorf("%04X: the key was not made", c.sw)
			}
			continue
		}
		var p *Problems
		if !errors.As(err, &p) || !strings.Contains(err.Error(), "GET METADATA of slot 90") {
			t.Fatalf("%04X: start: %v, want a refusal that names the command and the slot", c.sw, err)
		}
		for _, e := range fc.card.Log() {
			if e.INS == 0x47 {
				t.Errorf("%04X: a key was generated", c.sw)
			}
		}
	}
}
