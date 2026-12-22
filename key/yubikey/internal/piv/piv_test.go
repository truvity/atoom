package piv

import (
	"encoding/binary"
	"errors"
	"testing"
	"time"
)

// answers is a card that answers every command with one status word.
type answers uint16

func (a answers) Transmit([]byte, time.Duration) ([]byte, error) {
	return binary.BigEndian.AppendUint16(nil, uint16(a)), nil
}

// An empty slot is what GET METADATA of a key slot says with 6A88 or 6A82, and nothing else: every other word, and these two for any
// other reference or command, is an error that names the command.
func TestOnlyTheMetadataOfAKeySlotSaysThatASlotIsEmpty(t *testing.T) {
	for _, slot := range []byte{0x9A, 0x9C, 0x9D, 0x9E, 0x82, 0x87, 0x90, 0x95} {
		for _, sw := range []answers{0x6A88, 0x6A82} {
			if _, err := New(sw).SlotMetadata(slot, time.Second); !errors.Is(err, ErrNoKey) {
				t.Errorf("slot %02x, %04X: %v, want ErrNoKey", slot, uint16(sw), err)
			}
		}
		for _, sw := range []answers{0x6982, 0x6983, 0x6985, 0x6A80, 0x6A86, 0x6B00, 0x6D00, 0x6F00, 0x63C3} {
			if _, err := New(sw).SlotMetadata(slot, time.Second); errors.Is(err, ErrNoKey) || SW(err) != uint16(sw) {
				t.Errorf("slot %02x, %04X: %v, want the status word", slot, uint16(sw), err)
			}
		}
	}
	for _, sw := range []answers{0x6A88, 0x6A82} {
		for _, ref := range []byte{0x80, 0x81, 0x96, 0x9B, 0xF9} {
			if _, err := New(sw).SlotMetadata(ref, time.Second); errors.Is(err, ErrNoKey) || SW(err) != uint16(sw) {
				t.Errorf("reference %02x, %04X: %v, want the status word", ref, uint16(sw), err)
			}
		}
	}
	c := New(answers(0x6A88))
	_, mgmt := c.ManagementKey(time.Second)
	_, cert := c.Certificate(ObjectAttestation, time.Second)
	_, att := c.Attest(0x90, time.Second)
	_, sign := c.Sign(0x90, AlgECCP384, make([]byte, 48), time.Second)
	_, gen := c.Generate(0x90, AlgECCP384, PINOnce, TouchNever, time.Second)
	for want, err := range map[string]error{
		"piv: GET METADATA of the management key: the card answered 6A88": mgmt,
		"piv: GET DATA of object 5FFF01: the card answered 6A88":          cert,
		"piv: ATTEST of slot 90: the card answered 6A88":                  att,
		"piv: GENERAL AUTHENTICATE with slot 90: the card answered 6A88":  sign,
		"piv: GENERATE in slot 90: the card answered 6A88":                gen,
		"piv: VERIFY: the card answered 6A88":                             c.Verify([]byte("000000"), time.Second),
	} {
		if errors.Is(err, ErrNoKey) || err == nil || err.Error() != want {
			t.Errorf("got %v, want %q", err, want)
		}
	}
}
