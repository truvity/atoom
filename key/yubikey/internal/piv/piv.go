// Package piv speaks the PIV application of a YubiKey over a reader that moves one command APDU and one response APDU at a time (the
// ccid.Reader of key/usbccid): the commands the driver key/yubikey sends, their encoding, and the reading of their answers and status
// words. It knows no purpose, no policy of a host and no PIN memory: it builds bytes, sends them and reads the answer.
//
// What it sends, and nothing else: SELECT, GET VERSION, GET SERIAL, VERIFY (with the PIN, empty to read the counter, and with P1 FF to end
// the verification), GET METADATA, GET DATA of a certificate object, GET RESPONSE, GENERAL AUTHENTICATE (the management key, a signature
// and a key agreement), GENERATE ASYMMETRIC KEY PAIR and ATTEST. It never sends the reset of the application (INS FB), the setting of the
// retry counters (INS FA) or an import of a key (INS FE), and has no function that could.
package piv

import (
	"bytes"
	"crypto/aes"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"time"
)

// Transmitter moves one command APDU to the card and returns its response APDU, the data and the two status bytes, within the budget.
// *ccid.Reader is one.
type Transmitter interface {
	Transmit(apdu []byte, budget time.Duration) ([]byte, error)
}

// The status words the driver reads.
const (
	SWOK            = 0x9000
	SWSecurity      = 0x6982 // security status not satisfied: no PIN, no management key, no touch, a wrong management key
	SWBlocked       = 0x6983
	SWNotFound      = 0x6A82
	SWWrongData     = 0x6A80
	SWNoReference   = 0x6A88 // referenced data not found
	swMore          = 0x61   // SW1 of "more data waits": SW2 bytes, 00 for 256 or more
	swTriesLeftMask = 0xFFF0 // 63Cx
	swTriesLeft     = 0x63C0
)

// StatusError is an answer whose status word is not 9000. It holds the status word and the command that got it (its name and the slot
// or object it names), and never a byte of a command's or an answer's data.
type StatusError struct {
	SW      uint16
	Command string
}

func (e *StatusError) Error() string {
	return fmt.Sprintf("piv: %s: the card answered %04X", e.Command, e.SW)
}

// commandName names a command for an error: the instruction and the reference, which are not secret. Of the data only the id of an
// object is read.
func commandName(ins, p1, p2 byte, data []byte) string {
	switch ins {
	case 0xA4:
		return "SELECT"
	case 0xFD:
		return "GET VERSION"
	case 0xF8:
		return "GET SERIAL"
	case 0x20:
		return "VERIFY"
	case 0xF7:
		if p2 == refManagement {
			return "GET METADATA of the management key"
		}
		return fmt.Sprintf("GET METADATA of slot %02x", p2)
	case 0xCB:
		if len(data) == 5 {
			return fmt.Sprintf("GET DATA of object %X", data[2:])
		}
		return "GET DATA"
	case 0x87:
		if p2 == refManagement {
			return "GENERAL AUTHENTICATE with the management key"
		}
		return fmt.Sprintf("GENERAL AUTHENTICATE with slot %02x", p2)
	case 0x47:
		return fmt.Sprintf("GENERATE in slot %02x", p2)
	case 0xF9:
		return fmt.Sprintf("ATTEST of slot %02x", p1)
	}
	return fmt.Sprintf("INS %02X", ins)
}

// refManagement is the reference of the management key.
const refManagement = 0x9B

// keySlot says that a reference is a slot that holds a key pair of a user: 9a, 9c, 9d, 9e and the retired slots 82 to 95.
func keySlot(ref byte) bool {
	switch ref {
	case 0x9A, 0x9C, 0x9D, 0x9E:
		return true
	}
	return ref >= 0x82 && ref <= 0x95
}

// SW returns the status word of err when it is a *StatusError, and 0 otherwise.
func SW(err error) uint16 {
	var se *StatusError
	if errors.As(err, &se) {
		return se.SW
	}
	return 0
}

// ErrMalformed is an answer that is not the shape the command expects.
var ErrMalformed = errors.New("piv: the answer of the card is malformed")

// MaxResponse is the most data one answer may collect over GET RESPONSE: a certificate object and its wrapping fit with room to spare.
const MaxResponse = 16 << 10

// Card sends the commands of the PIV application through a Transmitter. It is not safe for concurrent use: the driver holds one call
// at a time.
type Card struct {
	t Transmitter
}

// New returns a Card over the Transmitter.
func New(t Transmitter) *Card { return &Card{t: t} }

// do sends one command: CLA 00 (chained with CLA 10 when the data is longer than 255 bytes), the data and Le 00, and reads the whole
// answer, following 61xx with GET RESPONSE. A status word other than 9000 is a *StatusError. budget bounds each exchange with the card.
func (c *Card) do(ins, p1, p2 byte, data []byte, budget time.Duration) ([]byte, error) {
	name := commandName(ins, p1, p2, data)
	for len(data) > 255 {
		resp, err := c.t.Transmit(apdu(0x10, ins, p1, p2, data[:255], false), budget)
		if err != nil {
			return nil, err
		}
		if sw, _ := split(resp); sw != SWOK {
			return nil, &StatusError{SW: sw, Command: name}
		}
		data = data[255:]
	}
	resp, err := c.t.Transmit(apdu(0x00, ins, p1, p2, data, true), budget)
	if err != nil {
		return nil, err
	}
	var out []byte
	for {
		sw, body := split(resp)
		if len(out)+len(body) > MaxResponse {
			return nil, ErrMalformed
		}
		out = append(out, body...)
		if sw>>8 != swMore {
			if sw != SWOK {
				return nil, &StatusError{SW: sw, Command: name}
			}
			return out, nil
		}
		resp, err = c.t.Transmit([]byte{0x00, 0xC0, 0x00, 0x00, 0x00}, budget)
		if err != nil {
			return nil, err
		}
	}
}

// apdu builds a short command APDU: the header, Lc and the data when there is data, and Le 00 when an answer is expected.
func apdu(cla, ins, p1, p2 byte, data []byte, le bool) []byte {
	b := []byte{cla, ins, p1, p2}
	if len(data) > 0 {
		b = append(b, byte(len(data))) //nolint:gosec // do splits the data in parts of 255 octets at most
		b = append(b, data...)
	}
	if le {
		b = append(b, 0x00)
	}
	return b
}

func split(resp []byte) (uint16, []byte) {
	if len(resp) < 2 {
		return 0, nil
	}
	n := len(resp) - 2
	return binary.BigEndian.Uint16(resp[n:]), resp[:n]
}

// aid is the AID of the PIV application.
var aid = []byte{0xA0, 0x00, 0x00, 0x03, 0x08}

// Select selects the PIV application.
func (c *Card) Select(budget time.Duration) error {
	_, err := c.do(0xA4, 0x04, 0x00, aid, budget)
	return err
}

// Version is GET VERSION: major, minor, patch.
func (c *Card) Version(budget time.Duration) ([3]byte, error) {
	b, err := c.do(0xFD, 0, 0, nil, budget)
	if err != nil {
		return [3]byte{}, err
	}
	if len(b) != 3 {
		return [3]byte{}, ErrMalformed
	}
	return [3]byte{b[0], b[1], b[2]}, nil
}

// Serial is GET SERIAL.
func (c *Card) Serial(budget time.Duration) (uint32, error) {
	b, err := c.do(0xF8, 0, 0, nil, budget)
	if err != nil {
		return 0, err
	}
	if len(b) != 4 {
		return 0, ErrMalformed
	}
	return binary.BigEndian.Uint32(b), nil
}

// PINError is a PIN that the card refused: Retries is what is left (0: the PIN is blocked).
type PINError struct{ Retries int }

func (e *PINError) Error() string {
	return fmt.Sprintf("piv: the card refused the PIN, %d tries left", e.Retries)
}

// PINStatus is the empty VERIFY: it sends no PIN and spends no try. verified is true when the PIN is verified in this session; otherwise
// retries is the count of tries left (0: blocked).
func (c *Card) PINStatus(budget time.Duration) (retries int, verified bool, err error) {
	_, err = c.do(0x20, 0x00, 0x80, nil, budget)
	sw := SW(err)
	switch {
	case err == nil:
		return 0, true, nil
	case sw&swTriesLeftMask == swTriesLeft:
		return int(sw & 0x0F), false, nil
	case sw == SWBlocked:
		return 0, false, nil
	}
	return 0, false, err
}

// Verify sends the PIN once, padded with FF to 8 bytes. A refused PIN is a *PINError. The padded copy is cleared before it returns.
func (c *Card) Verify(pin []byte, budget time.Duration) error {
	if len(pin) < 6 || len(pin) > 8 {
		return errors.New("piv: a PIN is 6 to 8 bytes")
	}
	block := bytes.Repeat([]byte{0xFF}, 8)
	copy(block, pin)
	defer clear(block)
	cmd := apdu(0x00, 0x20, 0x00, 0x80, block, false)
	defer clear(cmd)
	resp, err := c.t.Transmit(cmd, budget)
	if err != nil {
		return err
	}
	sw, _ := split(resp)
	switch {
	case sw == SWOK:
		return nil
	case sw&swTriesLeftMask == swTriesLeft:
		return &PINError{Retries: int(sw & 0x0F)}
	case sw == SWBlocked:
		return &PINError{Retries: 0}
	}
	return &StatusError{SW: sw, Command: "VERIFY"}
}

// EndVerification is VERIFY with P1 FF: the card forgets that the PIN was verified. No try is spent.
func (c *Card) EndVerification(budget time.Duration) error {
	_, err := c.do(0x20, 0xFF, 0x80, nil, budget)
	return err
}

// The algorithms of a key and of a management key, as the card names them.
const (
	AlgECCP256 byte = 0x11
	AlgECCP384 byte = 0x14
	AlgAES128  byte = 0x08
	AlgAES192  byte = 0x0A
	AlgAES256  byte = 0x0C
)

// The policies, as the card names them.
const (
	PINNever    byte = 0x01
	PINOnce     byte = 0x02
	PINAlways   byte = 0x03
	TouchNever  byte = 0x01
	TouchAlways byte = 0x02
	TouchCached byte = 0x03
)

// Metadata is what GET METADATA states of the key of a slot.
type Metadata struct {
	Algorithm  byte
	PIN, Touch byte
	Generated  bool   // the origin: true for a key generated on the card, false for an imported one
	Point      []byte // the public key, the uncompressed point
}

// ErrNoKey is a slot that holds no key.
var ErrNoKey = errors.New("piv: the slot holds no key")

// SlotMetadata is GET METADATA of a key slot. A slot with no key is ErrNoKey: a card of firmware 5.8.0 answers it with 6A88
// (referenced data not found; measured), and 6A82 is accepted too. Only here, and only for a key slot, do these words mean an empty slot:
// for another command or reference they stay errors. The driver writes a slot only when it is ErrNoKey.
func (c *Card) SlotMetadata(slot byte, budget time.Duration) (Metadata, error) {
	b, err := c.do(0xF7, 0x00, slot, nil, budget)
	if sw := SW(err); keySlot(slot) && (sw == SWNoReference || sw == SWNotFound) {
		return Metadata{}, ErrNoKey
	}
	if err != nil {
		return Metadata{}, err
	}
	tags, err := readAll(b)
	if err != nil {
		return Metadata{}, err
	}
	alg, pol, origin, pub := tags[0x01], tags[0x02], tags[0x03], tags[0x04]
	if len(alg) != 1 || len(pol) != 2 || len(origin) != 1 {
		return Metadata{}, ErrMalformed
	}
	m := Metadata{Algorithm: alg[0], PIN: pol[0], Touch: pol[1], Generated: origin[0] == 0x01}
	if len(pub) > 0 {
		inner, err := readAll(pub)
		if err != nil {
			return Metadata{}, err
		}
		m.Point = inner[0x86]
	}
	return m, nil
}

// ManagementKeyMetadata is what GET METADATA states of the management key.
type ManagementKeyMetadata struct {
	Algorithm byte
	Touch     bool
	Default   bool
}

// ManagementKey is GET METADATA of the management key (firmware 5.3 and later).
func (c *Card) ManagementKey(budget time.Duration) (ManagementKeyMetadata, error) {
	b, err := c.do(0xF7, 0x00, 0x9B, nil, budget)
	if err != nil {
		return ManagementKeyMetadata{}, err
	}
	tags, err := readAll(b)
	if err != nil {
		return ManagementKeyMetadata{}, err
	}
	alg, pol, def := tags[0x01], tags[0x02], tags[0x05]
	if len(alg) != 1 || len(pol) != 2 || len(def) != 1 {
		return ManagementKeyMetadata{}, ErrMalformed
	}
	return ManagementKeyMetadata{Algorithm: alg[0], Touch: pol[1] == TouchAlways || pol[1] == TouchCached, Default: def[0] == 1}, nil
}

// ErrCardNotAuthentic is a card whose answer to the driver's challenge is not the challenge encrypted under the management key: it does
// not hold the key it was just authenticated with.
var ErrCardNotAuthentic = errors.New("piv: the card's answer to the challenge is not under the management key")

// Authenticate runs the mutual authentication with the management key: the card's witness, decrypted and sent back with a challenge of
// the driver's, and the card's answer to that challenge checked. A refusal of the second step is a *StatusError (6982: the key is wrong,
// or a touch was not given). The key is never sent. budget bounds the second step, which waits for a touch when the key needs one.
func (c *Card) Authenticate(alg byte, key []byte, budget time.Duration) error {
	if keyLen(alg) == 0 || len(key) != keyLen(alg) {
		return errors.New("piv: the management key is not of its algorithm's length")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return err
	}
	b, err := c.do(0x87, alg, 0x9B, tlv(0x7C, tlv(0x80)), budget)
	if err != nil {
		return err
	}
	it, err := readOne(b, 0x7C)
	if err != nil || len(it[0x80]) != aes.BlockSize {
		return ErrMalformed
	}
	witness := make([]byte, aes.BlockSize)
	block.Decrypt(witness, it[0x80])
	defer clear(witness)
	challenge := make([]byte, aes.BlockSize)
	if _, err := rand.Read(challenge); err != nil {
		return err
	}
	b, err = c.do(0x87, alg, 0x9B, tlv(0x7C, tlv(0x80, witness), tlv(0x81, challenge)), budget)
	if err != nil {
		return err
	}
	it, err = readOne(b, 0x7C)
	if err != nil || len(it[0x82]) != aes.BlockSize {
		return ErrMalformed
	}
	want := make([]byte, aes.BlockSize)
	block.Encrypt(want, challenge)
	if subtle.ConstantTimeCompare(want, it[0x82]) != 1 {
		return ErrCardNotAuthentic
	}
	return nil
}

func keyLen(alg byte) int {
	switch alg {
	case AlgAES128:
		return 16
	case AlgAES192:
		return 24
	case AlgAES256:
		return 32
	}
	return 0
}

// Generate is GENERATE ASYMMETRIC KEY PAIR with the policies named, and returns the point of the new key. It needs the management key
// authenticated in this session.
func (c *Card) Generate(slot, alg, pin, touch byte, budget time.Duration) ([]byte, error) {
	b, err := c.do(0x47, 0x00, slot, tlv(0xAC, tlv(0x80, []byte{alg}), tlv(0xAA, []byte{pin}), tlv(0xAB, []byte{touch})), budget)
	if err != nil {
		return nil, err
	}
	t, v, rest, ok := readTLV(b)
	if !ok || t != 0x7F49 || len(rest) != 0 {
		return nil, ErrMalformed
	}
	inner, err := readAll(v)
	if err != nil || len(inner[0x86]) == 0 {
		return nil, ErrMalformed
	}
	return inner[0x86], nil
}

// Sign signs a digest with the key of a slot: the signature in DER. budget bounds the exchange, which waits for a touch when the key needs
// one.
func (c *Card) Sign(slot, alg byte, digest []byte, budget time.Duration) ([]byte, error) {
	return c.authenticateSlot(slot, alg, 0x81, digest, budget)
}

// Agree derives the shared secret of the key of a slot with a peer's uncompressed point.
func (c *Card) Agree(slot, alg byte, point []byte, budget time.Duration) ([]byte, error) {
	return c.authenticateSlot(slot, alg, 0x85, point, budget)
}

func (c *Card) authenticateSlot(slot, alg byte, tag uint32, value []byte, budget time.Duration) ([]byte, error) {
	b, err := c.do(0x87, alg, slot, tlv(0x7C, tlv(0x82), tlv(tag, value)), budget)
	if err != nil {
		return nil, err
	}
	it, err := readOne(b, 0x7C)
	if err != nil || len(it[0x82]) == 0 {
		return nil, ErrMalformed
	}
	return it[0x82], nil
}

// Attest is ATTEST of a slot: the certificate, DER, that the card's attestation key made for the slot's key. A slot with no generated key
// is a *StatusError.
func (c *Card) Attest(slot byte, budget time.Duration) ([]byte, error) {
	return c.do(0xF9, slot, 0x00, nil, budget)
}

// ObjectAttestation is the data object of the card's attestation certificate (slot f9).
const ObjectAttestation uint32 = 0x5FFF01

// Certificate is GET DATA of a certificate object: the DER certificate inside 53 { 70 <DER>, 71 <info>, ... }. An object that is not
// there is a *StatusError 6A82; a compressed certificate (71 01) is refused as malformed.
func (c *Card) Certificate(id uint32, budget time.Duration) ([]byte, error) {
	b, err := c.do(0xCB, 0x3F, 0xFF, []byte{0x5C, 0x03, byte(id >> 16), byte(id >> 8), byte(id)}, budget) //nolint:gosec // an object id is three octets
	if err != nil {
		return nil, err
	}
	t, v, _, ok := readTLV(b)
	if !ok || t != 0x53 {
		return nil, ErrMalformed
	}
	inner, err := readAll(v)
	if err != nil || len(inner[0x70]) == 0 {
		return nil, ErrMalformed
	}
	if info, ok := inner[0x71]; ok && (len(info) != 1 || info[0] != 0x00) {
		return nil, ErrMalformed
	}
	return inner[0x70], nil
}
