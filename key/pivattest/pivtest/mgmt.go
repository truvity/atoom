package pivtest

import (
	"bytes"
	"crypto/aes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
)

// The management key (the reference 9B): its authentication by GENERAL AUTHENTICATE in two steps (a witness, then a challenge), SET
// MANAGEMENT KEY and its metadata.

// The algorithms of a management key, as P1 of GENERAL AUTHENTICATE and the first byte of SET MANAGEMENT KEY name them.
const (
	AlgAES128 byte = 0x08
	AlgAES192 byte = 0x0A
	AlgAES256 byte = 0x0C
)

const refMgmt = 0x9B

// DefaultManagementKey is the factory management key, 01 02 03 04 05 06 07 08 three times (24 bytes, AES-192 from firmware 5.7).
var DefaultManagementKey = []byte{1, 2, 3, 4, 5, 6, 7, 8, 1, 2, 3, 4, 5, 6, 7, 8, 1, 2, 3, 4, 5, 6, 7, 8}

// mgmtKey is the management key of the card.
type mgmtKey struct {
	alg       byte
	value     []byte
	isDefault bool
	touch     bool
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

func newMgmtKey(given []byte, alg byte, touch bool) mgmtKey {
	if alg == 0 {
		alg = AlgAES192
	}
	if keyLen(alg) == 0 {
		panic(fmt.Sprintf("pivtest: the management key algorithm %02X is not AES-128, AES-192 or AES-256", alg))
	}
	k := mgmtKey{alg: alg, value: append([]byte(nil), DefaultManagementKey...), isDefault: true, touch: touch}
	if len(given) > 0 {
		k.value, k.isDefault = append([]byte(nil), given...), false
	}
	if len(k.value) != keyLen(alg) {
		panic(fmt.Sprintf("pivtest: a management key of algorithm %02X is %d bytes", alg, keyLen(alg)))
	}
	return k
}

// Format prints the algorithm and the flags, and not the value, for every verb.
func (k mgmtKey) Format(f fmt.State, _ rune) {
	_, _ = f.Write(fmt.Appendf(nil, "mgmtKey{value not shown, algorithm %02X, default %t, touch %t}", k.alg, k.isDefault, k.touch))
}

// encrypt is one block of AES under the management key.
func (k *mgmtKey) encrypt(block []byte) []byte {
	b, err := aes.NewCipher(k.value)
	if err != nil {
		panic("pivtest: " + err.Error()) // the length was checked when the key was set
	}
	out := make([]byte, len(block))
	b.Encrypt(out, block)
	return out
}

// draw makes the next witness: one AES block made from a counter, not from randomness, so that the card stays deterministic (assumed: R43).
func (c *state) draw() []byte {
	c.drawn++
	sum := sha256.Sum256(binary.BigEndian.AppendUint32([]byte("pivtest witness"), c.drawn))
	return sum[:aes.BlockSize]
}

// authenticateMgmt is the mutual authentication with the management key: GENERAL AUTHENTICATE with P1 the key's algorithm and P2 9B.
// First 7C { 80 00 }: the card answers 7C { 80 <the witness, encrypted> }. Then, in the next command, 7C { 80 <the witness, decrypted>,
// 81 <a challenge> }: the card checks the witness and answers 7C { 82 <the challenge, encrypted> }, and the key is authenticated for the
// session. A wrong witness is 6982 and leaves the key not authenticated; there is no counter of tries. A management key that needs a touch
// waits for it at the second step, before the witness is checked (assumed: R40, R43).
func (c *state) authenticateMgmt(cmd *command, items map[byte][]byte, witness []byte) reply {
	if cmd.p1 != c.mgmt.alg {
		return status(swWrongP1P2) // assumed: R42
	}
	given, hasWitness := items[0x80]
	challenge, hasChallenge := items[0x81]
	switch {
	case hasWitness && len(given) == 0 && !hasChallenge && len(items) == 1:
		c.authed = false
		w := c.draw()
		c.witness = w
		return reply{data: tlv(0x7C, tlv(0x80, c.mgmt.encrypt(w))), sw: swOK}
	case hasWitness && hasChallenge && len(items) == 2 && len(given) == aes.BlockSize && len(challenge) == aes.BlockSize:
	default:
		c.authed = false
		return status(swWrongData) // assumed: R42
	}
	c.authed = false
	if witness == nil {
		return status(swSecurity) // no witness was asked for by the command right before (assumed: R43)
	}
	r := reply{sw: swOK}
	if c.mgmt.touch {
		touched, wait := c.touch()
		r.wait = wait
		if !touched {
			r.sw = swSecurity
			return r
		}
	}
	if !bytes.Equal(given, witness) {
		r.sw = swSecurity
		return r
	}
	c.authed = true
	r.data = tlv(0x7C, tlv(0x82, c.mgmt.encrypt(challenge)))
	return r
}

// setManagementKey is SET MANAGEMENT KEY: 00 FF FF FF (no touch) or FF FE (a touch), and the data <algorithm> 9B <length> <key>. It needs
// the management key authenticated in this session.
func (c *state) setManagementKey(cmd *command) reply {
	if cmd.p1 != 0xFF || (cmd.p2 != 0xFF && cmd.p2 != 0xFE) {
		return status(swWrongP1P2) // assumed: R8
	}
	if !c.authed {
		return status(swSecurity)
	}
	d := cmd.data
	if len(d) < 3 || d[1] != refMgmt || int(d[2]) != len(d)-3 || keyLen(d[0]) == 0 || keyLen(d[0]) != len(d)-3 {
		return status(swWrongData) // assumed: R42
	}
	c.mgmt = mgmtKey{alg: d[0], value: append([]byte(nil), d[3:]...), touch: cmd.p2 == 0xFE}
	return status(swOK)
}

// mgmtMetadata is GET METADATA of the management key: the algorithm, the policy (no PIN policy, which is 00, and the touch policy) and the
// default flag.
func (c *state) mgmtMetadata() reply {
	touch, def := touchNever, byte(0)
	if c.mgmt.touch {
		touch = touchAlways
	}
	if c.mgmt.isDefault {
		def = 1
	}
	return reply{sw: swOK, data: bytes.Join([][]byte{
		tlv(tagAlgorithm, []byte{c.mgmt.alg}),
		tlv(tagPolicy, []byte{0x00, touch}), // assumed: R42 (the PIN policy byte of a management key)
		tlv(tagIsDefault, []byte{def}),
	}, nil)}
}
