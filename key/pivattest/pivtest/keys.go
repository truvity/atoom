package pivtest

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
)

// The keys of the slots: GENERATE ASYMMETRIC KEY PAIR, a signature and a key agreement by GENERAL AUTHENTICATE, ATTEST and the metadata of
// a slot. Elliptic-curve keys only: RSA is not part of this card.

// The algorithms of a slot key, as GENERATE and GENERAL AUTHENTICATE name them.
const (
	AlgECCP256 byte = 0x11
	AlgECCP384 byte = 0x14
)

// The PIN policies and the touch policies, as GENERATE takes them and the metadata and the attestation state them.
const (
	PINNever    byte = 0x01
	PINOnce     byte = 0x02
	PINAlways   byte = 0x03
	TouchNever  byte = 0x01
	TouchAlways byte = 0x02
	TouchCached byte = 0x03

	touchNever  = TouchNever
	touchAlways = TouchAlways
)

// Statement is what the card states of the key of a slot when ATTEST asks for its certificate: Options.Attest turns it into one.
type Statement struct {
	Slot      byte             // 9A, 9C, 9D, 9E or 82 to 95
	Algorithm byte             // AlgECCP256 or AlgECCP384
	PublicKey crypto.PublicKey // an *ecdsa.PublicKey
	PIN       byte             // PINNever, PINOnce or PINAlways
	Touch     byte             // TouchNever, TouchAlways or TouchCached
	Firmware  [3]byte          // the card's
	Serial    uint32           // the card's
}

// slotKey is the key of one slot: always generated on the card (an imported key is never accepted: INS FE is on the tripwire).
type slotKey struct {
	alg        byte
	pin, touch byte
	priv       *ecdsa.PrivateKey
}

// Format prints the algorithm and the policies, and not the key, for every verb.
func (k slotKey) Format(f fmt.State, _ rune) {
	_, _ = f.Write(fmt.Appendf(nil, "slotKey{key not shown, algorithm %02X, PIN %02X, touch %02X}", k.alg, k.pin, k.touch))
}

// point is the public key as GENERATE and GET METADATA give it: the uncompressed SEC1 point.
func (k *slotKey) point() []byte {
	pub, err := k.priv.PublicKey.ECDH()
	if err != nil {
		panic("pivtest: " + err.Error())
	}
	return pub.Bytes()
}

func (k *slotKey) size() int {
	if k.alg == AlgECCP256 {
		return 32
	}
	return 48
}

// slotObject is the certificate object of a key slot, and 0 for a byte that is no key slot.
func slotObject(slot byte) uint32 {
	switch {
	case slot == 0x9A:
		return ObjectSlot9A
	case slot == 0x9C:
		return ObjectSlot9C
	case slot == 0x9D:
		return ObjectSlot9D
	case slot == 0x9E:
		return ObjectSlot9E
	case slot >= 0x82 && slot <= 0x95:
		return ObjectRetired1 + uint32(slot-0x82)
	}
	return 0
}

// defaultPIN is the PIN policy of a key made with none named: never for 9E, always for 9C, once for the others (the vendor's defaults).
func defaultPIN(slot byte) byte {
	switch slot {
	case 0x9E:
		return PINNever
	case 0x9C:
		return PINAlways
	}
	return PINOnce
}

// derive makes the private key of the next key the card generates: a scalar from a hash of the serial, the slot and a counter, not from
// randomness, so that the same card and the same commands make the same keys (assumed: R44).
func (c *state) derive(slot, alg byte) *ecdsa.PrivateKey {
	curve, n := elliptic.P384(), 48
	if alg == AlgECCP256 {
		curve, n = elliptic.P256(), 32
	}
	for {
		c.made++
		seed := binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32([]byte("pivtest key"), c.serial), c.made)
		seed = append(seed, slot)
		a := sha256.Sum256(seed)
		b := sha256.Sum256(a[:])
		raw := append(a[:], b[:]...)[:n]
		if k, err := ecdsa.ParseRawPrivateKey(curve, raw); err == nil {
			return k
		}
	}
}

// items reads the inside of a 7C template: each tag once, in any order. ok is false for anything else.
func items(data []byte, tag uint32) (map[byte][]byte, bool) {
	t, v, rest, ok := readTLV(data)
	if !ok || t != tag || len(rest) != 0 {
		return nil, false
	}
	out := map[byte][]byte{}
	for len(v) > 0 {
		it, iv, more, ok := readTLV(v)
		if !ok || it > 0xFF {
			return nil, false
		}
		if _, dup := out[byte(it)]; dup {
			return nil, false
		}
		out[byte(it)] = iv
		v = more
	}
	return out, true
}

// generate is GENERATE ASYMMETRIC KEY PAIR: 00 47 00 <slot> and AC { 80 <algorithm>, [AA <PIN policy>], [AB <touch policy>] }. It needs the
// management key authenticated in this session, makes a new key in the slot (a key that was there is gone) and answers 7F49 { 86 <the
// point> }.
func (c *state) generate(cmd *command) reply {
	if cmd.p1 != 0 || slotObject(cmd.p2) == 0 {
		return status(swWrongP1P2) // assumed: R42
	}
	if !c.authed {
		return status(swSecurity)
	}
	it, ok := items(cmd.data, 0xAC)
	alg := it[0x80]
	if !ok || len(alg) != 1 || (alg[0] != AlgECCP256 && alg[0] != AlgECCP384) {
		return status(swWrongData) // RSA and the other algorithms are not part of this card (assumed: R42)
	}
	k := &slotKey{alg: alg[0], pin: defaultPIN(cmd.p2), touch: TouchNever}
	for tag, v := range it {
		switch tag {
		case 0x80:
		case 0xAA:
			if len(v) != 1 || v[0] < PINNever || v[0] > PINAlways {
				return status(swWrongData) // assumed: R42
			}
			k.pin = v[0]
		case 0xAB:
			if len(v) != 1 || v[0] < TouchNever || v[0] > TouchCached {
				return status(swWrongData) // assumed: R42
			}
			k.touch = v[0]
		default:
			return status(swWrongData) // assumed: R42
		}
	}
	k.priv = c.derive(cmd.p2, k.alg)
	c.slots[cmd.p2] = k
	return reply{data: tlv(0x7F49, tlv(0x86, k.point())), sw: swOK}
}

// generalAuthenticate is GENERAL AUTHENTICATE: the management key (P2 9B), or a signature (7C { 82 00, 81 <digest> }) or a key agreement
// (7C { 82 00, 85 <the peer's point> }) with the key of a slot, P1 its algorithm. The key of a slot is used only when its PIN policy is
// met (once: the PIN verified in this session; always: the PIN verified by the command right before, assumed: R41) and, for a touch
// policy other than never, after a touch (assumed: R40; a cached touch is asked for each use too). The answer is 7C { 82 <the signature
// in DER, or the shared secret> }.
func (c *state) generalAuthenticate(cmd *command, justPIN bool, witness []byte) reply {
	it, ok := items(cmd.data, 0x7C)
	if !ok {
		return status(swWrongData) // assumed: R42
	}
	if cmd.p2 == refMgmt {
		return c.authenticateMgmt(cmd, it, witness)
	}
	if slotObject(cmd.p2) == 0 {
		return status(swRefNotFound) // assumed: R42
	}
	k, found := c.slots[cmd.p2]
	if !found {
		return status(swNotFound) // assumed: R42
	}
	if cmd.p1 != k.alg {
		return status(swWrongP1P2) // assumed: R42
	}
	resp, hasResp := it[0x82]
	digest, isSign := it[0x81]
	peer, isAgree := it[0x85]
	if !hasResp || len(resp) != 0 || len(it) != 2 || isSign == isAgree {
		return status(swWrongData) // assumed: R42
	}
	if (isSign && len(digest) != k.size()) || (isAgree && len(peer) != 1+2*k.size()) {
		return status(swWrongData) // a digest of another length than the curve's (assumed: R45)
	}
	switch k.pin {
	case PINOnce:
		if !c.verified {
			return status(swSecurity)
		}
	case PINAlways:
		if !justPIN {
			return status(swSecurity) // assumed: R41
		}
	}
	r := reply{sw: swOK}
	if k.touch != TouchNever {
		touched, wait := c.touch()
		r.wait = wait
		if !touched {
			r.sw = swSecurity // assumed: R40
			return r
		}
	}
	var out []byte
	if isSign {
		// The nonce is Go's own: since Go 1.26 an ECDSA signature draws it from the system, whatever reader is passed, so the bytes of a
		// signature differ from run to run. Nothing decides on them; a test verifies a signature and never compares it.
		sig, err := ecdsa.SignASN1(nil, k.priv, digest)
		if err != nil {
			return status(swWrongData)
		}
		out = sig
	} else {
		curve := ecdh.P384()
		if k.alg == AlgECCP256 {
			curve = ecdh.P256()
		}
		pub, err := curve.NewPublicKey(peer)
		if err != nil {
			return status(swWrongData) // a point that is not on the curve (assumed: R42)
		}
		mine, err := k.priv.ECDH()
		if err != nil {
			return status(swWrongData)
		}
		secret, err := mine.ECDH(pub)
		if err != nil {
			return status(swWrongData)
		}
		out = secret
	}
	r.data = tlv(0x7C, tlv(0x82, out))
	return r
}

// attestSlot is ATTEST: 00 F9 <slot> 00. It answers the certificate that Options.Attest makes of what the card states of the key: 6A82
// for a slot with no key, and for a card that has no Options.Attest (assumed: R46).
func (c *state) attestSlot(cmd *command) reply {
	if cmd.p2 != 0 || slotObject(cmd.p1) == 0 {
		return status(swWrongP1P2) // assumed: R42
	}
	if len(cmd.data) != 0 {
		return status(swWrongLength) // assumed: R8
	}
	k, found := c.slots[cmd.p1]
	if !found || c.attest == nil {
		return status(swNotFound) // assumed: R46
	}
	pub := k.priv.PublicKey
	der := c.attest(Statement{Slot: cmd.p1, Algorithm: k.alg, PublicKey: &pub, PIN: k.pin, Touch: k.touch, Firmware: c.fw, Serial: c.serial})
	if len(der) == 0 {
		return status(swNotFound) // assumed: R46
	}
	return reply{data: bytes.Clone(der), sw: swOK}
}

// slotMetadata is GET METADATA of a key slot: the algorithm, the policies, the origin (generated) and the public key, or 6A88 for a
// slot with no key (measured on a card of firmware 5.8.0).
func (c *state) slotMetadata(slot byte) reply {
	k, found := c.slots[slot]
	if !found {
		return status(swRefNotFound)
	}
	return reply{sw: swOK, data: bytes.Join([][]byte{
		tlv(tagAlgorithm, []byte{k.alg}),
		tlv(tagPolicy, []byte{k.pin, k.touch}),
		tlv(tagOrigin, []byte{0x01}),
		tlv(tagPublic, tlv(0x86, k.point())),
	}, nil)}
}
