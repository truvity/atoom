package pivtest

import (
	"bytes"
	"crypto/aes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/sha512"
	"fmt"
	"strings"
	"testing"
	"time"
)

// exchange sends one APDU and allows a wait; it returns the data, the status word and the wait.
func exchange(t testing.TB, c *Card, apdu []byte) ([]byte, uint16, time.Duration) {
	t.Helper()
	resp, wait := c.Exchange(apdu)
	if len(resp) < 2 {
		t.Fatalf("response %x is shorter than a status word", resp)
	}
	n := len(resp) - 2
	return resp[:n], uint16(resp[n])<<8 | uint16(resp[n+1]), wait
}

// authStep1 asks for the witness; authStep2 answers it with the key and a challenge.
func authStep1(alg byte) []byte {
	return short(0, insGenAuth, alg, refMgmt, tlv(0x7C, tlv(0x80)), 0)
}

func authStep2(alg byte, witness, challenge []byte) []byte {
	return short(0, insGenAuth, alg, refMgmt, tlv(0x7C, tlv(0x80, witness), tlv(0x81, challenge)), 0)
}

// authenticate runs the mutual authentication with key and returns the status word of the second step and its wait.
func authenticate(t testing.TB, c *Card, alg byte, key []byte) (uint16, time.Duration) {
	t.Helper()
	data, sw, _ := exchange(t, c, authStep1(alg))
	if sw != swOK {
		return sw, 0
	}
	it, ok := items(data, 0x7C)
	if !ok || len(it[0x80]) != aes.BlockSize {
		t.Fatalf("witness answer %x", data)
	}
	b, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	w := make([]byte, aes.BlockSize)
	b.Decrypt(w, it[0x80])
	challenge := bytes.Repeat([]byte{0x5A}, aes.BlockSize)
	data, sw, wait := exchange(t, c, authStep2(alg, w, challenge))
	if sw != swOK {
		return sw, wait
	}
	it, ok = items(data, 0x7C)
	want := make([]byte, aes.BlockSize)
	b.Encrypt(want, challenge)
	if !ok || !bytes.Equal(it[0x82], want) {
		t.Fatalf("the card's answer to the challenge %x is not the challenge encrypted", data)
	}
	return sw, wait
}

func generateCmd(slot, alg byte, policies ...[]byte) []byte {
	body := tlv(0x80, []byte{alg})
	for _, p := range policies {
		body = append(body, p...)
	}
	return short(0, insGenerate, 0, slot, tlv(0xAC, body), 0)
}

func signCmd(slot, alg byte, digest []byte) []byte {
	return short(0, insGenAuth, alg, slot, tlv(0x7C, tlv(0x82), tlv(0x81, digest)), 0)
}

func agreeCmd(slot, alg byte, point []byte) []byte {
	return short(0, insGenAuth, alg, slot, tlv(0x7C, tlv(0x82), tlv(0x85, point)), 0)
}

// generated makes a key and returns its public key.
func generated(t testing.TB, c *Card, slot, alg byte, policies ...[]byte) *ecdsa.PublicKey {
	t.Helper()
	data, sw, _ := exchange(t, c, generateCmd(slot, alg, policies...))
	if sw != swOK {
		t.Fatalf("GENERATE %02X: SW = %04X", slot, sw)
	}
	tag, v, rest, ok := readTLV(data)
	if !ok || tag != 0x7F49 || len(rest) != 0 {
		t.Fatalf("GENERATE answer %x", data)
	}
	ptag, point, _, ok := readTLV(v)
	if !ok || ptag != 0x86 {
		t.Fatalf("GENERATE answer %x", data)
	}
	curve := elliptic.P384()
	if alg == AlgECCP256 {
		curve = elliptic.P256()
	}
	pub, err := ecdsa.ParseUncompressedPublicKey(curve, point)
	if err != nil {
		t.Fatal(err)
	}
	return pub
}

func sigOf(t testing.TB, data []byte) []byte {
	t.Helper()
	it, ok := items(data, 0x7C)
	if !ok {
		t.Fatalf("answer %x", data)
	}
	return it[0x82]
}

func TestTheManagementKeyAuthenticatesInTwoStepsAndGatesGenerate(t *testing.T) {
	c := newSelected(t, Options{})
	wantSW(t, "GENERATE without the management key", qaSWOf(t, c, generateCmd(0x9A, AlgECCP256)), swSecurity)
	if sw, _ := authenticate(t, c, AlgAES192, DefaultManagementKey); sw != swOK {
		t.Fatalf("the factory key: SW = %04X", sw)
	}
	generated(t, c, 0x9A, AlgECCP256)
	// A new session ends the authentication.
	c.PowerOff()
	c.PowerOn()
	selectPIV(t, c)
	wantSW(t, "GENERATE in a new session", qaSWOf(t, c, generateCmd(0x9A, AlgECCP256)), swSecurity)
	// A wrong key is 6982, and there is no counter: the right one works after it.
	wrong := bytes.Repeat([]byte{7}, 24)
	if sw, wait := authenticate(t, c, AlgAES192, wrong); sw != swSecurity || wait != 0 {
		t.Errorf("a wrong key: SW = %04X, wait %v", sw, wait)
	}
	if sw, _ := authenticate(t, c, AlgAES192, DefaultManagementKey); sw != swOK {
		t.Errorf("the right key after a wrong one: SW = %04X", sw)
	}
	// Another algorithm in P1 is 6A86.
	wantSW(t, "P1 of another algorithm", qaSWOf(t, c, authStep1(AlgAES128)), swWrongP1P2) // assumed: R42
}

func TestTheSecondStepMustFollowTheFirst(t *testing.T) { // assumed: R43
	c := newSelected(t, Options{})
	data, sw, _ := exchange(t, c, authStep1(AlgAES192))
	wantSW(t, "step 1", sw, swOK)
	it, _ := items(data, 0x7C)
	b, _ := aes.NewCipher(DefaultManagementKey)
	w := make([]byte, 16)
	b.Decrypt(w, it[0x80])
	send(t, c, []byte{0, insGetVersion, 0, 0})
	wantSW(t, "step 2 after another command", qaSWOf(t, c, authStep2(AlgAES192, w, make([]byte, 16))), swSecurity)
	wantSW(t, "step 2 with no step 1", qaSWOf(t, c, authStep2(AlgAES192, w, make([]byte, 16))), swSecurity)
	// Two cards with the same options draw the same witnesses (assumed: R43).
	a, z := newSelected(t, Options{}), newSelected(t, Options{})
	wa, _, _ := exchange(t, a, authStep1(AlgAES192))
	wz, _, _ := exchange(t, z, authStep1(AlgAES192))
	if !bytes.Equal(wa, wz) {
		t.Error("the witness is not made from a counter")
	}
	// A first step ends an authentication that had succeeded.
	if sw, _ := authenticate(t, a, AlgAES192, DefaultManagementKey); sw != swOK {
		t.Fatal(sw)
	}
	exchange(t, a, authStep1(AlgAES192))
	wantSW(t, "GENERATE after a new first step", qaSWOf(t, a, generateCmd(0x9A, AlgECCP256)), swSecurity)
}

func TestSetManagementKeyChangesTheKeyAndItsTouch(t *testing.T) {
	c := newSelected(t, Options{})
	next := bytes.Repeat([]byte{0x42}, 32)
	set := short(0, insSetMgmtKey, 0xFF, 0xFE, append([]byte{AlgAES256, refMgmt, 32}, next...), -1)
	wantSW(t, "SET MANAGEMENT KEY without the key", qaSWOf(t, c, set), swSecurity)
	authenticate(t, c, AlgAES192, DefaultManagementKey)
	wantSW(t, "SET MANAGEMENT KEY", qaSWOf(t, c, set), swOK)
	data, sw := send(t, c, metadataCmd(refMgmt))
	wantSW(t, "metadata", sw, swOK)
	if want := []byte{0x01, 0x01, AlgAES256, 0x02, 0x02, 0x00, TouchAlways, 0x05, 0x01, 0x00}; !bytes.Equal(data, want) { // assumed: R42
		t.Errorf("metadata = %x, want %x", data, want)
	}
	// The new key needs a touch: a touch given goes on after its time; none is 6982 after TouchTimeout, and a wrong key is 6982 at once.
	c.Touch(3 * time.Second)
	if sw, wait := authenticate(t, c, AlgAES256, next); sw != swOK || wait != 3*time.Second {
		t.Errorf("with a touch: SW = %04X, wait %v", sw, wait)
	}
	if sw, wait := authenticate(t, c, AlgAES256, next); sw != swSecurity || wait != TouchTimeout { // assumed: R40
		t.Errorf("with no touch: SW = %04X, wait %v", sw, wait)
	}
	c.Touch(time.Second)
	if sw, wait := authenticate(t, c, AlgAES256, bytes.Repeat([]byte{1}, 32)); sw != swSecurity || wait != time.Second { // assumed: R40
		t.Errorf("a wrong key with a touch: SW = %04X, wait %v", sw, wait)
	}
	// The default flag and a key given in the options.
	o := newSelected(t, Options{ManagementKey: bytes.Repeat([]byte{9}, 16), ManagementKeyAlgorithm: AlgAES128})
	data, _ = send(t, o, metadataCmd(refMgmt))
	if want := []byte{0x01, 0x01, AlgAES128, 0x02, 0x02, 0x00, TouchNever, 0x05, 0x01, 0x00}; !bytes.Equal(data, want) {
		t.Errorf("metadata = %x, want %x", data, want)
	}
	data, _ = send(t, newSelected(t, Options{}), metadataCmd(refMgmt))
	if want := []byte{0x01, 0x01, AlgAES192, 0x02, 0x02, 0x00, TouchNever, 0x05, 0x01, 0x01}; !bytes.Equal(data, want) {
		t.Errorf("factory metadata = %x, want %x", data, want)
	}
}

func TestNewRefusesAManagementKeyOfAnotherLength(t *testing.T) {
	for name, o := range map[string]Options{
		"short":                 {ManagementKey: []byte{1, 2, 3}},
		"Triple-DES":            {ManagementKeyAlgorithm: 0x03},
		"AES-128 with 24 bytes": {ManagementKeyAlgorithm: AlgAES128},
	} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("%s: New did not panic", name)
				}
			}()
			New(o)
		}()
	}
	text := fmt.Sprintf("%v %+v", Options{ManagementKey: []byte("secret-management-key-24")}, Options{ManagementKey: []byte("secret-management-key-24")})
	if strings.Contains(text, "secret") {
		t.Errorf("Options print the management key: %s", text)
	}
}

func TestAKeyIsMadeUsedAndStatedWithItsPolicies(t *testing.T) {
	for _, alg := range []byte{AlgECCP256, AlgECCP384} {
		c := newSelected(t, Options{})
		authenticate(t, c, AlgAES192, DefaultManagementKey)
		pub := generated(t, c, 0x90, alg, tlv(0xAA, []byte{PINNever}))
		size := 48
		if alg == AlgECCP256 {
			size = 32
		}
		digest := bytes.Repeat([]byte{3}, size)
		data, sw, wait := exchange(t, c, signCmd(0x90, alg, digest))
		if sw != swOK || wait != 0 {
			t.Fatalf("sign: SW = %04X, wait %v", sw, wait)
		}
		if !ecdsa.VerifyASN1(pub, digest, sigOf(t, data)) {
			t.Error("the signature does not verify")
		}
		// Metadata: algorithm, policies, origin, public key.
		meta, sw := send(t, c, metadataCmd(0x90))
		wantSW(t, "metadata", sw, swOK)
		point, _ := pub.Bytes()
		want := join(tlv(0x01, []byte{alg}), tlv(0x02, []byte{PINNever, TouchNever}), tlv(0x03, []byte{1}), tlv(0x04, tlv(0x86, point)))
		if !bytes.Equal(meta, want) {
			t.Errorf("metadata = %x, want %x", meta, want)
		}
		// A digest of another length is 6A80 (assumed: R45); P1 of the other curve is 6A86 (assumed: R42).
		wantSW(t, "a short digest", qaSWOf(t, c, signCmd(0x90, alg, digest[1:])), swWrongData)
		other := AlgECCP256
		if alg == AlgECCP256 {
			other = AlgECCP384
		}
		wantSW(t, "the other algorithm", qaSWOf(t, c, signCmd(0x90, other, digest)), swWrongP1P2)
		// ECDH agrees with the peer.
		curve := ecdh.P384()
		if alg == AlgECCP256 {
			curve = ecdh.P256()
		}
		peer, err := curve.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		data, sw, _ = exchange(t, c, agreeCmd(0x90, alg, peer.PublicKey().Bytes()))
		wantSW(t, "ECDH", sw, swOK)
		mine, err := pub.ECDH()
		if err != nil {
			t.Fatal(err)
		}
		secret, err := peer.ECDH(mine)
		if err != nil || !bytes.Equal(sigOf(t, data), secret) {
			t.Error("the shared secret is not the peer's")
		}
		bad := peer.PublicKey().Bytes()
		bad[len(bad)-1] ^= 1
		wantSW(t, "ECDH with a point off the curve", qaSWOf(t, c, agreeCmd(0x90, alg, bad)), swWrongData) // assumed: R42
	}
}

func TestTheKeysOfACardAreMadeFromCounters(t *testing.T) { // assumed: R44
	make2 := func() []byte {
		c := newSelected(t, Options{})
		authenticate(t, c, AlgAES192, DefaultManagementKey)
		a := generated(t, c, 0x9A, AlgECCP384)
		b := generated(t, c, 0x9A, AlgECCP384)
		pa, _ := a.Bytes()
		pb, _ := b.Bytes()
		if bytes.Equal(pa, pb) {
			t.Error("a key made again is the same key")
		}
		return append(pa, pb...)
	}
	if !bytes.Equal(make2(), make2()) {
		t.Error("two cards with the same options and commands made other keys")
	}
	other := newSelected(t, Options{Serial: 1})
	authenticate(t, other, AlgAES192, DefaultManagementKey)
	o := generated(t, other, 0x9A, AlgECCP384)
	po, _ := o.Bytes()
	if bytes.Equal(po, make2()[:len(po)]) {
		t.Error("two serials made the same key")
	}
}

func TestThePINPolicyOfAKeyIsHeld(t *testing.T) { // assumed: R41
	c := newSelected(t, Options{})
	authenticate(t, c, AlgAES192, DefaultManagementKey)
	once := generated(t, c, 0x91, AlgECCP256, tlv(0xAA, []byte{PINOnce}))
	always := generated(t, c, 0x92, AlgECCP256, tlv(0xAA, []byte{PINAlways}))
	digest := sha256.Sum256([]byte("x"))
	wantSW(t, "once, not verified", qaSWOf(t, c, signCmd(0x91, AlgECCP256, digest[:])), swSecurity)
	wantSW(t, "always, not verified", qaSWOf(t, c, signCmd(0x92, AlgECCP256, digest[:])), swSecurity)
	wantSW(t, "VERIFY", qaSWOf(t, c, verifyCmd(DefaultPIN)), swOK)
	data, sw, _ := exchange(t, c, signCmd(0x92, AlgECCP256, digest[:]))
	if sw != swOK || !ecdsa.VerifyASN1(always, digest[:], sigOf(t, data)) {
		t.Fatalf("always, right after VERIFY: %04X", sw)
	}
	wantSW(t, "always, a second time", qaSWOf(t, c, signCmd(0x92, AlgECCP256, digest[:])), swSecurity)
	data, sw, _ = exchange(t, c, signCmd(0x91, AlgECCP256, digest[:]))
	if sw != swOK || !ecdsa.VerifyASN1(once, digest[:], sigOf(t, data)) {
		t.Errorf("once, verified in the session: %04X", sw)
	}
	// Any command between the VERIFY and the use takes it away, an empty VERIFY too.
	wantSW(t, "VERIFY", qaSWOf(t, c, verifyCmd(DefaultPIN)), swOK)
	wantSW(t, "an empty VERIFY", qaSWOf(t, c, emptyVerify()), swOK)
	wantSW(t, "always, after an empty VERIFY", qaSWOf(t, c, signCmd(0x92, AlgECCP256, digest[:])), swSecurity)
	// The default policies of the slots.
	for slot, want := range map[byte]byte{0x9A: PINOnce, 0x9C: PINAlways, 0x9D: PINOnce, 0x9E: PINNever, 0x82: PINOnce} {
		generated(t, c, slot, AlgECCP256)
		meta, _ := send(t, c, metadataCmd(slot))
		if !bytes.Contains(meta, []byte{0x02, 0x02, want, TouchNever}) {
			t.Errorf("slot %02X: metadata %x, want the PIN policy %02X", slot, meta, want)
		}
	}
}

func TestATouchIsTakenForEachUse(t *testing.T) { // assumed: R40
	for _, policy := range []byte{TouchAlways, TouchCached} {
		c := newSelected(t, Options{})
		authenticate(t, c, AlgAES192, DefaultManagementKey)
		pub := generated(t, c, 0x93, AlgECCP384, tlv(0xAA, []byte{PINNever}), tlv(0xAB, []byte{policy}))
		digest := sha512.Sum384([]byte("x"))
		c.Touch(2 * time.Second)
		c.NoTouch()
		c.Touch(time.Hour) // no touch: the card gave up first
		if c.Touches() != 3 {
			t.Fatalf("Touches = %d", c.Touches())
		}
		data, sw, wait := exchange(t, c, signCmd(0x93, AlgECCP384, digest[:]))
		if sw != swOK || wait != 2*time.Second || !ecdsa.VerifyASN1(pub, digest[:], sigOf(t, data)) {
			t.Errorf("a touch after 2 s: SW = %04X, wait %v", sw, wait)
		}
		for i := range 3 {
			if _, sw, wait := exchange(t, c, signCmd(0x93, AlgECCP384, digest[:])); sw != swSecurity || wait != TouchTimeout {
				t.Errorf("no touch %d: SW = %04X, wait %v", i, sw, wait)
			}
		}
	}
}

func TestAttestAsksTheTestForTheCertificate(t *testing.T) { // assumed: R46
	var got Statement
	c := newSelected(t, Options{Serial: 4242, Firmware: [3]byte{5, 7, 1}, Attest: func(s Statement) []byte {
		got = s
		return []byte{0x30, 0x03, 0x02, 0x01, 0x01}
	}})
	wantSW(t, "ATTEST of an empty slot", qaSWOf(t, c, []byte{0, insAttest, 0x9A, 0}), swNotFound)
	wantSW(t, "ATTEST of no slot", qaSWOf(t, c, []byte{0, insAttest, 0xF9, 0}), swWrongP1P2)
	authenticate(t, c, AlgAES192, DefaultManagementKey)
	pub := generated(t, c, 0x9A, AlgECCP384, tlv(0xAA, []byte{PINAlways}), tlv(0xAB, []byte{TouchAlways}))
	data, sw := send(t, c, []byte{0, insAttest, 0x9A, 0, 0})
	wantSW(t, "ATTEST", sw, swOK)
	if !bytes.Equal(data, []byte{0x30, 0x03, 0x02, 0x01, 0x01}) {
		t.Errorf("ATTEST = %x", data)
	}
	if got.Slot != 0x9A || got.Algorithm != AlgECCP384 || got.PIN != PINAlways || got.Touch != TouchAlways || got.Serial != 4242 ||
		got.Firmware != [3]byte{5, 7, 1} || !pub.Equal(got.PublicKey) {
		t.Errorf("statement %+v", got)
	}
	plain := newSelected(t, Options{})
	authenticate(t, plain, AlgAES192, DefaultManagementKey)
	generated(t, plain, 0x9A, AlgECCP256)
	wantSW(t, "ATTEST with no Options.Attest", qaSWOf(t, plain, []byte{0, insAttest, 0x9A, 0}), swNotFound)
}

func TestTheKeysSurviveAPowerCycle(t *testing.T) {
	c := newSelected(t, Options{})
	authenticate(t, c, AlgAES192, DefaultManagementKey)
	pub := generated(t, c, 0x95, AlgECCP256, tlv(0xAA, []byte{PINNever}))
	c.PowerOff()
	c.PowerOn()
	selectPIV(t, c)
	digest := sha256.Sum256(nil)
	data, sw := send(t, c, signCmd(0x95, AlgECCP256, digest[:]))
	if sw != swOK || !ecdsa.VerifyASN1(pub, digest[:], sigOf(t, data)) {
		t.Errorf("after a power cycle: %04X", sw)
	}
	wantSW(t, "a slot with no key", qaSWOf(t, c, signCmd(0x94, AlgECCP256, digest[:])), swNotFound) // assumed: R42
	wantSW(t, "no key slot", qaSWOf(t, c, signCmd(0x80, AlgECCP256, digest[:])), swRefNotFound)     // assumed: R42
	wantSW(t, "GENERATE RSA", qaSWOf(t, c, generateCmd(0x9A, 0x07)), swSecurity)                    // the management key first
	authenticate(t, c, AlgAES192, DefaultManagementKey)
	wantSW(t, "GENERATE RSA", qaSWOf(t, c, generateCmd(0x9A, 0x07)), swWrongData)                                         // assumed: R42
	wantSW(t, "GENERATE a PIN policy 04", qaSWOf(t, c, generateCmd(0x9A, AlgECCP256, tlv(0xAA, []byte{4}))), swWrongData) // assumed: R42
	if !strings.Contains(fmt.Sprintf("%v", slotKey{alg: AlgECCP256}), "key not shown") {
		t.Error("a slot key prints its key")
	}
	RequireNoForbidden(t, c)
}
