package yubikey

import (
	"fmt"
	"slices"
	"strconv"

	keyv1alpha1 "github.com/truvity/atoom/key/gen/atoom/key/v1alpha1"
	"github.com/truvity/atoom/key/pivattest"
	"github.com/truvity/atoom/key/purpose"
	"github.com/truvity/atoom/key/slotplan"
	"github.com/truvity/atoom/key/yubikey/internal/piv"
)

// The algorithms of the key port that this driver holds.
const (
	ES384    = purpose.ES384    // ECDSA over P-384 with SHA-384
	ES256    = purpose.ES256    // ECDSA over P-256 with SHA-256
	ECDHP384 = purpose.ECDHP384 // ECDH over P-384
)

// The PIN release key: the purpose pin-release, ES384 in slot 87 with PIN never and touch never (docs/key-port.md, "The declaration of
// purposes"). It is the name key/pinrelease gives it.
const (
	purposePinRelease = "pin-release"
	slotPinRelease    = "87"
)

// entry is one purpose of the host as a key of the card.
type entry struct {
	purpose   string
	slot      byte
	algorithm string // the port's name
	cardAlg   byte   // piv.AlgECCP256 or piv.AlgECCP384
	pin       byte   // piv.PINNever, piv.PINOnce or piv.PINAlways
	touch     byte   // piv.TouchNever or piv.TouchAlways
	sign      bool
	agree     bool
}

func (e entry) slotName() string { return fmt.Sprintf("%02x", e.slot) }

// digestLen is the length of the digest the key signs.
func (e entry) digestLen() int { return purpose.DigestLen(e.algorithm) }

// needsTouch says that every use of the key waits for a touch.
func (e entry) needsTouch() bool { return e.touch != piv.TouchNever }

// attestedPIN and attestedTouch are the policies as an attestation states them.
func (e entry) attestedPIN() pivattest.PINPolicy     { return pivattest.PINPolicy(e.pin) }
func (e entry) attestedTouch() pivattest.TouchPolicy { return pivattest.TouchPolicy(e.touch) }

func cardAlgorithm(algorithm string) (byte, bool) {
	switch algorithm {
	case ES384, ECDHP384:
		return piv.AlgECCP384, true
	case ES256:
		return piv.AlgECCP256, true
	}
	return 0, false
}

func pinPolicy(word string) byte {
	switch word {
	case purpose.PolicyNever:
		return piv.PINNever
	case purpose.PolicyAlways:
		return piv.PINAlways
	}
	return piv.PINOnce
}

func touchPolicy(word string) byte {
	if word == purpose.PolicyAlways {
		return piv.TouchAlways
	}
	return piv.TouchNever
}

// buildPlan makes the keys of the host's purposes: each in the slot it names (key/slotplan's rules: a slot of a board, one purpose a slot,
// no slot taken from a reference map), with its algorithm and its two policies as declared (empty: PIN once, touch never). pin-release
// is ES384 in slot 87 with PIN never and touch never, and is declared with no other. An algorithm that this driver does not hold (RS256,
// for now) is refused. Every refusal is a *Problems that names an entry and a word, never a value.
func buildPlan(set *purpose.Set) ([]entry, error) {
	decls := set.List()
	var problems []string
	sp := make([]slotplan.Purpose, len(decls))
	for i, d := range decls {
		where := fmt.Sprintf("purposes[%d]", i)
		sp[i] = slotplan.Purpose{Name: d.Name, Algorithm: d.Algorithm, Slot: d.Slot}
		if _, ok := cardAlgorithm(d.Algorithm); !ok {
			problems = append(problems, where+".algorithm: this driver holds no key of it (ES256, ES384 and ECDH-P384)")
		}
		if d.Name != purposePinRelease {
			continue
		}
		if d.Slot == "" {
			sp[i].Slot = slotPinRelease
		}
		if d.Algorithm != ES384 {
			problems = append(problems, where+".algorithm: the PIN release key is ES384")
		}
		if d.Slot != "" && d.Slot != slotPinRelease {
			problems = append(problems, where+".slot: the PIN release key lives in slot "+slotPinRelease)
		}
		if (d.PINPolicy != "" && d.PINPolicy != purpose.PolicyNever) || (d.TouchPolicy != "" && d.TouchPolicy != purpose.PolicyNever) {
			problems = append(problems, where+": the PIN release key has the PIN policy never and the touch policy never")
		}
	}
	if len(problems) > 0 {
		return nil, &Problems{List: problems}
	}
	slots, err := slotplan.Resolve(sp)
	if err != nil {
		return nil, &Problems{List: []string{err.Error()}}
	}
	out := make([]entry, 0, len(decls))
	for _, d := range decls {
		n, err := strconv.ParseUint(slots[d.Name], 16, 8)
		if err != nil {
			return nil, &Problems{List: []string{"purposes: a slot that is not hex"}}
		}
		alg, _ := cardAlgorithm(d.Algorithm)
		e := entry{purpose: d.Name, slot: byte(n), algorithm: d.Algorithm, cardAlg: alg, pin: pinPolicy(d.PINPolicy), touch: touchPolicy(d.TouchPolicy),
			sign: d.Allows(purpose.Sign), agree: d.Allows(purpose.Agree)}
		if d.Name == purposePinRelease {
			// It signs only the texts of the PIN release, which a driver writes itself: never a digest of a caller's.
			e.pin, e.touch, e.sign = piv.PINNever, piv.TouchNever, false
		}
		out = append(out, e)
	}
	return out, nil
}

// planInfos are the purposes as Capabilities says them, with the touch each needs. The PIN release key has no operation.
func planInfos(plan []entry) []*keyv1alpha1.PurposeInfo {
	out := make([]*keyv1alpha1.PurposeInfo, len(plan))
	for i, e := range plan {
		var ops []string
		if e.sign {
			ops = append(ops, string(purpose.Sign))
		}
		if e.agree {
			ops = append(ops, string(purpose.Agree))
		}
		slices.Sort(ops)
		out[i] = &keyv1alpha1.PurposeInfo{Name: e.purpose, Algorithm: e.algorithm, Operations: ops, Touch: e.needsTouch()}
	}
	return out
}
