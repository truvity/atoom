package token

// The wrapped-pair source of a ring (record 0050): the ring mints a signing pair for each generation through the root layer of the key
// port and keeps its private half as a blob under the root in the ring's own item. The seal block opens the blob and signs.
//
//   - The minter (RoleMinter) calls GenerateDataKeyPairWithoutPlaintext, ahead, from Reconcile. It never opens a pair and signs nothing.
//   - A server (RoleServer) hands the active generation's blob to the seal block's SignWrapped, with the five fields of the pair's
//     context, the kid of the ring's public key and the algorithm, and uses the signature it gets. The seal block opens the pair under
//     its own root, keeps it in its own memory for no longer than the generation's window, and holds the rules of its host. The
//     server holds no root, calls no Decrypt and keeps no opened key. It never makes a pair. It tells the seal block to refuse a pair that
//     the ring revoked or retired (RevokeWrapped), and tells it again when the seal block was started again (its start_id).
//   - Both apply the states of record 0024 to the ring at every call that reads it, so an idle ring moves on time.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math"
	"slices"
	"time"

	"connectrpc.com/connect"

	"github.com/truvity/atoom/blocks/seal"
	sealv1alpha1 "github.com/truvity/atoom/blocks/seal/gen/atoom/seal/v1alpha1"
	tokenv1alpha1 "github.com/truvity/atoom/blocks/token/gen/atoom/token/v1alpha1"
	commonv1alpha1 "github.com/truvity/atoom/common/gen/atoom/common/v1alpha1"
	"github.com/truvity/atoom/common/refusal"
	keyv1alpha1 "github.com/truvity/atoom/key/gen/atoom/key/v1alpha1"
	"github.com/truvity/atoom/key/purpose"
)

// ReasonWindow is the reason of a pair retired because its not_before is not the start of its generation.
const ReasonWindow = "window"

// ReasonFallback is the reason of a token.sign by the earlier wrapped pair after the seal block refused the generation of the newer one
// (its clock is behind): the fact names both generations, so that a seal host that is routinely behind is seen.
const ReasonFallback = "fallback"

// maxBlob is the largest wrapped private key the block accepts from the root layer (a P-384 key in a KMS blob is about 300 octets).
const maxBlob = 8 << 10

// The specs of a data key pair, as the key port names them.
const (
	specP256 = "P-256"
	specP384 = "P-384"
)

// errRingMismatch is a stored ring that does not match the declaration: a ring of another interval, or one that holds a key of another
// source than the declaration's. The block refuses to use it (fail closed), at the start and at every call that reads it.
var errRingMismatch = errors.New("token: the stored ring does not match the declaration")

// errRoot is a root layer that did not answer, or refused for a reason of its own.
var errRoot = errors.New("token: the root layer of the key port did not serve the call")

// errContext is an encryption context that the key port's one rule (purpose.ValidateContext) refuses: the options were checked by it at
// the start, so the block asks again before it makes a pair and before each signature, and refuses rather than send what the rule refuses.
var errContext = errors.New("token: the encryption context of the pair is not one the key port takes")

// checkRoots holds the root of each wrapped-pair purpose to this process's role (record 0049): a minter's root purpose is declared with
// encrypt and without decrypt. The key port's declaration is the host's, so a process that holds both rights, or the wrong one, does not
// start. A server holds no root and has nothing to check here: the seal block holds the decrypt right, and a server's New reads the seal
// block's declaration of the purpose instead (checkSealPurposes).
func (b *Block) checkRoots(ctx context.Context) error {
	if b.opts.Role != RoleMinter || !slices.ContainsFunc(b.opts.Purposes, func(p Purpose) bool { return p.wrapped() != nil }) {
		return nil
	}
	caps, err := b.opts.Keys.Capabilities(ctx, connect.NewRequest(&keyv1alpha1.CapabilitiesRequest{}))
	if err != nil {
		return fmt.Errorf("token: the key port's Capabilities: %w", err)
	}
	served := map[string]*keyv1alpha1.PurposeInfo{}
	for _, p := range caps.Msg.GetPurposes() {
		served[p.GetName()] = p
	}
	for _, p := range b.opts.Purposes {
		w := p.wrapped()
		if w == nil {
			continue
		}
		root := served[w.Root]
		if root == nil || root.GetAlgorithm() != purpose.ROOT {
			return fmt.Errorf("token: the key port does not serve %q as a ROOT purpose, the root of the purpose %q", w.Root, p.Name)
		}
		encrypts := slices.Contains(root.GetOperations(), string(purpose.Encrypt))
		decrypts := slices.Contains(root.GetOperations(), string(purpose.Decrypt))
		if !encrypts || decrypts {
			return fmt.Errorf("token: the root %q is declared with the operations %v: a minter's has encrypt and no decrypt (record 0049)", w.Root, root.GetOperations())
		}
	}
	return nil
}

// checkSealPurposes holds a server's seal block to the wrapped-pair purposes of the declaration (record 0050), from the Capabilities the
// block read at the start: each is a purpose of the seal block that signs with a wrapped pair (sign_wrapped), of class working, of the
// purpose's algorithm and of the ring's interval, with an overlap of at most SealOverlap: the ring signs inside the generation, and past
// its end only within SealOverlap when the seal block refuses the next one, so a pair is always inside the window that the seal block
// holds the generation to, and a longer overlap would only let a copied or revoked blob sign for longer. A misfit is failed_precondition,
// reason seal_purpose, with a message that names the purpose and the figure; it never names a value of a request.
func checkSealPurposes(purposes []Purpose, served map[string]*sealv1alpha1.PurposeInfo) error {
	for _, p := range purposes {
		w := p.wrapped()
		if w == nil {
			continue
		}
		s := served[p.Name]
		var why string
		switch {
		case s == nil:
			why = "the seal block does not serve it: declare it as seal.UseSignWrapped (token.SealPurposes does)"
		case s.GetUse() != sealv1alpha1.Use_USE_SIGN_WRAPPED:
			why = fmt.Sprintf("the seal block serves it for another use than sign_wrapped (%s)", s.GetUse())
		case s.GetClass() != seal.ClassWorking:
			why = fmt.Sprintf("the seal block declares it as class %q, and a wrapped-pair purpose is %q", s.GetClass(), seal.ClassWorking)
		case s.GetAlgorithm() != p.Algorithm:
			why = fmt.Sprintf("the seal block serves it as %s, and the declaration says %s", s.GetAlgorithm(), p.Algorithm)
		case int64(s.GetIntervalSeconds()) != seconds(w.interval()):
			why = fmt.Sprintf("the seal block's interval is %ds, and the ring's is %ds: the generations would not be the same", s.GetIntervalSeconds(), seconds(w.interval()))
		case int64(s.GetOverlapSeconds()) > seconds(SealOverlap):
			why = fmt.Sprintf("the seal block's overlap is %ds, longer than the %ds allowed for clock skew: the ring signs past its generation's end only within that allowance, and a longer overlap only lengthens the time that a copied or revoked blob can sign", s.GetOverlapSeconds(), seconds(SealOverlap))
		}
		if why != "" {
			ce := connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("token: the purpose %q of a wrapped-pair ring: %s", p.Name, why))
			if d, err := connect.NewErrorDetail(&commonv1alpha1.Refusal{Reason: ReasonSealPurpose, FieldPath: "purposes"}); err == nil {
				ce.AddDetail(d)
			}
			return ce
		}
	}
	return nil
}

// rootContext is the encryption context of a pair: the domain of the block, the installation, the scope, the purpose and the generation.
func (b *Block) rootContext(p Purpose, generation uint64) *keyv1alpha1.EncryptionContext {
	return &keyv1alpha1.EncryptionContext{
		Domain: RootDomain, Installation: b.opts.Installation, Scope: p.Ring.Wrapped.Scope, Purpose: p.Name, Generation: generation,
	}
}

// madePair is a pair the root layer made: its public key and its private key as a blob.
type madePair struct {
	pub  *publicKey
	blob []byte
}

// mintPair asks the root layer for a new pair of a generation. The block never sees the private key: it keeps the blob.
func (b *Block) mintPair(ctx context.Context, p Purpose, generation uint64) (*madePair, error) {
	spec := specP256
	if p.Algorithm == purpose.ES384 {
		spec = specP384
	}
	c := b.rootContext(p, generation)
	if purpose.ValidateContext(c) != "" {
		return nil, errContext // the options were checked by the same rule, so this is a block that was changed after New
	}
	res, err := b.opts.Keys.GenerateDataKeyPairWithoutPlaintext(ctx, connect.NewRequest(&keyv1alpha1.GenerateDataKeyPairWithoutPlaintextRequest{
		Purpose: p.Ring.Wrapped.Root, Context: c, Spec: spec,
	}))
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return nil, err
		}
		return nil, errRoot
	}
	pub, err := parsePublic(p.Algorithm, res.Msg.GetSpkiDer())
	if err != nil || len(res.Msg.GetPrivateBlob()) == 0 || len(res.Msg.GetPrivateBlob()) > maxBlob {
		return nil, errInconsistent
	}
	return &madePair{pub: pub, blob: bytes.Clone(res.Msg.GetPrivateBlob())}, nil
}

// begin is when a wrapped pair starts to sign: the start of its generation. It is computed from the generation, which the encryption
// context binds (a blob opens only under it), and not read from the item's not_before, which nothing binds.
func begin(p Purpose, k *tokenv1alpha1.RingKey) time.Time {
	return p.Ring.Wrapped.startOf(k.GetGeneration())
}

// end is when a wrapped pair stops signing: the start of the next generation.
func end(p Purpose, k *tokenv1alpha1.RingKey) time.Time {
	return begin(p, k).Add(p.Ring.Wrapped.interval())
}

// windowHeld is whether the item's not_before is the start of the pair's generation, as the minter wrote it. A pair for which it is not
// was changed in the item: it is never activated and never signs, and a pre-published or active one is retired.
func windowHeld(p Purpose, k *tokenv1alpha1.RingKey) bool {
	return k.GetNotBeforeUnixMs() == begin(p, k).UnixMilli()
}

func isWrapped(k *tokenv1alpha1.RingKey) bool {
	return k.GetSource() == tokenv1alpha1.KeySource_KEY_SOURCE_WRAPPED_PAIR
}

// missingGenerations are the generations the minter makes now: the one that holds now and the one that holds now plus the mint-ahead,
// each when the ring has no pre-published or active key of it with its window as the minter wrote it. A pair that was revoked, or
// retired because its window was changed, is replaced under the same generation, which is how a ring that lost its signing pair gets
// another.
func missingGenerations(st *tokenv1alpha1.RingState, p Purpose, now time.Time) []uint64 {
	w := p.Ring.Wrapped
	gens := []uint64{w.generationAt(now)}
	if a := w.generationAt(now.Add(w.ahead(p.Ring))); a != gens[0] {
		gens = append(gens, a)
	}
	var out []uint64
	for _, g := range gens {
		if !slices.ContainsFunc(st.GetKeys(), func(k *tokenv1alpha1.RingKey) bool {
			return isWrapped(k) && k.GetGeneration() == g && (k.GetState() == statePre || k.GetState() == stateActive) && windowHeld(p, k)
		}) {
			out = append(out, g)
		}
	}
	return out
}

// planWrapped applies the states of record 0024 to a wrapped-pair ring, in place, and says what changed. A pair is minted
// pre_published, with the start of its generation as the earliest it signs. Nothing is read or written here.
//
//  1. A pre_published pair becomes active when it has been published for the lead and its generation has started, or at once when no
//     pair of the ring can sign and its generation is the current one (the shortcut: a first deploy, or a revoked pair's replacement). A
//     pair whose generation is over without it ever signing is retired.
//  2. Once a pair is active, every older generation retires: a pre_published one at once, an active one after the overlap.
//  3. A retiring pair is dropped after the retention, and a tombstone stays, as in a ring of slots.
//
// A pair signs while it is active and its generation lasts, so a copied pair signs for one generation at most. The window is the
// generation's, computed from the generation number (which the encryption context binds); the item's not_before has to say the same,
// and a pair for which it does not is retired at once (step 0) and never signs.
func planWrapped(st *tokenv1alpha1.RingState, p Purpose, now time.Time) []change {
	r := p.Ring
	var out []change
	add := func(k *tokenv1alpha1.RingKey, what, reason string) {
		out = append(out, change{kid: k.GetKid(), what: what, state: k.GetState(), reason: reason})
	}
	// A pair can sign here when it is active and its generation holds on this node's clock: started, and not ended. Another node whose
	// clock is ahead may have activated a pair whose generation has not started here; it is not this node's to sign with yet, and does not
	// count as the newest.
	eligible := func(k *tokenv1alpha1.RingKey) bool {
		return isWrapped(k) && k.GetState() == stateActive && windowHeld(p, k) && !now.Before(begin(p, k)) && now.Before(end(p, k))
	}

	// 0. A pair whose not_before is not the start of its generation was changed in the item: it never signs, and it retires.
	for _, k := range st.GetKeys() {
		if isWrapped(k) && (k.GetState() == statePre || k.GetState() == stateActive) && !windowHeld(p, k) {
			enter(k, stateRetiring, now)
			add(k, ChangeRetired, ReasonWindow)
		}
	}
	for _, k := range st.GetKeys() {
		if !isWrapped(k) || k.GetState() != statePre {
			continue
		}
		if !now.Before(end(p, k)) {
			enter(k, stateRetiring, now)
			add(k, ChangeRetired, "")
			continue
		}
		started := !now.Before(begin(p, k))
		lead := started && !now.Before(time.UnixMilli(k.GetStateSinceUnixMs()).Add(r.Lead))
		short := started && !slices.ContainsFunc(st.GetKeys(), eligible)
		if lead || short {
			enter(k, stateActive, now)
			reason := ""
			if !lead {
				reason = ReasonShortcut
			}
			add(k, ChangeActivated, reason)
		}
	}

	var newest *tokenv1alpha1.RingKey
	for _, k := range st.GetKeys() {
		if eligible(k) && (newest == nil || k.GetGeneration() >= newest.GetGeneration()) {
			newest = k
		}
	}
	if newest != nil {
		since := time.UnixMilli(newest.GetStateSinceUnixMs())
		for _, k := range st.GetKeys() {
			if !isWrapped(k) || k.GetGeneration() >= newest.GetGeneration() {
				continue
			}
			// An active pair of an older generation retires after the overlap, and not before its seal window (its generation's end and
			// SealOverlap) has ended on this clock: a node whose clock is behind by up to SealOverlap still holds that generation, and signs
			// with it until the next one starts on its own clock.
			if k.GetState() == statePre || (k.GetState() == stateActive && !now.Before(since.Add(r.Overlap)) && !now.Before(end(p, k).Add(SealOverlap))) {
				enter(k, stateRetiring, now)
				add(k, ChangeRetired, "")
			}
		}
	}
	// 4. A revoked pair is forgotten once its seal window (its generation's end and SealOverlap) has ended on this clock: the seal block
	// refuses its generation, it is in no key set and no verification, and no minter makes the same pair again, so it stops no rejoin.
	st.Keys = slices.DeleteFunc(st.Keys, func(k *tokenv1alpha1.RingKey) bool {
		if !isWrapped(k) || k.GetState() != stateRevoked || now.Before(end(p, k).Add(SealOverlap)) {
			return false
		}
		add(k, ChangeForgotten, "")
		return true
	})
	return append(out, dropExpired(st, r, now)...)
}

// signingWrapped is the pair a server signs with: the active pair of the newest generation that holds on this node's clock (started, and
// not ended). A pair that another node, whose clock is ahead, activated before its generation started here is not picked: the seal block
// of this node would refuse its generation. None is errNotActive.
func signingWrapped(st *tokenv1alpha1.RingState, p Purpose, now time.Time) (*tokenv1alpha1.RingKey, error) {
	var best *tokenv1alpha1.RingKey
	for _, k := range st.GetKeys() {
		if isWrapped(k) && k.GetState() == stateActive && windowHeld(p, k) && !now.Before(begin(p, k)) && now.Before(end(p, k)) &&
			len(k.GetWrappedBlob()) > 0 &&
			(best == nil || k.GetGeneration() >= best.GetGeneration()) {
			best = k
		}
	}
	if best == nil {
		return nil, errNotActive
	}
	return best, nil
}

// reconcileWrapped brings a wrapped-pair ring in line with the clock. Only a minter, and only on a Reconcile (or at the start), makes
// what is missing; every other call, of either role, only moves the states. A pair that is made is written in the same transaction
// that publishes it, so a public key is never in the key set without the blob that signs for it.
func (b *Block) reconcileWrapped(ctx context.Context, op Op, p Purpose) (*tokenv1alpha1.RingState, []change, error) {
	mint := op == OpReconcile && b.opts.Role == RoleMinter
	made := map[uint64]*madePair{}
	var mintErr, mismatch error
	want := seconds(p.Ring.Wrapped.interval())
	st, changes, err := b.mutate(ctx, op, p.Name, func(st *tokenv1alpha1.RingState) []change {
		now := b.now()
		var out []change
		mismatch = nil
		// A ring of wrapped pairs never keeps a key of a slot published or active: a purpose that moves from slots to a wrapped-pair
		// ring finds its old slot keys in the item, and the block refuses to read it until they are out (the reverse of a ring of slots
		// that holds a wrapped pair, ring.go). It does not retire them itself, so that a wrong declaration changes nothing in the item.
		if i := slices.IndexFunc(st.GetKeys(), func(k *tokenv1alpha1.RingKey) bool {
			return !isWrapped(k) && (k.GetState() == statePre || k.GetState() == stateActive)
		}); i >= 0 {
			mismatch = fmt.Errorf("%w: the ring of %q holds the slot key %q, which is %s, and the purpose is declared with a wrapped-pair source; revoke the key (Revoke, by a block that still declares the slot ring) or give the purpose another RingPrefix",
				errRingMismatch, p.Name, st.Keys[i].GetKid(), stateWord(st.Keys[i].GetState()))
			return nil
		}
		// The interval numbers the generations, so a ring made with another one is not read as this one: the generation of a pair would
		// fall in another interval, and a pair of the old numbering would be retired or kept past its time. The first pair writes it.
		if have := st.GetWrappedIntervalSeconds(); have != 0 && have != want {
			mismatch = fmt.Errorf("%w: the ring of %q was made with an interval of %ds and the declaration says %ds; a new interval needs an empty ring (another RingPrefix)",
				errRingMismatch, p.Name, have, want)
			return nil
		}
		if mint && mintErr == nil {
			for _, g := range missingGenerations(st, p, now) {
				m := made[g]
				if m == nil {
					if m, mintErr = b.mintPair(ctx, p, g); mintErr != nil {
						break
					}
					made[g] = m
				}
				kid := m.pub.thumbprint()
				if slices.ContainsFunc(st.GetKeys(), func(k *tokenv1alpha1.RingKey) bool { return k.GetKid() == kid }) {
					continue
				}
				k := &tokenv1alpha1.RingKey{
					Kid: kid, Algorithm: p.Algorithm, SpkiDer: m.pub.spki, State: statePre, AddedUnixMs: ms(now), StateSinceUnixMs: ms(now),
					Source: tokenv1alpha1.KeySource_KEY_SOURCE_WRAPPED_PAIR, Generation: g, NotBeforeUnixMs: ms(p.Ring.Wrapped.startOf(g)),
					WrappedBlob: m.blob,
				}
				st.Keys = append(st.Keys, k)
				st.WrappedIntervalSeconds = want
				out = append(out, change{kid: kid, what: ChangeJoined, state: statePre})
			}
		}
		return append(out, planWrapped(st, p, now)...)
	})
	if mismatch != nil {
		return nil, nil, mismatch
	}
	if mintErr != nil {
		return nil, nil, mintErr
	}
	if err == nil {
		b.refuseRetired(ctx, p, st)
	}
	return st, changes, err
}

// signWrapped signs by a wrapped-pair purpose through the seal block: the ring is brought in line with the clock, the server picks the
// active pair of the newest generation whose generation still lasts and hands its blob to the seal block's SignWrapped, with the five
// fields of the pair's context, the kid of the ring's public key and the algorithm. The seal block asks its host's rules, opens the pair
// under its own root and signs in its own memory; this block opens nothing and calls no Decrypt. It verifies the signature under the
// ring's public key before it answers. The ring is read at every call, so a revoked pair is never named after the revocation. When the
// seal block refuses the generation of the pair picked (its clock is behind), within token.SealOverlap of that generation's start, the
// server signs with the earlier pair once (earlierWrapped).
func (b *Block) signWrapped(ctx context.Context, p Purpose, typ string, claims, authorization []byte) (*tokenv1alpha1.SignResponse, error) {
	if b.opts.Role != RoleServer {
		return nil, b.refuse(ctx, OpSign, p.Name, connect.CodeFailedPrecondition, ReasonRole, "")
	}
	st, _, err := b.reconcileWrapped(ctx, OpSign, p)
	if err != nil {
		return nil, b.ringFailure(ctx, OpSign, p.Name, err)
	}
	now := b.now()
	k, err := signingWrapped(st, p, now)
	if err != nil {
		return nil, b.ringFailure(ctx, OpSign, p.Name, err)
	}
	res, err := b.signWithPair(ctx, p, st, k, typ, claims, authorization)
	ev := Event{Action: EventSign, Op: OpSign, Purpose: p.Name, Kid: k.GetKid(), Generation: k.GetGeneration()}
	// A seal block on another host whose clock is behind refuses the generation of the pair this node picked at its own start of it.
	// Within token.SealOverlap of that start the node signs with the earlier pair instead, while it is still active and inside its own
	// seal window: the window that the seal block holds it to, so the fallback signs nothing that the seal block would not. The fact says
	// so (ReasonFallback, with both generations).
	if err != nil && generationRefused(err) {
		if older := earlierWrapped(st, p, k, now); older != nil {
			res, err = b.signWithPair(ctx, p, st, older, typ, claims, authorization)
			ev = Event{
				Action: EventSign, Op: OpSign, Purpose: p.Name, Kid: older.GetKid(), Reason: ReasonFallback,
				Generation: older.GetGeneration(), RefusedGeneration: k.GetGeneration(),
			}
		}
	}
	if err != nil {
		return nil, b.ringFailure(ctx, OpSign, p.Name, err)
	}
	b.observeEvent(ctx, ev)
	return res, nil
}

// signWithPair signs with one wrapped pair of the ring through the seal block's SignWrapped, and verifies the signature under the ring's
// public key. Its errors are the ring's (ringFailure reads them). The caller makes the fact. A signature of another start of the seal
// block than the one seen last tells the retired pairs of st again; a call that did not reach the seal block has the next read of the
// ring ask for its start at once.
func (b *Block) signWithPair(ctx context.Context, p Purpose, st *tokenv1alpha1.RingState, k *tokenv1alpha1.RingKey, typ string, claims, authorization []byte) (*tokenv1alpha1.SignResponse, error) {
	pub, err := parsePublic(p.Algorithm, k.GetSpkiDer())
	if err != nil || k.GetKid() != pub.thumbprint() {
		return nil, errInconsistent
	}
	c := b.rootContext(p, k.GetGeneration())
	if purpose.ValidateContext(c) != "" {
		return nil, errContext
	}
	input := b64.EncodeToString(marshal(header{Alg: p.Algorithm, Kid: k.GetKid(), Typ: typ})) + "." + b64.EncodeToString(claims)
	res, err := b.opts.Seal.SignWrapped(ctx, connect.NewRequest(&sealv1alpha1.SignWrappedRequest{
		Purpose: p.Name, Scope: c.GetScope(), Domain: c.GetDomain(), Installation: c.GetInstallation(), Generation: c.GetGeneration(),
		Blob: k.GetWrappedBlob(), Kid: k.GetKid(), Algorithm: p.Algorithm, Content: []byte(input), Authorization: authorization,
	}))
	if err != nil {
		if connect.CodeOf(err) == connect.CodeUnavailable {
			b.refusedMu.Lock()
			b.sealAsk = time.Time{}
			b.refusedMu.Unlock()
		}
		return nil, wrappedSealError(err)
	}
	if b.noteSealStart(res.Msg.GetStartId()) {
		b.refuseRetired(ctx, p, st)
	}
	sig := res.Msg.GetSignatureRaw()
	if res.Msg.GetKid() != k.GetKid() || res.Msg.GetAlgorithm() != p.Algorithm || !pub.verify([]byte(input), sig) {
		return nil, errInconsistent
	}
	return &tokenv1alpha1.SignResponse{Token: input + "." + b64.EncodeToString(sig), Kid: k.GetKid(), Algorithm: p.Algorithm}, nil
}

// generationRefused is a refusal of the seal block's SignWrapped for a generation outside its window (failed_precondition, reason
// generation).
func generationRefused(err error) bool {
	reason, _ := refusal.Reason(err)
	return connect.CodeOf(err) == connect.CodeFailedPrecondition && reason == seal.ReasonGeneration
}

// earlierWrapped is the pair a server falls back to when the seal block refused the generation of the pair it picked (newer): only within
// token.SealOverlap of newer's start, the active pair of the newest earlier generation whose seal window (its generation's start to its end
// and token.SealOverlap) holds now, with its blob. Step 3 of planWrapped keeps such a pair active until its seal window has ended. None is
// nil.
func earlierWrapped(st *tokenv1alpha1.RingState, p Purpose, newer *tokenv1alpha1.RingKey, now time.Time) *tokenv1alpha1.RingKey {
	if !now.Before(begin(p, newer).Add(SealOverlap)) {
		return nil
	}
	var best *tokenv1alpha1.RingKey
	for _, k := range st.GetKeys() {
		if isWrapped(k) && k.GetState() == stateActive && windowHeld(p, k) && k.GetGeneration() < newer.GetGeneration() &&
			!now.Before(begin(p, k)) && now.Before(end(p, k).Add(SealOverlap)) && len(k.GetWrappedBlob()) > 0 &&
			(best == nil || k.GetGeneration() > best.GetGeneration()) {
			best = k
		}
	}
	return best
}

// wrappedSealError reads a refusal of the seal block's SignWrapped for what it says of the ring. A pair that the seal block cannot open
// or does not accept as the ring's (the blob, the kid, the curve, the context) is a ring item that does not hold together, as the block
// has always called it: internal, reason key. A root that did not answer, or answered with another key, is reason root. The rules of the
// seal host (permission_denied), a generation outside the seal block's window, a pair that a wipe overtook and every other refusal are
// the seal block's own, and go on as it says (sealFailure).
func wrappedSealError(err error) error {
	reason, _ := refusal.Reason(err)
	switch reason {
	case seal.ReasonBlob, seal.ReasonKey, seal.ReasonAlgorithm, seal.ReasonContext:
		return errInconsistent
	case seal.ReasonRoot:
		return errRoot
	}
	return err
}

// revokePair tells the seal block to refuse a wrapped pair of the purpose from now on (RevokeWrapped), and drop it from its memory, and
// answers the start_id of the seal block that took it. A refusal of the seal block is returned as the ring's error (wrappedSealError).
// The call carries no authorization: the request that caused it (a Revoke, or any call that read the ring) has none to forward for it,
// and the seal host's rules admit revoke_wrapped by the identity of the server.
func (b *Block) revokePair(ctx context.Context, op Op, p Purpose, generation uint64, kid string) (string, error) {
	start, err := b.callRevoke(ctx, p, generation, kid)
	b.observeSealRevoke(ctx, op, p, kid, err)
	if err != nil {
		return "", wrappedSealError(err)
	}
	return start, nil
}

// callRevoke is the seal block's RevokeWrapped for a pair, and nothing else: of its answer it reads the start_id, and no fact is made.
func (b *Block) callRevoke(ctx context.Context, p Purpose, generation uint64, kid string) (string, error) {
	res, err := b.opts.Seal.RevokeWrapped(ctx, connect.NewRequest(&sealv1alpha1.RevokeWrappedRequest{
		Purpose: p.Name, Scope: p.Ring.Wrapped.Scope, Generation: generation, Kid: kid,
	}))
	if err != nil {
		return "", err
	}
	return res.Msg.GetStartId(), nil
}

// observeSealRevoke reports a call of callRevoke: with no reason when the seal block took it, and with its reason when it did not.
func (b *Block) observeSealRevoke(ctx context.Context, op Op, p Purpose, kid string, err error) {
	ev := Event{Action: EventSealRevoke, Op: op, Purpose: p.Name, Kid: kid}
	if err != nil {
		ev.Reason, _ = refusal.Reason(err)
		if ev.Reason == "" {
			ev.Reason = "unavailable"
		}
	}
	b.observeEvent(ctx, ev)
}

// noteSealStart keeps the start_id of an answer of the seal block, and says whether it is another than the one seen last: the seal block
// was started again, and what it held in memory, the refused pairs, is lost. Every pair told to an earlier start is then told again
// (refuseRetired), at once: the waits of the failed calls belong to the earlier start and go.
func (b *Block) noteSealStart(start string) bool {
	b.refusedMu.Lock()
	defer b.refusedMu.Unlock()
	if start == b.sealStart {
		return false
	}
	b.sealStart = start
	clear(b.sealBackoff)
	return true
}

// askSealStart reads the seal block's Capabilities for its start_id, at most once in SealStartEvery by the block's clock. A call that
// fails changes nothing: the next one is made after the same wait. It is made for a read of the ring that needs nothing else of the seal
// block (KeySet, Verify), so it is given sealAskTimeout at most: a seal block that hangs does not hold that read.
func (b *Block) askSealStart(ctx context.Context) {
	now := b.now()
	b.refusedMu.Lock()
	if now.Before(b.sealAsk) && b.sealAsk.Sub(now) <= SealStartEvery { // a clock that stepped back does not stop the asking
		b.refusedMu.Unlock()
		return
	}
	b.sealAsk = now.Add(SealStartEvery)
	b.refusedMu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, sealAskTimeout)
	defer cancel()
	res, err := b.opts.Seal.Capabilities(ctx, connect.NewRequest(&sealv1alpha1.CapabilitiesRequest{}))
	if err != nil {
		return
	}
	b.noteSealStart(res.Msg.GetStartId())
}

// refuseRetired tells the seal block, once for each pair and each start of the seal block, to refuse the wrapped pairs of the ring that
// are no longer pre-published or active (retiring, dropped or revoked): a retired pair signs nothing here, and this keeps a blob that was
// copied from signing in the seal block until the end of its generation's window. A server calls it wherever it reads the ring, so it is
// the node that moved the pair or another one. A pair whose window in the seal block has ended is left (the seal block refuses it
// already).
//
// The seal block holds the refused pairs in memory, so a restart of a seal block of its own loses them. While the server holds a pair as
// told, it asks for the seal block's start_id (askSealStart; a signature says it too), and tells the pairs again when it changed. The
// calls are idempotent, so a notice that is repeated changes nothing, and one that is lost is made again.
//
// A call that fails is made again, but not at every read of the ring: a seal host whose rules deny revoke_wrapped to this server would
// otherwise be asked, and would refuse, at every Sign, Verify and KeySet. The wait for a pair starts at sealBackoffStart after its first
// failure, doubles at each failure and stops at sealBackoffCap, by the block's clock, and goes when the call takes. The fact
// (EventSealRevoke) is made at the first failure and once more when the wait reaches the cap, and not for a read that the wait skips.
func (b *Block) refuseRetired(ctx context.Context, p Purpose, st *tokenv1alpha1.RingState) {
	if b.opts.Role != RoleServer || p.wrapped() == nil {
		return
	}
	now := b.now()
	w := p.Ring.Wrapped
	present := map[string]struct{}{}
	var due []*tokenv1alpha1.RingKey // the retired pairs whose window in the seal block is open
	told := false                    // one of them is held as told
	for _, k := range st.GetKeys() {
		if !isWrapped(k) || k.GetState() == statePre || k.GetState() == stateActive {
			continue
		}
		present[k.GetKid()] = struct{}{}
		if k.GetGeneration() > uint64(math.MaxInt64/w.interval().Milliseconds()) || //nolint:gosec // the interval is positive
			!now.Before(w.startOf(k.GetGeneration()).Add(w.interval()+b.sealOverlap[p.Name])) {
			continue
		}
		due = append(due, k)
		b.refusedMu.Lock()
		_, ok := b.refused[refusedPair{purpose: p.Name, kid: k.GetKid()}]
		b.refusedMu.Unlock()
		told = told || ok
	}
	if told {
		b.askSealStart(ctx)
	}
	// A second pass when an answer of the first showed another start: the pairs passed over as told were told to the earlier one.
	for range 2 {
		if !b.tellSeal(ctx, p, due) {
			break
		}
	}
	// A pair that left the ring (forgotten beyond MaxDropped) is not kept in the set.
	b.refusedMu.Lock()
	for key := range b.refused {
		if _, ok := present[key.kid]; !ok && key.purpose == p.Name {
			delete(b.refused, key)
		}
	}
	for key := range b.sealBackoff {
		if _, ok := present[key.kid]; !ok && key.purpose == p.Name {
			delete(b.sealBackoff, key)
		}
	}
	b.refusedMu.Unlock()
}

// tellSeal calls RevokeWrapped for the pairs of due that the current start of the seal block was not told of and that no wait holds back,
// and says whether an answer showed another start.
func (b *Block) tellSeal(ctx context.Context, p Purpose, due []*tokenv1alpha1.RingKey) (restarted bool) {
	for _, k := range due {
		key := refusedPair{purpose: p.Name, kid: k.GetKid()}
		b.refusedMu.Lock()
		start, done := b.refused[key]
		done = done && start == b.sealStart
		waiting := b.sealBackoff[key] != nil && b.now().Before(b.sealBackoff[key].next)
		b.refusedMu.Unlock()
		if done || waiting {
			continue
		}
		// The call has a bound of its own, so that a seal block that hangs does not hold the read that made it, and it is not cut short
		// by the caller's cancellation or deadline: a failure is then the seal block's, and sets a wait also for a caller that gave up.
		callCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), sealAskTimeout)
		start, err := b.callRevoke(callCtx, p, k.GetGeneration(), k.GetKid())
		cancel()
		if err == nil {
			restarted = b.noteSealStart(start) || restarted
			b.refusedMu.Lock()
			b.refused[key] = start
			delete(b.sealBackoff, key)
			b.refusedMu.Unlock()
			b.observeSealRevoke(ctx, OpReconcile, p, k.GetKid(), nil)
			continue
		}
		b.refusedMu.Lock()
		bo, first := b.sealBackoff[key], false
		if bo == nil {
			bo, first = &backoff{delay: sealBackoffStart}, true
			b.sealBackoff[key] = bo
		} else {
			bo.delay = min(bo.delay*2, sealBackoffCap)
		}
		bo.next = b.now().Add(bo.delay)
		reachedCap := !bo.capped && bo.delay >= sealBackoffCap
		bo.capped = bo.capped || reachedCap
		report := first || reachedCap // the first failure, and the one that brings the wait to the cap, once
		b.refusedMu.Unlock()
		if report {
			b.observeSealRevoke(ctx, OpReconcile, p, k.GetKid(), err)
		}
	}
	return restarted
}

// wrappedEntries are the keys of a wrapped-pair purpose that a key set publishes (keep = published) or a verification uses
// (keep = verifies), and the kid a server signs with.
func (b *Block) wrappedEntries(ctx context.Context, op Op, p Purpose, keep func(tokenv1alpha1.KeyState) bool) ([]entry, string, error) {
	st, _, err := b.reconcileWrapped(ctx, op, p)
	if err != nil {
		return nil, "", err
	}
	var out []entry
	for _, k := range st.GetKeys() {
		if !keep(k.GetState()) {
			continue
		}
		pk, err := parsePublic(k.GetAlgorithm(), k.GetSpkiDer())
		if err != nil || pk.algorithm != p.Algorithm {
			return nil, "", errInconsistent
		}
		out = append(out, entry{kid: k.GetKid(), key: pk, purpose: p.Name, types: p.Types, state: k.GetState()})
	}
	signingKid := ""
	if b.opts.Role == RoleServer {
		if k, err := signingWrapped(st, p, b.now()); err == nil {
			signingKid = k.GetKid()
		}
	}
	return out, signingKid, nil
}
