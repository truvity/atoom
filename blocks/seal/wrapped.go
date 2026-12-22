package seal

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"connectrpc.com/connect"

	sealv1alpha1 "github.com/truvity/atoom/blocks/seal/gen/atoom/seal/v1alpha1"
	"github.com/truvity/atoom/common/refusal"
	keyv1alpha1 "github.com/truvity/atoom/key/gen/atoom/key/v1alpha1"
	"github.com/truvity/atoom/key/purpose"
	"github.com/truvity/atoom/key/signature"
)

// The reasons of SignWrapped that the other calls do not have (docs/seal-block.md, "Refusals").
const (
	ReasonBlob      = "blob"      // the blob does not open under the context, or is no blob of a signing pair, or the installation is not this block's
	ReasonContext   = "context"   // a field of the context that the key port would refuse: empty, or over 1024 octets
	ReasonAlgorithm = "algorithm" // not ES256 or ES384, not the purpose's algorithm, or not the algorithm of the opened key's curve
	ReasonRoot      = "root"      // the root layer of the key port did not answer, or answered with another key than the block's root
	ReasonStale     = "stale"     // a Forget, an Erase or a Close ended while the pair (or, on every attempt of a call, the data key) was being opened: the call is refused, and may be made again
	ReasonRevoked   = "revoked"   // RevokeWrapped named the pair: it is refused until the end of its generation's window, whoever holds its blob
)

// The limits of SignWrapped.
const (
	// MaxWrappedBlob is the longest blob that the block passes to the root: a P-384 private key under a symmetric root is a few hundred
	// octets, and the root layer takes at most 4096 octets of key material.
	MaxWrappedBlob = 8192
	// MaxContextValue is the longest value of a field of the context, the rule of the key port for every caller (purpose.ValidateContext).
	MaxContextValue = purpose.MaxContextValue
	// MaxWrappedCache is the most opened pairs the block keeps at once: past it, the one that expires first is wiped and dropped.
	MaxWrappedCache = 1024
)

// kidLen is the length of a kid: the base64url, without padding, of 32 octets.
const kidLen = 43

var (
	// errPairBlob says the blob did not open under its context, or opened to something that is not a P-256 or P-384 private key.
	errPairBlob = errors.New("seal: the blob is not a wrapped signing pair of this context")
	// errRoot says the root layer did not answer.
	errRoot = errors.New("seal: the root layer failed")
	// errKidMismatch says the opened key is not the key whose kid the caller named.
	errKidMismatch = errors.New("seal: the opened key is not the key of the kid")
	// errCurve says the opened key's curve is not the one of the algorithm.
	errCurve = errors.New("seal: the opened key's curve is not the algorithm's")
	// errSelfCheck says the signature the block made did not verify under the opened key.
	errSelfCheck = errors.New("seal: the signature does not verify")
	// errStale says a Forget, an Erase or a Close came while the pair was being opened: it is not kept, and the call is refused.
	errStale = errors.New("seal: the opened pair was dropped while it was being opened")
	// errRootKey says the root answered with another key_id than the one the block holds for it.
	errRootKey = errors.New("seal: the root answered with another key")
)

// pairRef names an opened pair in the cache: the whole context it was opened under, and the SHA-256 of the blob. A call with any other
// field, or another blob, is another reference, so one context never reaches the key that another opened.
type pairRef struct {
	domain, installation, scope, purpose string
	generation                           uint64
	blob                                 [sha256.Size]byte
}

// flightRef names an open that is under way: the pair, and the kid the first caller expects, so that a pair is checked against the kid
// before it is kept, and callers that expect another kid do not share the check.
type flightRef struct {
	pairRef
	kid string
}

// revokedRef names a wrapped pair that RevokeWrapped refused: the purpose, the scope and the generation of its context, and its kid. The
// blob and the domain are not in it, so a blob that another party made for the same kid is refused too.
type revokedRef struct {
	purpose, scope string
	generation     uint64
	kid            string
}

// window is the interval of time in which a generation of a purpose may sign: from its start to its end plus the purpose's overlap. It is
// derived from the generation alone (generation = unix milliseconds / interval milliseconds, the rule of the token block's ring), never from
// a time that the caller gives. ok is false for a generation whose start is beyond what a time can hold.
func window(p Purpose, generation uint64) (start, end time.Time, ok bool) {
	ms := p.Interval.Milliseconds()
	if ms <= 0 || generation > uint64(math.MaxInt64/ms) { //nolint:gosec // ms is positive
		return time.Time{}, time.Time{}, false
	}
	start = time.UnixMilli(int64(generation) * ms) //nolint:gosec // bounded by the check above
	return start, start.Add(p.Interval + p.Overlap), true
}

// pairEntry is an opened signing pair in the cache. Users hold the read lock while they use the key, so it is never zeroed under a
// running signature.
type pairEntry struct {
	mu      sync.RWMutex
	key     *ecdsa.PrivateKey
	kid     string
	expires time.Time
	dead    bool
	// transient says the cache did not keep the entry (the block is closed): the call that used it wipes it.
	transient bool
}

// use runs fn with the key and its kid. It returns used == false when the entry was wiped before fn could run.
func (e *pairEntry) use(fn func(key *ecdsa.PrivateKey, kid string) error) (used bool, err error) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	if e.dead {
		return false, nil
	}
	return true, fn(e.key, e.kid)
}

// wipe zeroes the private scalar. Go gives no guarantee that no copy of the bytes lives elsewhere (the key's precomputed values and the
// scalar the signing routine made from it stay in the heap until they are collected), so this is best effort, as the data keys' is.
func (e *pairEntry) wipe() {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.key != nil {
		wipeScalar(e.key)
		e.key = nil
	}
	e.dead = true
}

// wipeScalar zeroes the words of the private scalar. ecdsa.PrivateKey.D is deprecated for modifying a key (it may invalidate the key's
// internal optimizations), and that is the point: the key is dead after this. The standard library has no call that wipes a key.
func wipeScalar(k *ecdsa.PrivateKey) {
	//nolint:staticcheck // SA1019: the one way to zero the scalar of an ecdsa key in memory; the key is not used after it
	clear(k.D.Bits())
	k.D.SetInt64(0) //nolint:staticcheck // SA1019: as above
}

// pairCache holds opened signing pairs, for no longer than the time to live and by the whole of the context and the blob.
type pairCache struct {
	mu     sync.Mutex
	m      map[pairRef]*pairEntry
	ttl    time.Duration
	now    func() time.Time
	closed bool
}

func newPairCache(ttl time.Duration, now func() time.Time) *pairCache {
	return &pairCache{m: map[pairRef]*pairEntry{}, ttl: ttl, now: now}
}

// get returns the live entry of ref, or nil. An expired entry is wiped and dropped.
func (c *pairCache) get(ref pairRef) *pairEntry {
	c.mu.Lock()
	defer c.mu.Unlock()
	e := c.m[ref]
	if e == nil {
		return nil
	}
	if !c.now().Before(e.expires) {
		delete(c.m, ref)
		go e.wipe()
		return nil
	}
	return e
}

// put keeps the pair of ref for the time to live, and never past notAfter (the end of its generation's window), and returns its entry,
// which now owns the key. It returns nil, and keeps nothing, when stale is set: a Forget, an Erase or a Close marked the open that made
// the pair before it ended. The check is made under the lock that the drops take, and the mark is set before they run, so a pair is
// either dropped after it is put, or never put. When the cache is full, expired entries go first, and then the one that expires first.
func (c *pairCache) put(ref pairRef, key *ecdsa.PrivateKey, kid string, notAfter time.Time, stale *atomic.Bool) *pairEntry {
	now := c.now()
	e := &pairEntry{key: key, kid: kid, expires: now.Add(c.ttl)}
	if notAfter.Before(e.expires) {
		e.expires = notAfter
	}
	c.mu.Lock()
	if stale.Load() {
		c.mu.Unlock()
		return nil
	}
	if c.closed {
		c.mu.Unlock()
		e.transient = true // the block is closed: the call uses the key, and the cache does not keep it
		return e
	}
	var dead []*pairEntry
	if old := c.m[ref]; old != nil {
		dead = append(dead, old)
		delete(c.m, ref)
	}
	if len(c.m) >= MaxWrappedCache {
		var first pairRef
		var firstEntry *pairEntry
		for r, x := range c.m {
			if !now.Before(x.expires) {
				dead = append(dead, x)
				delete(c.m, r)
				continue
			}
			if firstEntry == nil || x.expires.Before(firstEntry.expires) {
				first, firstEntry = r, x
			}
		}
		if len(c.m) >= MaxWrappedCache && firstEntry != nil {
			dead = append(dead, firstEntry)
			delete(c.m, first)
		}
	}
	c.m[ref] = e
	c.mu.Unlock()
	for _, d := range dead {
		go d.wipe()
	}
	return e
}

// dropScope removes every entry of a scope that is of one of the purposes, and wipes the keys.
func (c *pairCache) dropScope(scope string, purposes []string) {
	c.mu.Lock()
	var dead []*pairEntry
	for ref, e := range c.m {
		if ref.scope == scope && slices.Contains(purposes, ref.purpose) {
			delete(c.m, ref)
			dead = append(dead, e)
		}
	}
	c.mu.Unlock()
	for _, e := range dead {
		e.wipe()
	}
}

// dropPair removes every entry that holds the pair of the purpose, scope, generation and kid (one per blob, and per domain, that opened
// to it), and wipes the keys.
func (c *pairCache) dropPair(r revokedRef) {
	c.mu.Lock()
	var dead []*pairEntry
	for ref, e := range c.m {
		if ref.purpose == r.purpose && ref.scope == r.scope && ref.generation == r.generation && e.kid == r.kid {
			delete(c.m, ref)
			dead = append(dead, e)
		}
	}
	c.mu.Unlock()
	for _, e := range dead {
		e.wipe()
	}
}

// sweep drops every entry that has ended, at its time to live or at the end of its generation's window, and zeroes its scalar: the
// block's sweeper calls it each minute, so a pair whose window has ended, which SignWrapped never looks up again, is still wiped on time.
// It wipes before it returns.
func (c *pairCache) sweep() {
	now := c.now()
	c.mu.Lock()
	var dead []*pairEntry
	for ref, e := range c.m {
		if !now.Before(e.expires) {
			delete(c.m, ref)
			dead = append(dead, e)
		}
	}
	c.mu.Unlock()
	for _, e := range dead {
		e.wipe()
	}
}

// forget drops and wipes every entry.
func (c *pairCache) forget() {
	c.mu.Lock()
	all := c.m
	c.m = map[pairRef]*pairEntry{}
	c.mu.Unlock()
	for _, e := range all {
		e.wipe()
	}
}

// close stops the cache from keeping pairs and wipes what it holds.
func (c *pairCache) close() {
	c.mu.Lock()
	c.closed = true
	c.mu.Unlock()
	c.forget()
}

// pairFlight is one open of a pair that is under way: the callers that want the same pair wait for it.
type pairFlight struct {
	done  chan struct{}
	entry *pairEntry
	err   error
	// stale is set by a Forget, an Erase of its scope and purpose, or a Close while the open is under way: the pair is then not kept.
	stale atomic.Bool
}

// validWrappedScope says whether s is a scope of a wrapped pair: the key port's rule for a context field, 1 to 1024 octets.
func validWrappedScope(s string) bool {
	return purpose.ValidateContext(&keyv1alpha1.EncryptionContext{Domain: "-", Installation: "-", Scope: s, Purpose: "-"}) == ""
}

// staleFlights marks the opens that are under way and match, so that none of them keeps its pair, and moves the wipe epoch on, so that an
// open that has not started yet, of a call that began before this drop, is marked as it starts (openPair). A drop of the cache calls it
// first. The epoch is global: a drop of one scope also makes the opens of other scopes that were already under way refuse once (reason
// stale, which a caller may repeat), and never the other way.
func (b *Block) staleFlights(match func(flightRef) bool) {
	b.flightMu.Lock()
	defer b.flightMu.Unlock()
	b.wipeEpoch.Add(1)
	for ref, f := range b.pairFlights {
		if match(ref) {
			f.stale.Store(true)
		}
	}
}

// dropPairs forgets the opened pairs of a scope and of the wrapped purposes named, and the opens of them that are under way.
func (b *Block) dropPairs(scope string, purposes []string) {
	if len(purposes) == 0 {
		return
	}
	b.staleFlights(func(r flightRef) bool { return r.scope == scope && slices.Contains(purposes, r.purpose) })
	b.pairs.dropScope(scope, purposes)
}

// isRevoked says whether RevokeWrapped refused the pair and the refusal has not ended. An entry whose generation's window has ended is
// removed as it is found.
func (b *Block) isRevoked(r revokedRef) bool {
	now := b.opts.Now()
	b.revokeMu.Lock()
	defer b.revokeMu.Unlock()
	until, ok := b.revoked[r]
	if !ok {
		return false
	}
	if !now.Before(until) {
		delete(b.revoked, r)
		return false
	}
	return true
}

// refusePair puts the pair in the set of the refused, until the end of its generation's window, and removes every entry whose window has
// ended: the set holds no more than the pairs revoked inside the windows that are open, and needs no job to clean it.
func (b *Block) refusePair(r revokedRef, until time.Time) {
	now := b.opts.Now()
	b.revokeMu.Lock()
	defer b.revokeMu.Unlock()
	for old, end := range b.revoked {
		if !now.Before(end) {
			delete(b.revoked, old)
		}
	}
	b.revoked[r] = until
}

// kidOf is the kid of a public key: the RFC 7638 thumbprint, base64url without padding (the thumbprint rule of record 0020), and the
// name of its curve in a JWK. It refuses a key that is not on P-256 or P-384.
func kidOf(pub *ecdsa.PublicKey) (kid, crv string, ok bool) {
	switch pub.Curve {
	case elliptic.P256():
		crv = "P-256"
	case elliptic.P384():
		crv = "P-384"
	default:
		return "", "", false
	}
	ek, err := pub.ECDH()
	if err != nil {
		return "", "", false
	}
	sum := jwkThumbprint(crv, ek.Bytes())
	return base64.RawURLEncoding.EncodeToString(sum[:]), crv, true
}

// validKid says whether s has the form of a kid, so that a form that cannot be one is refused before the root is asked.
func validKid(s string) bool {
	if len(s) != kidLen {
		return false
	}
	raw, err := base64.RawURLEncoding.DecodeString(s)
	return err == nil && len(raw) == sha256.Size && base64.RawURLEncoding.EncodeToString(raw) == s
}

// algorithmCurve is the curve of an algorithm of SignWrapped.
func algorithmCurve(algorithm string) elliptic.Curve {
	switch algorithm {
	case purpose.ES256:
		return elliptic.P256()
	case purpose.ES384:
		return elliptic.P384()
	}
	return nil
}

// SignWrapped signs content with a signing pair that the caller keeps as a blob under the root (record 0050). The order is fixed:
//
//  1. the form of the call, with no key and no root: the purpose (a UseSignWrapped purpose of the declaration, so an anchor purpose is
//     refused here), the context by the key port's one rule (purpose.ValidateContext), the blob, the kid, the algorithm and the size;
//  2. the window: the generation must be one whose window holds now, computed from the generation alone (window); a generation that has
//     not started, or ended more than the purpose's overlap ago, is refused, and neither the rules nor the root is asked;
//  3. the set of the revoked: a pair that RevokeWrapped named, and whose generation's window has not ended, is refused
//     (failed_precondition, reason revoked) before the rules and the root are asked;
//  4. the host's rules, with the operation, the purpose, the scope, the generation, the domain, the kid and the content, on every call and
//     on every attempt, the pair cached or not: a refusal here is the end, and the root is never asked;
//  5. the pair, from the cache or opened through the root with Decrypt under the whole of the context;
//  6. the opened key is the key of the kid, and its curve is the algorithm's (a pair that fails either is never kept);
//  7. the signature, which the block verifies under the opened key before it answers.
func (b *Block) SignWrapped(ctx context.Context, req *connect.Request[sealv1alpha1.SignWrappedRequest]) (*connect.Response[sealv1alpha1.SignWrappedResponse], error) {
	m := req.Msg
	p, ok := b.purposeOf(m.GetPurpose(), UseSignWrapped)
	if !ok {
		return nil, b.refuse(ctx, OpSignWrapped, m.GetPurpose(), connect.CodeInvalidArgument, ReasonPurpose, "purpose")
	}
	if field := purpose.ValidateContext(&keyv1alpha1.EncryptionContext{
		Domain: m.GetDomain(), Installation: m.GetInstallation(), Scope: m.GetScope(), Purpose: p.Name, Generation: m.GetGeneration(),
	}); field != "" {
		return nil, b.refuse(ctx, OpSignWrapped, p.Name, connect.CodeInvalidArgument, ReasonContext, strings.TrimPrefix(field, "context."))
	}
	switch {
	case m.GetInstallation() != b.opts.Installation:
		// A blob of another installation cannot open under this block's root; the block says so without asking.
		return nil, b.refuse(ctx, OpSignWrapped, p.Name, connect.CodeInvalidArgument, ReasonBlob, "installation")
	case len(m.GetBlob()) == 0 || len(m.GetBlob()) > MaxWrappedBlob:
		return nil, b.refuse(ctx, OpSignWrapped, p.Name, connect.CodeInvalidArgument, ReasonBlob, "blob")
	case !validKid(m.GetKid()):
		return nil, b.refuse(ctx, OpSignWrapped, p.Name, connect.CodeFailedPrecondition, ReasonKey, "kid")
	case (m.GetAlgorithm() != purpose.ES256 && m.GetAlgorithm() != purpose.ES384) || m.GetAlgorithm() != p.Algorithm:
		return nil, b.refuse(ctx, OpSignWrapped, p.Name, connect.CodeInvalidArgument, ReasonAlgorithm, "algorithm")
	case len(m.GetContent()) > MaxValue:
		return nil, b.refuse(ctx, OpSignWrapped, p.Name, connect.CodeInvalidArgument, ReasonSize, "content")
	}
	ref := pairRef{
		domain: m.GetDomain(), installation: m.GetInstallation(), scope: m.GetScope(), purpose: p.Name, generation: m.GetGeneration(),
		blob: sha256.Sum256(m.GetBlob()),
	}
	var der []byte
	for range 3 {
		// The wipe epoch is read before the window, the set of the revoked and the rules are asked, so that any Forget, Erase, Close or
		// RevokeWrapped that lands after this point, in the rules, between the cache lookup and the start of the open, or during it,
		// makes the open stale: it is never kept (openPair). RevokeWrapped puts the pair in the set before it moves the epoch, so a call
		// that read the epoch after the move sees the set.
		epoch := b.wipeEpoch.Load()
		if b.afterEpoch != nil {
			b.afterEpoch()
		}
		// Every attempt asks for the window, the set and the rules again: a retry is a new decision, and time has passed.
		start, end, ok := window(p, ref.generation)
		if now := b.opts.Now(); !ok || now.Before(start) || !now.Before(end) {
			return nil, b.refuse(ctx, OpSignWrapped, p.Name, connect.CodeFailedPrecondition, ReasonGeneration, "generation")
		}
		if b.isRevoked(revokedRef{purpose: p.Name, scope: m.GetScope(), generation: m.GetGeneration(), kid: m.GetKid()}) {
			return nil, b.refuse(ctx, OpSignWrapped, p.Name, connect.CodeFailedPrecondition, ReasonRevoked, "kid")
		}
		if _, err := b.decide(ctx, Request{
			Op: OpSignWrapped, Purpose: p.Name, Scope: m.GetScope(), PairGeneration: m.GetGeneration(), Domain: m.GetDomain(), KeyID: m.GetKid(),
			Content: m.GetContent(), Authorization: m.GetAuthorization(),
		}, "purpose"); err != nil {
			return nil, err
		}
		e := b.pairs.get(ref)
		if e == nil {
			var err error
			if e, err = b.openPair(ctx, ref, p, m.GetKid(), end, epoch, m.GetBlob()); err != nil {
				return nil, b.pairFailure(ctx, p.Name, err)
			}
		}
		if b.afterGet != nil {
			b.afterGet()
		}
		used, err := e.use(func(key *ecdsa.PrivateKey, kid string) error {
			var serr error
			der, serr = signWithPair(key, kid, m.GetKid(), p.Algorithm, m.GetContent())
			return serr
		})
		if e.transient {
			e.wipe()
		}
		if !used {
			continue // the entry was wiped between get and use (it expired, or was dropped): open it again
		}
		if err != nil {
			return nil, b.pairFailure(ctx, p.Name, err)
		}
		raw, err := signature.DERToRaw(p.Algorithm, der)
		if err != nil {
			return nil, b.refuse(ctx, OpSignWrapped, p.Name, connect.CodeInternal, ReasonKey, "")
		}
		return connect.NewResponse(&sealv1alpha1.SignWrappedResponse{SignatureDer: der, SignatureRaw: raw, Kid: m.GetKid(), Algorithm: p.Algorithm, StartId: b.startID}), nil
	}
	return nil, b.refuse(ctx, OpSignWrapped, p.Name, connect.CodeUnavailable, ReasonRoot, "")
}

// RevokeWrapped refuses a wrapped pair from now on, whoever holds its blob. The pair is named by the purpose, the scope, the generation
// and the kid; the call carries no blob. The order is fixed:
//
//  1. the form of the call: a wrapped purpose, a scope by the key port's context rule, a kid, and a generation whose window the block can
//     compute (the same rules as SignWrapped; a generation that has not started is accepted, so that a pair made ahead can be revoked,
//     but not one that starts more than the interval and the overlap after now: a ring makes nothing further ahead);
//  2. the host's rules, with the operation revoke_wrapped, the purpose, the scope, the generation and the kid: a refusal is the end, and
//     nothing is dropped or stored;
//  3. the pair is put in the set of the revoked until the end of its generation's window (its start, the interval and the overlap: the
//     end that SignWrapped holds the generation to), so the memory of the set is bounded by the windows and needs no job; a call for a
//     generation whose window has ended is accepted and stores nothing, because SignWrapped refuses it already;
//  4. every opened pair that holds the kid is dropped and wiped, and the opens of it that are under way are marked stale, so none is kept.
//
// The set lives in this instance's memory: a restart forgets it, and the generation's window still bounds what a holder of the blob can
// do. The answer, like SignWrapped's and Capabilities', carries the start_id of this start, so that a caller sees the restart and tells
// the block again. The set is put before the opens are marked, which is the order SignWrapped relies on (it reads the wipe epoch first).
func (b *Block) RevokeWrapped(ctx context.Context, req *connect.Request[sealv1alpha1.RevokeWrappedRequest]) (*connect.Response[sealv1alpha1.RevokeWrappedResponse], error) {
	m := req.Msg
	p, ok := b.purposeOf(m.GetPurpose(), UseSignWrapped)
	if !ok {
		return nil, b.refuse(ctx, OpRevokeWrapped, m.GetPurpose(), connect.CodeInvalidArgument, ReasonPurpose, "purpose")
	}
	switch {
	case !validWrappedScope(m.GetScope()):
		return nil, b.refuse(ctx, OpRevokeWrapped, p.Name, connect.CodeInvalidArgument, ReasonContext, "scope")
	case !validKid(m.GetKid()):
		return nil, b.refuse(ctx, OpRevokeWrapped, p.Name, connect.CodeFailedPrecondition, ReasonKey, "kid")
	}
	// A generation beyond the next one is refused: a ring makes its pairs at most one generation ahead, and an entry of a far-future
	// generation would stay in the set until that window ended, so that the set grew with every such call. The purpose's overlap is the
	// allowance for a caller whose clock is ahead of this block's; with an Overlap of 0 there is none, and such a call is refused until
	// this block's clock catches up (SignWrapped refuses that generation meanwhile too: it has not started here).
	start, end, ok := window(p, m.GetGeneration())
	if !ok || start.After(b.opts.Now().Add(p.Interval+p.Overlap)) {
		return nil, b.refuse(ctx, OpRevokeWrapped, p.Name, connect.CodeFailedPrecondition, ReasonGeneration, "generation")
	}
	if _, err := b.decide(ctx, Request{
		Op: OpRevokeWrapped, Purpose: p.Name, Scope: m.GetScope(), PairGeneration: m.GetGeneration(), KeyID: m.GetKid(), Authorization: m.GetAuthorization(),
	}, "purpose"); err != nil {
		return nil, err
	}
	if !b.opts.Now().Before(end) {
		return connect.NewResponse(&sealv1alpha1.RevokeWrappedResponse{StartId: b.startID}), nil // SignWrapped refuses the generation already: nothing to keep
	}
	r := revokedRef{purpose: p.Name, scope: m.GetScope(), generation: m.GetGeneration(), kid: m.GetKid()}
	b.refusePair(r, end)
	if b.betweenRevoke != nil {
		b.betweenRevoke()
	}
	b.staleFlights(func(f flightRef) bool {
		return f.purpose == r.purpose && f.scope == r.scope && f.generation == r.generation && f.kid == r.kid
	})
	b.pairs.dropPair(r)
	b.observe(ctx, Event{Action: EventRevokePair, Purpose: p.Name, Scope: r.scope, PairGeneration: r.generation})
	return connect.NewResponse(&sealv1alpha1.RevokeWrappedResponse{StartId: b.startID}), nil
}

// signWithPair checks the opened key against the kid the caller named and the curve of the algorithm, signs the digest of content, and
// verifies the signature under the key's own public key before it returns it.
func signWithPair(key *ecdsa.PrivateKey, kid, want, algorithm string, content []byte) ([]byte, error) {
	if kid != want {
		return nil, errKidMismatch
	}
	if key.Curve != algorithmCurve(algorithm) {
		return nil, errCurve
	}
	d := digest(algorithm, content)
	der, err := ecdsa.SignASN1(rand.Reader, key, d)
	if err != nil {
		return nil, fmt.Errorf("seal: sign: %w", err)
	}
	if !ecdsa.VerifyASN1(&key.PublicKey, d, der) {
		return nil, errSelfCheck
	}
	return der, nil
}

// pairFailure turns the error of an open or a signature into the refusal of the call.
func (b *Block) pairFailure(ctx context.Context, p string, err error) error {
	var ce *connect.Error
	switch {
	case errors.As(err, &ce):
		return ce
	case errors.Is(err, errPairBlob):
		return b.refuse(ctx, OpSignWrapped, p, connect.CodeInvalidArgument, ReasonBlob, "blob")
	case errors.Is(err, errKidMismatch):
		return b.refuse(ctx, OpSignWrapped, p, connect.CodeFailedPrecondition, ReasonKey, "kid")
	case errors.Is(err, errCurve):
		return b.refuse(ctx, OpSignWrapped, p, connect.CodeFailedPrecondition, ReasonAlgorithm, "algorithm")
	case errors.Is(err, errRoot):
		return b.refuse(ctx, OpSignWrapped, p, connect.CodeUnavailable, ReasonRoot, "")
	case errors.Is(err, errRootKey):
		return b.refuse(ctx, OpSignWrapped, p, connect.CodeFailedPrecondition, ReasonRoot, "")
	case errors.Is(err, errStale):
		return b.refuse(ctx, OpSignWrapped, p, connect.CodeUnavailable, ReasonStale, "")
	case errors.Is(err, context.Canceled):
		return connect.NewError(connect.CodeCanceled, errors.New("canceled"))
	case errors.Is(err, context.DeadlineExceeded):
		return connect.NewError(connect.CodeDeadlineExceeded, errors.New("deadline exceeded"))
	}
	return b.refuse(ctx, OpSignWrapped, p, connect.CodeInternal, ReasonKey, "")
}

// openPair opens the pair of ref from its blob, once for all the callers that ask for it at the same time, on the first caller's
// context without its cancellation and under openTimeout, as openShared does for a data key.
//
// The open checks the pair against the kid and the curve of the purpose's algorithm before it keeps it, and keeps it only until notAfter,
// the end of its generation's window: a pair that fails a check, or that a Forget, an Erase or a Close overtook, is wiped and never
// cached. Callers that expect another kid have an open of their own.
//
// epoch is the wipe epoch that the call read before it asked the rules. An open that starts when the epoch has moved on is stale from
// the start: a Forget, an Erase or a Close landed after the call began and before there was an open for it to mark, and the pair must not
// be cached after that wipe. The epoch moves and the marks are made under flightMu, as the flight is made, so no wipe falls between.
func (b *Block) openPair(ctx context.Context, ref pairRef, p Purpose, kid string, notAfter time.Time, epoch uint64, blob []byte) (*pairEntry, error) {
	fr := flightRef{pairRef: ref, kid: kid}
	b.flightMu.Lock()
	f, ok := b.pairFlights[fr]
	if !ok {
		f = &pairFlight{done: make(chan struct{})}
		if b.wipeEpoch.Load() != epoch {
			f.stale.Store(true)
		}
		b.pairFlights[fr] = f
		go b.runPairFlight(context.WithoutCancel(ctx), fr, p.Algorithm, notAfter, append([]byte(nil), blob...), f)
	}
	b.flightMu.Unlock()
	select {
	case <-f.done:
		return f.entry, f.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (b *Block) runPairFlight(ctx context.Context, fr flightRef, algorithm string, notAfter time.Time, blob []byte, f *pairFlight) {
	defer func() {
		if r := recover(); r != nil {
			f.entry, f.err = nil, fmt.Errorf("seal: opening a wrapped pair panicked (%T)", r)
		}
		b.flightMu.Lock()
		delete(b.pairFlights, fr)
		b.flightMu.Unlock()
		close(f.done)
	}()
	ctx, cancel := context.WithTimeout(ctx, openTimeout)
	defer cancel()
	key, kid, err := b.decryptPair(ctx, fr.pairRef, blob)
	if err != nil {
		f.err = err
		return
	}
	// The checks come before the pair is kept: a pair that is not the kid's, or is on another curve, never enters the cache.
	switch {
	case kid != fr.kid:
		wipeScalar(key)
		f.err = errKidMismatch
		return
	case key.Curve != algorithmCurve(algorithm):
		wipeScalar(key)
		f.err = errCurve
		return
	}
	e := b.pairs.put(fr.pairRef, key, kid, notAfter, &f.stale)
	if e == nil {
		wipeScalar(key) // overtaken by a Forget, an Erase or a Close: nothing is kept, and the call is refused
		f.err = errStale
		return
	}
	f.entry = e
	b.observe(ctx, Event{Action: EventOpenPair, Purpose: fr.purpose, Scope: fr.scope, PairGeneration: fr.generation})
}

// checkRoot holds the key_id that the root answers to the one the block has: the host's RootKeyID, or else the first answer. A different
// key, or an empty answer where one is held, is errRootKey.
func (b *Block) checkRoot(id string) error {
	b.rootMu.Lock()
	defer b.rootMu.Unlock()
	if b.rootKeyID == "" {
		b.rootKeyID = id
		return nil
	}
	if id != b.rootKeyID {
		return errRootKey
	}
	return nil
}

// decryptPair asks the root to open the blob under the whole of the context, parses the PKCS#8 DER it opens to, and zeroes the DER.
func (b *Block) decryptPair(ctx context.Context, ref pairRef, blob []byte) (*ecdsa.PrivateKey, string, error) {
	res, err := b.opts.Keys.Decrypt(ctx, connect.NewRequest(&keyv1alpha1.DecryptRequest{
		Purpose: b.opts.RootPurpose,
		Context: &keyv1alpha1.EncryptionContext{
			Domain: ref.domain, Installation: ref.installation, Scope: ref.scope, Purpose: ref.purpose, Generation: ref.generation,
		},
		Blob: blob,
	}))
	if err != nil {
		if r, ok := refusal.Reason(err); ok && r == "blob" && connect.CodeOf(err) == connect.CodeInvalidArgument {
			return nil, "", errPairBlob
		}
		if ctx.Err() != nil {
			return nil, "", ctx.Err()
		}
		return nil, "", errRoot
	}
	der := res.Msg.GetPlaintext()
	if err := b.checkRoot(res.Msg.GetKeyId()); err != nil {
		clear(der) // the key of another root is not read
		return nil, "", err
	}
	parsed, err := x509.ParsePKCS8PrivateKey(der)
	clear(der) // the DER holds the private key: it does not outlive the parse
	if err != nil {
		return nil, "", errPairBlob
	}
	key, ok := parsed.(*ecdsa.PrivateKey)
	if !ok {
		return nil, "", errPairBlob
	}
	kid, _, ok := kidOf(&key.PublicKey)
	if !ok {
		wipeScalar(key)
		return nil, "", errPairBlob
	}
	return key, kid, nil
}
