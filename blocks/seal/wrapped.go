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
	"sync"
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
	ReasonRoot      = "root"      // the root layer of the key port did not answer
)

// The limits of SignWrapped.
const (
	// MaxWrappedBlob is the longest blob that the block passes to the root: a P-384 private key under a symmetric root is a few hundred
	// octets, and the root layer takes at most 4096 octets of key material.
	MaxWrappedBlob = 8192
	// MaxContextValue is the longest value of a field of the context, as the drivers of the key port take it.
	MaxContextValue = 1024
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
)

// pairRef names an opened pair in the cache: the whole context it was opened under, and the SHA-256 of the blob. A call with any other
// field, or another blob, is another reference, so one context never reaches the key that another opened.
type pairRef struct {
	domain, installation, scope, purpose string
	generation                           uint32
	blob                                 [sha256.Size]byte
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

// put keeps the pair of ref for the time to live and returns its entry, which now owns the key. When the cache is full, expired entries
// go first, and then the one that expires first.
func (c *pairCache) put(ref pairRef, key *ecdsa.PrivateKey, kid string) *pairEntry {
	now := c.now()
	e := &pairEntry{key: key, kid: kid, expires: now.Add(c.ttl)}
	c.mu.Lock()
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

// dropScope removes every entry of a scope, of every purpose, and wipes the keys.
func (c *pairCache) dropScope(scope string) {
	c.mu.Lock()
	var dead []*pairEntry
	for ref, e := range c.m {
		if ref.scope == scope {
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
//     refused here), the scope, the context, the blob, the kid, the algorithm and the size;
//  2. the host's rules, with the operation, the purpose, the scope, the generation, the domain, the kid and the content, on every call,
//     the pair cached or not: a refusal here is the end, and the root is never asked;
//  3. the pair, from the cache or opened through the root with Decrypt under the whole of the context;
//  4. the opened key is the key of the kid, and its curve is the algorithm's;
//  5. the signature, which the block verifies under the opened key before it answers.
func (b *Block) SignWrapped(ctx context.Context, req *connect.Request[sealv1alpha1.SignWrappedRequest]) (*connect.Response[sealv1alpha1.SignWrappedResponse], error) {
	m := req.Msg
	p, ok := b.purposeOf(m.GetPurpose(), UseSignWrapped)
	if !ok {
		return nil, b.refuse(ctx, OpSignWrapped, m.GetPurpose(), connect.CodeInvalidArgument, ReasonPurpose, "purpose")
	}
	switch {
	case !validScope(m.GetScope()):
		return nil, b.refuse(ctx, OpSignWrapped, p.Name, connect.CodeInvalidArgument, ReasonScope, "scope")
	case m.GetScope() == "":
		return nil, b.refuse(ctx, OpSignWrapped, p.Name, connect.CodeInvalidArgument, ReasonContext, "scope")
	case m.GetDomain() == "" || len(m.GetDomain()) > MaxContextValue:
		return nil, b.refuse(ctx, OpSignWrapped, p.Name, connect.CodeInvalidArgument, ReasonContext, "domain")
	case m.GetInstallation() == "" || len(m.GetInstallation()) > MaxContextValue:
		return nil, b.refuse(ctx, OpSignWrapped, p.Name, connect.CodeInvalidArgument, ReasonContext, "installation")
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
	if _, err := b.decide(ctx, Request{
		Op: OpSignWrapped, Purpose: p.Name, Scope: m.GetScope(), Generation: m.GetGeneration(), Domain: m.GetDomain(), KeyID: m.GetKid(),
		Content: m.GetContent(), Authorization: m.GetAuthorization(),
	}, "purpose"); err != nil {
		return nil, err
	}
	ref := pairRef{
		domain: m.GetDomain(), installation: m.GetInstallation(), scope: m.GetScope(), purpose: p.Name, generation: m.GetGeneration(),
		blob: sha256.Sum256(m.GetBlob()),
	}
	var der []byte
	for range 3 {
		e := b.pairs.get(ref)
		if e == nil {
			var err error
			if e, err = b.openPair(ctx, ref, m.GetBlob()); err != nil {
				return nil, b.pairFailure(ctx, p.Name, err)
			}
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
		return connect.NewResponse(&sealv1alpha1.SignWrappedResponse{SignatureDer: der, SignatureRaw: raw, Kid: m.GetKid(), Algorithm: p.Algorithm}), nil
	}
	return nil, b.refuse(ctx, OpSignWrapped, p.Name, connect.CodeUnavailable, ReasonRoot, "")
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
	case errors.Is(err, context.Canceled):
		return connect.NewError(connect.CodeCanceled, errors.New("canceled"))
	case errors.Is(err, context.DeadlineExceeded):
		return connect.NewError(connect.CodeDeadlineExceeded, errors.New("deadline exceeded"))
	}
	return b.refuse(ctx, OpSignWrapped, p, connect.CodeInternal, ReasonKey, "")
}

// openPair opens the pair of ref from its blob, once for all the callers that ask for it at the same time, on the first caller's
// context without its cancellation and under openTimeout, as openShared does for a data key.
func (b *Block) openPair(ctx context.Context, ref pairRef, blob []byte) (*pairEntry, error) {
	b.flightMu.Lock()
	f, ok := b.pairFlights[ref]
	if !ok {
		f = &pairFlight{done: make(chan struct{})}
		b.pairFlights[ref] = f
		go b.runPairFlight(context.WithoutCancel(ctx), ref, append([]byte(nil), blob...), f)
	}
	b.flightMu.Unlock()
	select {
	case <-f.done:
		return f.entry, f.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (b *Block) runPairFlight(ctx context.Context, ref pairRef, blob []byte, f *pairFlight) {
	defer func() {
		if r := recover(); r != nil {
			f.entry, f.err = nil, fmt.Errorf("seal: opening a wrapped pair panicked (%T)", r)
		}
		b.flightMu.Lock()
		delete(b.pairFlights, ref)
		b.flightMu.Unlock()
		close(f.done)
	}()
	ctx, cancel := context.WithTimeout(ctx, openTimeout)
	defer cancel()
	key, kid, err := b.decryptPair(ctx, ref, blob)
	if err != nil {
		f.err = err
		return
	}
	f.entry = b.pairs.put(ref, key, kid)
	b.observe(ctx, Event{Action: EventOpenPair, Purpose: ref.purpose, Scope: ref.scope, Generation: ref.generation})
}

// decryptPair asks the root to open the blob under the whole of the context, parses the PKCS#8 DER it opens to, and zeroes the DER.
func (b *Block) decryptPair(ctx context.Context, ref pairRef, blob []byte) (*ecdsa.PrivateKey, string, error) {
	res, err := b.opts.Keys.Decrypt(ctx, connect.NewRequest(&keyv1alpha1.DecryptRequest{
		Purpose: b.opts.RootPurpose,
		Context: &keyv1alpha1.EncryptionContext{
			Domain: ref.domain, Installation: ref.installation, Scope: ref.scope, Purpose: ref.purpose, Generation: uint64(ref.generation),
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
