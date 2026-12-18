package seal

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"errors"
	"fmt"
	"slices"
	"sort"
	"sync/atomic"
	"time"

	"connectrpc.com/connect"

	sealv1alpha1 "github.com/truvity/atoom/blocks/seal/gen/atoom/seal/v1alpha1"
	"github.com/truvity/atoom/blocks/seal/internal/wrap"
	keyv1alpha1 "github.com/truvity/atoom/key/gen/atoom/key/v1alpha1"
)

// errNoKey says there is no wrap of the data key at all: the key was never made, or it was erased.
var errNoKey = errors.New("seal: no such data key")

// errNotWrapped says the data key exists and no wrap of it is for this instance yet: another instance made it and no Rewrap has wrapped
// it for this one. A new key is never made then, because it would lose the create race at best and split the scope's data across two
// keys at worst.
var errNotWrapped = errors.New("seal: the data key has no wrap for this instance yet")

// errNoSelf says this instance is not among the recipients, so a key it made would be lost with its cache entry.
var errNoSelf = errors.New("seal: this instance's wrapping key is not among the recipients")

// errNoList says a pass was asked to remove the wraps of recipients that are not listed, and the host gave the block no list to match them
// to: with none, the recipients are this instance alone and every other wrap would go.
var errNoList = errors.New("seal: no list of recipients to match the wraps to")

// errKeyPort is a call to the key port that failed.
var errKeyPort = errors.New("seal: the key port failed")

// errKeyStale says a Forget, an Erase, a drop of a Rewrap, a mark or a Close came while the data key was being opened or made: it is not
// kept. A call opens the key again; one that a drop overtakes on every attempt is refused (unavailable, reason stale).
var errKeyStale = errors.New("seal: the data key was dropped while it was being opened")

// errNotKept says a make found or wrote the wraps of its key, and a drop overtook it before the key was put: the key is in the store as
// the make read or wrote it, and not in the cache. A call goes round again (it is an errKeyStale); a rotation takes the generation as made.
var errNotKept = fmt.Errorf("%w: the key was made and not kept", errKeyStale)

// errEraseBusy says the wraps of a line kept coming back while it was erased (another instance made the key again, or wrote wraps, at
// every pass): the caller is told the store did not answer, and may erase again.
var errEraseBusy = fmt.Errorf("%w: the wraps of a line kept coming back while it was erased", errStore)

// errWrapBusy says the wraps of a key kept changing under the writes of a Rewrap pass.
var errWrapBusy = fmt.Errorf("%w: the wraps of a key kept changing while they were written", errStore)

// openTimeout bounds one open of a key from its wrap: the read of the wrap and the ECDH of the key port. A stuck driver ends the open
// with this, and not the callers one by one.
const openTimeout = 20 * time.Second

// eraseAttempts bounds the passes of list and delete that an Erase makes over one line before it gives up.
const eraseAttempts = 8

// wrapAttempts bounds the guarded writes of one key's missing wraps in a Rewrap pass, when other instances write some of them first.
const wrapAttempts = 4

// flight is one open of a key that is under way: the callers that want the same key wait for it.
type flight struct {
	done  chan struct{}
	entry *entry
	err   error
	// stale is set by a Forget, an Erase of its line, a drop of a Rewrap, a mark of its generation or a Close while the open is under
	// way: the key is then not kept (staleKeys).
	stale atomic.Bool
}

// staleKeys marks the opens and the makes of data keys that are under way and match, so that none of them keeps its key. Every drop of
// the data-key cache calls it first. An open (openShared) or a make registers itself under flightMu before it reads the store, and every
// drop changes the store (an Erase's deletes, a mark) or reads it (a Rewrap's listing) before it calls this: a drop that came before the
// registration is seen in what the open or the make reads, and one that comes after finds it here. The mark is set before the drop, and
// the cache checks it under the lock that the drop takes (cache.put), so a key read before the drop is either dropped after it is put, or
// never put. Only the keys that match are marked: a drop of one line does not disturb an open or a make of another.
func (b *Block) staleKeys(match func(keyRef) bool) {
	b.flightMu.Lock()
	defer b.flightMu.Unlock()
	for ref, f := range b.flights {
		if match(ref) {
			f.stale.Store(true)
		}
	}
	for ref, m := range b.makes {
		if match(ref) {
			m.Store(true)
		}
	}
}

func (b *Block) wrapContext(ref keyRef, recipient string) wrap.Context {
	return wrap.Context{
		Domain: b.opts.WrapDomain, Installation: b.opts.Installation, Scope: scopePart(ref.scope),
		Purpose: ref.purpose, Generation: ref.generation, Recipient: recipient,
	}
}

// withKey runs fn with the data key of ref, opened from this instance's wrap and cached. With create, a key that has no wrap at all is
// made first. The bytes are valid only during fn.
func (b *Block) withKey(ctx context.Context, ref keyRef, create bool, fn func(key []byte) error) error {
	return b.withKeyMarked(ctx, ref, create, func(key []byte, _ bool) error { return fn(key) })
}

// withKeyMarked is withKey with the generation's compromised mark, as read when the key entered the cache.
func (b *Block) withKeyMarked(ctx context.Context, ref keyRef, create bool, fn func(key []byte, compromised bool) error) error {
	return b.withEntry(ctx, ref, create, func(key []byte, compromised bool, _ []byte) error { return fn(key, compromised) })
}

// withEntry is withKeyMarked with the identity of the wrap that the key was opened from (entry.from).
func (b *Block) withEntry(ctx context.Context, ref keyRef, create bool, fn func(key []byte, compromised bool, from []byte) error) error {
	last := errNotWrapped
	for range 3 {
		e := b.cache.get(ref)
		if e == nil {
			var err error
			e, err = b.openShared(ctx, ref)
			if errors.Is(err, errNoKey) && create {
				e, err = b.make(ctx, ref)
			}
			if errors.Is(err, errKeyStale) {
				// A drop overtook the open: go round again and read the store as the drop left it. After an Erase the key is gone, so an
				// open is refused and a seal that may make a key makes a new one.
				last = err
				continue
			}
			if err != nil {
				return err
			}
		}
		if used, err := e.use(fn); used {
			return err
		}
		// The entry was wiped between get and use (it expired, or was dropped): load it again.
	}
	return last
}

// openShared opens the key of ref from this instance's wrap, once for all the callers that ask for it at the same time. The work runs in
// a goroutine of its own, on the first caller's context without its cancellation (its values, the correlation id among them, stay) and
// under openTimeout, so a caller that goes away does not fail the others. Every caller waits for the open or for its own context. The
// flight is registered before it reads the store, so a drop that lands while it runs marks it (staleKeys).
func (b *Block) openShared(ctx context.Context, ref keyRef) (*entry, error) {
	b.flightMu.Lock()
	f, ok := b.flights[ref]
	if !ok {
		f = &flight{done: make(chan struct{})}
		b.flights[ref] = f
		go b.runFlight(context.WithoutCancel(ctx), ref, f)
	}
	b.flightMu.Unlock()
	select {
	case <-f.done:
		return f.entry, f.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (b *Block) runFlight(ctx context.Context, ref keyRef, f *flight) {
	defer func() {
		if r := recover(); r != nil {
			f.entry, f.err = nil, fmt.Errorf("seal: opening a data key panicked (%T)", r)
		}
		b.flightMu.Lock()
		delete(b.flights, ref)
		b.flightMu.Unlock()
		close(f.done)
	}()
	ctx, cancel := context.WithTimeout(ctx, openTimeout)
	defer cancel()
	key, from, err := b.openOwn(ctx, ref)
	if err != nil {
		f.err = err
		return
	}
	f.entry, f.err = b.putOpened(ctx, ref, key, from, f.stale.Load)
}

// putOpened reads the generation's mark and caches an opened key with it: the mark is read each time the cache refills. A mark that
// cannot be read keeps the key out of the cache, failing closed. A key that a drop overtook (stale) is zeroed and not kept: errKeyStale.
func (b *Block) putOpened(ctx context.Context, ref keyRef, key, from []byte, stale func() bool) (*entry, error) {
	compromised, err := b.readMark(ctx, ref)
	if err != nil {
		clear(key)
		return nil, err
	}
	e := b.cache.put(ref, key, from, compromised, stale)
	if e == nil {
		return nil, errKeyStale
	}
	return e, nil
}

// wrapID is the identity of a wrap: its ephemeral public key, drawn afresh for every wrap. Two wraps of one recipient at one generation
// (a key erased and made again) differ in it even when the store gives them the same version.
func wrapID(w *sealv1alpha1.DataKeyWrap) []byte {
	return slices.Clone(w.GetEphemeralPublic())
}

// openOwn reads this instance's wrap of ref and opens it, and returns the wrap's identity (wrapID) with the key: errNoKey when there is
// no wrap of the key at all, errNotWrapped when there are wraps and none is this instance's.
func (b *Block) openOwn(ctx context.Context, ref keyRef) (key, from []byte, err error) {
	w, found, err := b.getWrap(ctx, ref, b.recipient)
	if err != nil {
		return nil, nil, err
	}
	if !found {
		// The listing is read after the Get, so a key that another caller made in between shows up here, its wrap for this instance
		// included: open that one rather than answer that there is none.
		others, err := b.listWraps(ctx, b.linePrefix(ref.line()))
		if err != nil {
			return nil, nil, err
		}
		notWrapped := false
		for _, o := range others {
			if o.ref != ref {
				continue
			}
			if o.recipient == b.recipient {
				w = o.wrap
				break
			}
			notWrapped = true
		}
		switch {
		case w != nil:
		case notWrapped:
			return nil, nil, errNotWrapped
		default:
			return nil, nil, errNoKey
		}
	}
	key, err = b.unwrap(ctx, ref, w)
	if err != nil {
		return nil, nil, err
	}
	return key, wrapID(w), nil
}

// unwrap opens a wrap addressed to this instance: the key port does the ECDH with the wrapping key, the block derives the key-encryption
// key and unwraps. The shared secret is zeroed after use.
func (b *Block) unwrap(ctx context.Context, ref keyRef, w *sealv1alpha1.DataKeyWrap) ([]byte, error) {
	if w.GetPurpose() != ref.purpose || w.GetGeneration() != ref.generation || w.GetRecipient() != b.recipient {
		return nil, errors.New("seal: the wrap does not match its key")
	}
	if _, err := wrap.ParsePublic(w.GetEphemeralPublic()); err != nil {
		return nil, errors.New("seal: the wrap has a bad ephemeral key")
	}
	res, err := b.opts.Keys.Ecdh(ctx, connect.NewRequest(&keyv1alpha1.EcdhRequest{Purpose: b.opts.WrappingPurpose, PeerPublic: w.GetEphemeralPublic()}))
	if err != nil {
		return nil, errKeyPort
	}
	secret := res.Msg.GetSharedSecret()
	defer clear(secret)
	key, err := wrap.Unwrap(b.wrapContext(ref, b.recipient), secret, w.GetWrappedKey())
	if err != nil {
		return nil, errors.New("seal: the wrap does not open")
	}
	return key, nil
}

// recipient is a wrapping public key with its label.
type recipient struct {
	label string
	pub   *ecdh.PublicKey
}

// recipients returns who a data key is wrapped for, this instance included, sorted by label and each once.
func (b *Block) recipients(ctx context.Context) ([]recipient, error) {
	if b.opts.Recipients == nil {
		return []recipient{{label: b.recipient, pub: b.wrapping}}, nil
	}
	keys, err := b.opts.Recipients(ctx)
	if err != nil {
		return nil, fmt.Errorf("seal: the recipients: %w", err)
	}
	seen := map[string]bool{}
	var out []recipient
	for _, k := range keys {
		if k == nil {
			continue
		}
		l := recipientLabel(k)
		if seen[l] {
			continue
		}
		seen[l] = true
		out = append(out, recipient{label: l, pub: k})
	}
	if !seen[b.recipient] {
		return nil, errNoSelf
	}
	return out, nil
}

// wrapFor wraps dataKey for one recipient.
func (b *Block) wrapFor(ref keyRef, r recipient, dataKey []byte) (wrapItem, error) {
	eph, wrapped, err := wrap.Wrap(b.wrapContext(ref, r.label), r.pub, dataKey)
	if err != nil {
		return wrapItem{}, err
	}
	return wrapItem{ref: ref, recipient: r.label, wrap: &sealv1alpha1.DataKeyWrap{
		Purpose: ref.purpose, Generation: ref.generation, Recipient: r.label, EphemeralPublic: eph, WrappedKey: wrapped,
	}}, nil
}

// make makes the data key of ref when no wrap of it exists, one maker at a time: 32 random bytes from the operating system, wrapped for
// every recipient and written in one transaction of conditional creates. A create that loses means another instance made the key first:
// this one is discarded and the winner's is opened.
//
// The make is registered (b.makes) before it reads the store, as an open is, so that a drop of its key that lands while it runs marks it
// (staleKeys): the key is then not kept, and the make answers errNotKept, because the drop may have been an Erase that removed the wraps
// this make read or wrote.
func (b *Block) make(ctx context.Context, ref keyRef) (*entry, error) {
	b.makeMu.Lock()
	defer b.makeMu.Unlock()
	stale := &atomic.Bool{}
	b.flightMu.Lock()
	b.makes[ref] = stale
	b.flightMu.Unlock()
	defer func() {
		b.flightMu.Lock()
		delete(b.makes, ref)
		b.flightMu.Unlock()
	}()
	if e := b.cache.get(ref); e != nil {
		return e, nil
	}
	kept := func(e *entry, err error) (*entry, error) {
		if errors.Is(err, errKeyStale) {
			return nil, errNotKept
		}
		return e, err
	}
	key, from, err := b.openOwn(ctx, ref)
	switch {
	case err == nil:
		return kept(b.putOpened(ctx, ref, key, from, stale.Load))
	case !errors.Is(err, errNoKey):
		return nil, err
	}
	recips, err := b.recipients(ctx)
	if err != nil {
		return nil, err
	}
	key = make([]byte, wrap.DataKeyLen)
	if _, err := rand.Read(key); err != nil {
		return nil, fmt.Errorf("seal: random: %w", err)
	}
	items := make([]wrapItem, 0, len(recips))
	for _, r := range recips {
		it, err := b.wrapFor(ref, r, key)
		if err != nil {
			clear(key)
			return nil, fmt.Errorf("seal: wrap: %w", err)
		}
		items = append(items, it)
	}
	switch err := b.createWraps(ctx, items); {
	case err == nil:
	case errors.Is(err, errTaken):
		clear(key)
		key, from, err := b.openOwn(ctx, ref) // errNotWrapped if the winner left this instance out
		if err != nil {
			return nil, err
		}
		return kept(b.putOpened(ctx, ref, key, from, stale.Load))
	default:
		clear(key)
		return nil, err
	}
	b.observe(ctx, Event{Action: EventMake, Purpose: ref.purpose, Scope: ref.scope, Generation: ref.generation, Count: len(items)})
	from = nil
	for _, it := range items {
		if it.recipient == b.recipient {
			from = wrapID(it.wrap)
		}
		b.observe(ctx, Event{Action: EventWrap, Purpose: ref.purpose, Scope: ref.scope, Generation: ref.generation, Recipient: it.recipient})
	}
	e := b.cache.put(ref, key, from, false, stale.Load)
	if e == nil {
		return nil, errNotKept
	}
	return e, nil
}

// current returns the current generation of a line: the highest that has a wrap, or 0 when the key was never made (or was erased).
func (b *Block) current(ctx context.Context, l line) (uint32, error) {
	if g, ok := b.cache.generation(l); ok {
		return g, nil
	}
	wraps, err := b.listWraps(ctx, b.linePrefix(l))
	if err != nil {
		return 0, err
	}
	var g uint32
	for _, w := range wraps {
		g = max(g, w.ref.generation)
	}
	if g > 0 {
		b.cache.setGeneration(l, g)
	}
	return g, nil
}

// rotate makes generation after+1 of a line, or finds that another instance made it, and makes it the current one here.
func (b *Block) rotate(ctx context.Context, l line) (uint32, error) {
	g, err := b.current(ctx, l)
	if err != nil {
		return 0, err
	}
	// Another instance may have rotated since this one cached the generation: read the line again.
	wraps, err := b.listWraps(ctx, b.linePrefix(l))
	if err != nil {
		return 0, err
	}
	for _, w := range wraps {
		g = max(g, w.ref.generation)
	}
	next := keyRef{scope: l.scope, purpose: l.purpose, generation: g + 1}
	if err := b.makeGeneration(ctx, next); err != nil {
		return 0, err
	}
	b.cache.setGeneration(l, next.generation)
	b.observe(ctx, Event{Action: EventRotate, Purpose: l.purpose, Scope: l.scope, Generation: next.generation})
	return next.generation, nil
}

// rotateFrom moves a line past generation g: to the newest generation when another instance has already made one, or to g+1, which it
// makes. The seal limit and a compromised mark use it, so that two instances that meet the same limit make one generation, not two.
func (b *Block) rotateFrom(ctx context.Context, l line, g uint32, reason string) (uint32, error) {
	b.cache.forgetGeneration(l)
	cur, err := b.current(ctx, l)
	if err != nil {
		return 0, err
	}
	if cur > g {
		return cur, nil
	}
	next := keyRef{scope: l.scope, purpose: l.purpose, generation: g + 1}
	if err := b.makeGeneration(ctx, next); err != nil {
		return 0, err
	}
	b.cache.setGeneration(l, next.generation)
	b.observe(ctx, Event{Action: EventRotate, Purpose: l.purpose, Scope: l.scope, Generation: next.generation, Reason: reason})
	return next.generation, nil
}

// makeGeneration makes the key of a new generation for a rotation. A make that a drop overtook after it wrote or found the key's wraps
// (errNotKept) has made the generation: the key is in the store and only not in this instance's cache, so the rotation goes on and the
// next call opens the key from its wrap. Answering a failure there would make the host's retry rotate a second time.
func (b *Block) makeGeneration(ctx context.Context, ref keyRef) error {
	if _, err := b.make(ctx, ref); err != nil && !errors.Is(err, errNotKept) {
		return err
	}
	return nil
}

// erase deletes every wrap of a line, every generation and every recipient, with the counters and marks of its generations, and drops
// the line from the cache. The opens of the line that are under way are marked first, so that one that read a wrap before it went does
// not put its key after the drop.
func (b *Block) erase(ctx context.Context, l line) (int, error) {
	n, err := b.eraseWraps(ctx, l)
	if err == nil {
		err = b.deleteLineState(ctx, l)
	}
	b.staleKeys(func(r keyRef) bool { return r.line() == l })
	b.cache.dropLine(l)
	b.dropBudgets(l)
	if n > 0 {
		b.observe(ctx, Event{Action: EventErase, Purpose: l.purpose, Scope: l.scope, Count: n})
	}
	return n, err
}

// eraseWraps deletes the wraps of a line, listing and deleting again until a listing finds none. One listing and its deletes are not
// enough: a wrap written after the listing (a Rewrap pass of another instance whose guarded write landed before this instance's delete
// of its own wrap, or a key made again) is not among the deletes. Once a listing is empty no wrap of the line is left from which a pass
// could write another, because a pass writes only under the guard of its own wrap (wrapMissing). It gives up after eraseAttempts passes
// with errEraseBusy, and returns how many wraps it deleted.
func (b *Block) eraseWraps(ctx context.Context, l line) (int, error) {
	n := 0
	for range eraseAttempts {
		wraps, err := b.listWraps(ctx, b.linePrefix(l))
		if err != nil {
			return n, err
		}
		if len(wraps) == 0 {
			return n, nil
		}
		d, err := b.deleteWraps(ctx, wraps)
		n += d
		if err != nil {
			return n, err
		}
	}
	return n, errEraseBusy
}

// rewrap is one rewrap pass: for each data key this instance can open, it writes a wrap for every recipient that lacks one, and it drops
// from the cache every key whose wrap for this instance is gone (an Erase on another instance, or this instance's removal from the
// recipients). It is idempotent: a create that finds the wrap there is fine.
//
// With remove, it then removes the wraps of the recipients that the list does not hold, from each key whose own wrap it saw and whose
// own wraps for the listed recipients are written (removeUnlisted). The cache is dropped before the list is read, so an instance that is
// no longer a recipient forgets its keys even though the pass then refuses it.
func (b *Block) rewrap(ctx context.Context, remove bool) (written, removed int, err error) {
	if remove && b.opts.Recipients == nil {
		return 0, 0, errNoList
	}
	all, err := b.listWraps(ctx, b.wrapsPrefix())
	if err != nil {
		return 0, 0, err
	}
	have := map[keyRef]map[string]wrapItem{}
	for _, w := range all {
		if have[w.ref] == nil {
			have[w.ref] = map[string]wrapItem{}
		}
		have[w.ref][w.recipient] = w
	}
	b.dropErased(have)
	if err := b.dropMarked(ctx); err != nil {
		return 0, 0, err
	}
	recips, err := b.recipients(ctx)
	if err != nil {
		return 0, 0, err
	}
	failed := map[keyRef]bool{}
	var errs []error
	for ref, got := range have {
		if _, ok := got[b.recipient]; !ok {
			continue // not this instance's to open: another will wrap it for this one
		}
		lacks := false
		for _, r := range recips {
			if _, ok := got[r.label]; !ok {
				lacks = true
			}
		}
		if !lacks {
			continue
		}
		n, err := b.wrapMissing(ctx, ref, recips)
		written += n
		switch {
		case err == nil:
		case errors.Is(err, errChanged), errors.Is(err, errNoKey), errors.Is(err, errNotWrapped):
			// The key was erased, or this instance's wrap of it removed or written again, since the listing: nothing was written, and
			// the key that this instance holds open of it is dropped. The next pass looks at the key again.
			failed[ref] = true
			b.staleKeys(func(r keyRef) bool { return r == ref })
			b.cache.drop(ref)
		default:
			failed[ref] = true
			errs = append(errs, err)
		}
	}
	if remove {
		n, err := b.removeUnlisted(ctx, have, recips, failed)
		removed = n
		if err != nil {
			errs = append(errs, err)
		}
	}
	return written, removed, errors.Join(errs...)
}

// wrapMissing writes the wraps of a data key for the recipients of recips that lack one, all in one transaction guarded by this
// instance's own wrap of the key (createGuarded), as the removals of a pass are guarded (deleteForeign).
//
// The guard is taken from a listing of the key's wraps made just before the write, and not from the pass's listing, which may be old by
// the whole pass. That own wrap must be the wrap that the key in hand was opened from (wrapID, kept in the cache entry): a key that was
// erased and made again since it was opened has another own wrap, which the store may give the same version (a version starts at 1 again
// when an item is made again), and the identity tells them apart. So a pass writes no wrap of a key that an Erase removed, whether the
// Erase ran before the pass or between its listing and this listing: errChanged, and nothing is written. Between this listing and the
// write, one store round trip, an Erase alone makes the guard fail (the own wrap is gone); an Erase followed by a remake at the same
// generation passes it, since every wrap is created at version 1 and never updated. That window is the one left open (seal-block.md,
// "Never a wrap of an erased key"). When a condition fails (the guard, or a wrap that another instance wrote first),
// the key's wraps are listed again and the ones still missing are written, at most wrapAttempts times (errWrapBusy after). It returns how
// many wraps it wrote.
func (b *Block) wrapMissing(ctx context.Context, ref keyRef, recips []recipient) (int, error) {
	written := 0
	err := b.withEntry(ctx, ref, false, func(key []byte, _ bool, from []byte) error {
		for range wrapAttempts {
			now, err := b.listWraps(ctx, b.wrapKey(ref, ""))
			if err != nil {
				return err
			}
			var own wrapItem
			there := map[string]bool{}
			for _, w := range now {
				if w.ref != ref {
					continue
				}
				there[w.recipient] = true
				if w.recipient == b.recipient {
					own = w
				}
			}
			if own.version == 0 || !bytes.Equal(wrapID(own.wrap), from) {
				return errChanged
			}
			var items []wrapItem
			for _, r := range recips {
				if there[r.label] {
					continue
				}
				it, err := b.wrapFor(ref, r, key)
				if err != nil {
					return err
				}
				items = append(items, it)
			}
			if len(items) == 0 {
				return nil // another instance was first for every one
			}
			switch err := b.createGuarded(ctx, own, items); {
			case err == nil:
				written = len(items)
				for _, it := range items {
					b.observe(ctx, Event{Action: EventWrap, Purpose: ref.purpose, Scope: ref.scope, Generation: ref.generation, Recipient: it.recipient})
				}
				return nil
			case !errors.Is(err, errTaken):
				return err
			}
			// A condition failed and nothing was written: list the key's wraps again.
		}
		return errWrapBusy
	})
	return written, err
}

// removeUnlisted removes, from each data key whose wrap for this instance exists, the wraps of the recipients that are not in recips. It
// leaves alone a key that this instance has no wrap of (it cannot tell that the key keeps a wrap that someone can open), and a key whose
// pass of wrapping failed (the listed recipients may still lack theirs). This instance's own wrap is in recips, because recipients checks
// that, and is never a victim. The delete of each key is guarded by the version of the own wrap (deleteForeign), so a key is not left with
// no wrap even when it is erased at the same moment.
func (b *Block) removeUnlisted(ctx context.Context, have map[keyRef]map[string]wrapItem, recips []recipient, failed map[keyRef]bool) (int, error) {
	listed := make(map[string]bool, len(recips))
	for _, r := range recips {
		listed[r.label] = true
	}
	var groups []foreign
	for ref, got := range have {
		own, ok := got[b.recipient]
		if !ok || failed[ref] || own.version == 0 {
			continue
		}
		g := foreign{own: own}
		for label, w := range got {
			if !listed[label] && label != b.recipient {
				g.victims = append(g.victims, w)
			}
		}
		if len(g.victims) > 0 {
			sort.Slice(g.victims, func(i, j int) bool { return g.victims[i].recipient < g.victims[j].recipient })
			groups = append(groups, g)
		}
	}
	sort.Slice(groups, func(i, j int) bool { return b.wrapKey(groups[i].own.ref, "") < b.wrapKey(groups[j].own.ref, "") })
	gone, err := b.deleteForeign(ctx, groups)
	for _, w := range gone {
		b.observe(ctx, Event{Action: EventUnwrap, Purpose: w.ref.purpose, Scope: w.ref.scope, Generation: w.ref.generation, Recipient: w.recipient})
	}
	return len(gone), err
}

// dropErased drops from the cache the data keys that have no wrap for this instance any more, and those whose wrap for this instance is
// another wrap than the one the key was opened from (wrapID): the key was erased and made again at the same generation, so the cached key
// is the erased one. The listing of the pass is the proof; a key made after the listing was taken is dropped for nothing and opened again
// from its wrap. The opens and the makes of keys with no wrap for this instance that are under way are marked first, so that one that
// read the wrap before it went does not put its key after the drop.
func (b *Block) dropErased(have map[keyRef]map[string]wrapItem) {
	lines := map[line]bool{}
	for ref := range have {
		lines[ref.line()] = true
	}
	b.staleKeys(func(r keyRef) bool {
		_, ok := have[r][b.recipient]
		return !ok
	})
	b.cache.mu.Lock()
	var gone []keyRef
	for ref, e := range b.cache.m {
		if w, ok := have[ref][b.recipient]; !ok || !bytes.Equal(wrapID(w.wrap), e.from) {
			gone = append(gone, ref)
		}
	}
	for l := range b.cache.current {
		if !lines[l] {
			delete(b.cache.current, l)
		}
	}
	b.cache.mu.Unlock()
	for _, ref := range gone {
		b.cache.drop(ref)
	}
}
