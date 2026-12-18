package token

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/truvity/atoom/blocks/seal"
	"github.com/truvity/atoom/blocks/seal/gen/atoom/seal/v1alpha1/sealv1alpha1connect"
	tokenv1alpha1 "github.com/truvity/atoom/blocks/token/gen/atoom/token/v1alpha1"
	keyv1alpha1 "github.com/truvity/atoom/key/gen/atoom/key/v1alpha1"
	"github.com/truvity/atoom/key/gen/atoom/key/v1alpha1/keyv1alpha1connect"
	"github.com/truvity/atoom/key/purpose"
	"github.com/truvity/atoom/store/gen/atoom/store/v1alpha1/storev1alpha1connect"
)

// Kid is how the kid of a purpose's key is made (record 0020).
type Kid int

// The kid rules.
const (
	// KidKeyID is the key port's key_id as it is (record 0016): the default, and session's rule. On AWS KMS it carries the key ARN.
	KidKeyID Kid = iota
	// KidThumbprint is the RFC 7638 thumbprint of the key, base64url without padding: sluis's rule.
	KidThumbprint
)

func (k Kid) String() string {
	switch k {
	case KidKeyID:
		return "key_id"
	case KidThumbprint:
		return "thumbprint"
	}
	return fmt.Sprintf("Kid(%d)", int(k))
}

func (k Kid) proto() tokenv1alpha1.Kid {
	if k == KidThumbprint {
		return tokenv1alpha1.Kid_KID_THUMBPRINT
	}
	return tokenv1alpha1.Kid_KID_KEY_ID
}

// Class is the class of a signing purpose (record 0049): the host says whether its keys are trust anchors or working keys. There is no
// default: the zero value is no class, and a purpose declared with it is refused at the start.
type Class int

// The classes.
const (
	// ClassAnchor is a purpose that signs only with a key that never leaves its store (a key of the key port, signed through the seal
	// block's Sign): the installation's own issuer keys, for example. A purpose of this class refuses a wrapped-pair source, and no switch
	// allows one.
	ClassAnchor Class = iota + 1
	// ClassWorking is a purpose of per-scope working signing pairs (record 0050). Its ring mints wrapped pairs; a working purpose may
	// also still sign with a key of the key port, as a host does while it moves from per-purpose KMS keys.
	ClassWorking
)

func (c Class) String() string {
	switch c {
	case ClassAnchor:
		return "anchor"
	case ClassWorking:
		return "working"
	case 0:
		return ""
	}
	return fmt.Sprintf("Class(%d)", int(c))
}

func (c Class) proto() tokenv1alpha1.Class {
	switch c {
	case ClassAnchor:
		return tokenv1alpha1.Class_CLASS_ANCHOR
	case ClassWorking:
		return tokenv1alpha1.Class_CLASS_WORKING
	}
	return tokenv1alpha1.Class_CLASS_UNSPECIFIED
}

// Role is what an instance may do with the wrapped pairs of the rings (record 0049). The host declares it; there is no default.
type Role string

// The roles.
const (
	// RoleMinter makes the next generation ahead (GenerateDataKeyPairWithoutPlaintext of the root layer) and never opens a pair: its
	// root purpose is declared with encrypt and without decrypt, and it signs nothing. It holds a client of the key port (Options.Keys)
	// and no seal block for the wrapped purposes.
	RoleMinter Role = "minter"
	// RoleServer signs, through the seal block's SignWrapped (Options.Seal): the seal block opens the pair of the active generation
	// under its own root and signs in its own memory (record 0050). The server never makes a pair and holds no root: it has no client of
	// the key port (Options.Keys stays nil).
	RoleServer Role = "server"
)

// RootDomain is the domain of the encryption context of the pairs that the block wraps.
const RootDomain = "token"

// The figures of a wrapped-pair source that have a default.
const (
	// DefaultInterval is the interval of a generation: daily (record 0050, the owner's decision).
	DefaultInterval = 24 * time.Hour
	// SealOverlap is the overlap that SealPurposes declares to the seal block for a wrapped purpose, and the longest that a server's
	// token.New accepts in the seal block's declaration: a small allowance for the difference between the clock of the ring and the
	// seal block's, so that a signature made at the last moment of a generation is not refused. The ring signs after its generation
	// ends only within SealOverlap of the end, and only when a seal block whose clock is behind refuses the next generation, so a longer
	// overlap would only lengthen the time that a copied or revoked blob can sign in the seal block.
	SealOverlap = 5 * time.Second
)

// Wrapped is the wrapped-pair source of a ring (record 0050): the ring mints a signing pair for each generation and keeps it as a blob
// under a root of the key port; the seal block opens the blob in its own memory and signs there (SignWrapped). A ring with it has no
// slots and holds no key of the key port.
type Wrapped struct {
	// Root is the key port's ROOT purpose that wraps the pairs. The minter's process declares it with the operation encrypt and without
	// decrypt, and token.New checks that against Options.Role at the start; the seal block that signs is started with the same root
	// (seal.Options.RootPurpose, declared with decrypt only), and SealRoot says which it is.
	Root string
	// Scope is the scope of the encryption context, an opaque name: a key service writes it in clear in its log, so it carries no
	// personal data. The purpose's name is the purpose of the context, and the generation is the interval's number.
	Scope string
	// Interval is the interval of a generation; DefaultInterval (a day) when 0. A generation is the number of the interval since the
	// epoch, so every minter agrees on it and its start is fixed. It is longer than the ring's TokenLifetime, so a token lives shorter
	// than one rotation. The seal block's declaration of the purpose has the same interval (a server's token.New checks it). The ring's
	// item records the interval of its first pair, and token.New refuses (and so does every later call that
	// reads the ring) a ring whose interval is another one: a changed interval renumbers the generations, so the host changes it with an
	// empty ring (another Options.RingPrefix).
	Interval time.Duration
	// MintAhead is how long before a generation starts the minter makes it: at least the ring's Lead, so that the key is published for the
	// lead before it signs, and less than the interval. 2 * Lead when 0.
	//
	// The block runs no loop of its own: a minter makes pairs only in Reconcile (and at its start), so the host calls Reconcile on a
	// timer. A generation is made when its start is within MintAhead and it must be published Lead before it signs, so the host's
	// Reconcile has to run at least every (MintAhead - Lead): a slower host can make the next generation less than Lead before it
	// starts, or after it, and then the pair signs (by the shortcut, when the old one has ended) before every cached copy of the key set
	// has its kid, and a verifier refuses those tokens. With 2 * Lead that is every Lead.
	MintAhead time.Duration
}

// interval is the interval of a generation.
func (w *Wrapped) interval() time.Duration {
	if w.Interval == 0 {
		return DefaultInterval
	}
	return w.Interval
}

// ahead is how long before its start a generation is made.
func (w *Wrapped) ahead(r *Ring) time.Duration {
	if w.MintAhead == 0 {
		return 2 * r.Lead
	}
	return w.MintAhead
}

// generationAt is the generation of the interval that holds t.
func (w *Wrapped) generationAt(t time.Time) uint64 {
	return uint64(t.UnixMilli() / w.interval().Milliseconds()) //nolint:gosec // a time after the epoch over a positive interval
}

// startOf is the start of a generation.
func (w *Wrapped) startOf(g uint64) time.Time {
	return time.UnixMilli(int64(g) * w.interval().Milliseconds()) //nolint:gosec // a generation is a number of intervals since the epoch, far below 2^63
}

// Purpose is one purpose that the host declares to the block: a signing purpose (seal.UseSign) of the seal block it is given, or, with a
// wrapped-pair ring, a purpose whose keys the ring makes and the seal block signs with (seal.UseSignWrapped, of the same name).
type Purpose struct {
	// Class is the class of the purpose (record 0049): ClassAnchor or ClassWorking. There is no default, and a purpose without a class is
	// refused. An anchor purpose refuses a wrapped-pair source.
	Class Class
	// Name is the seal block's purpose.
	Name string
	// Types are the values of the typ header that the purpose signs: at least one, each 1 to 64 of A-Z, a-z, 0-9, '.', '+', '_' and
	// '-', starting with a letter or a digit (JWT, at+jwt, session-identity+jwt). One key for several types is the host's choice; a
	// type per key keeps a verifier from taking one kind of token for another.
	Types []string
	// Kid is the rule of the kid; KidKeyID when zero.
	Kid Kid
	// Algorithm is the purpose's algorithm (ES384, ES256 or RS256). The block reads it from the seal block's Capabilities; when given,
	// it must be that one. SealPurposes needs it.
	Algorithm string
	// Ring is the purpose's rotation ring (record 0024); nil for a purpose without one, whose key set is its current key and the host's
	// keys. A ring needs Options.Items.
	Ring *Ring
}

// Ring is the rotation ring of a purpose (record 0024, docs/token-block.md "The ring"). Its keys live in one item of the store port;
// each key moves one way, through pre-published, active, retiring and dropped, and may be revoked at any time. The two figures that the
// timings rest on are the host's: the block holds Lead to CacheMaxAge and Retain to TokenLifetime, and has no defaults.
type Ring struct {
	// Slots are the seal block's signing purposes that hold the purpose's keys on this node, in order; none is the purpose's own name.
	// The host rotates with a key published before it signs by putting a new key in a spare slot and making it Current. The revoked keys
	// of a ring of slots are never forgotten (record 0056): about 500 revocations fill the item (MaxRingItem) when the kids are MaxKid
	// long, about 2,000 when they are about 100 octets, and the host then gives the purpose another RingPrefix.
	Slots []string
	// Current is the slot whose key is to sign; the first slot when empty. Only its key joins the ring.
	Current string
	// Lead is how long a new key is in the key set before it signs: at least CacheMaxAge.
	Lead time.Duration
	// Retain is how long a key that stopped signing stays in the key set: at least TokenLifetime.
	Retain time.Duration
	// CacheMaxAge is the longest time a copy of the published key set may be cached, as the host sums it (its max-age, an edge copy, a
	// verifier's refetch, the skew). More than 0.
	CacheMaxAge time.Duration
	// TokenLifetime is the longest life of a token of the purpose, with the skew. More than 0.
	TokenLifetime time.Duration
	// Bootstrap: while every key of the ring joined less than this ago, a node's first key signs at once (a first deploy of several
	// nodes). 0 turns it off.
	Bootstrap time.Duration
	// Overlap is how long a node's earlier active key still signs after a newer key of the node became active: the replicas that have
	// not restarted yet, in a rolling restart. 0 by default. In a wrapped-pair ring it only delays the retirement of the earlier
	// generation (it stays active, published and verifying for that long); the newest active generation signs, and the earlier one signs
	// nothing.
	Overlap time.Duration
	// AtOnce lets a new key of the current slot sign at once when this node holds no other active key in its slots: a rotation that is
	// a restart onto a new key, the previous key staying in the key set. Without it the new key waits for Lead, and this node signs
	// nothing meanwhile.
	AtOnce bool
	// Confirm holds activation until the host confirms the key published (ConfirmPublished), and Lead counts from that confirmation.
	// It cannot go with AtOnce.
	Confirm bool
	// Wrapped is the wrapped-pair source (record 0050): the ring mints its own generations, and holds no slot. With it Slots, Current,
	// Bootstrap, AtOnce and Confirm stay empty (the generation's start is the fixed time a pair signs from, and Overlap only delays the
	// retirement of the earlier generation). The purpose's class is ClassWorking, its kid the thumbprint.
	//
	// A server opens no pair: it hands the active generation's blob to the seal block's SignWrapped, which opens it under its own root,
	// keeps the opened pair in its own memory for no longer than that generation's window, and signs there. Overlap must not be longer
	// than the Wrapped.Interval. The ring signs inside the generation, and past its end only within SealOverlap (a seal block whose clock
	// is behind), so the seal block's declaration of the purpose has an overlap of at most SealOverlap, a clock-skew allowance, and not
	// the ring's (token.New checks it for a server). The rules of record 0049
	// for a process that holds opened keys apply to the seal host.
	Wrapped *Wrapped
}

// slots are the ring's slots, its own name when none is named, and none for a wrapped-pair ring.
func (r *Ring) slots(name string) []string {
	if r.Wrapped != nil {
		return nil
	}
	if len(r.Slots) == 0 {
		return []string{name}
	}
	return r.Slots
}

// current is the current slot ("" for a wrapped-pair ring).
func (r *Ring) current(name string) string {
	if r.Wrapped != nil {
		return ""
	}
	if r.Current == "" {
		return r.slots(name)[0]
	}
	return r.Current
}

// wrapped is the wrapped-pair source of a purpose, or nil.
func (p Purpose) wrapped() *Wrapped {
	if p.Ring == nil {
		return nil
	}
	return p.Ring.Wrapped
}

// seconds is a duration as whole seconds, rounded up.
func seconds(d time.Duration) int64 { return int64((d + time.Second - 1) / time.Second) }

// Op is what a call asks of the block, as the rules see it.
type Op string

// The operations.
const (
	OpSign   Op = "sign"
	OpKeySet Op = "key_set"
	OpVerify Op = "verify"
	// The calls of a ring (record 0024).
	OpRing      Op = "ring"
	OpReconcile Op = "reconcile"
	OpRevoke    Op = "revoke"
	OpConfirm   Op = "confirm_published"
)

// Request is what the rules decide on. The block has checked the form of every field before it asks.
type Request struct {
	Op      Op
	Purpose string // OpSign, OpRevoke, OpConfirm: the purpose
	Kid     string // OpRevoke: the kid
	Typ     string // OpSign: the typ header
	// Claims is the payload of OpSign, one strict JSON object, as it will be signed. A host that checks its claims in its own code
	// before the call (sluis does, in Rust) needs no rule here.
	Claims []byte
	// Authorization is the caller's opaque proof; the block never reads it, and hands it to the seal block's Sign too.
	Authorization []byte
}

// Rules is the host's rules hook (record 0008). It is asked before every call; an error refuses it: a *connect.Error goes to the caller
// as it is, any other error is permission_denied with the reason rule. The caller is the host's to find in ctx.
type Rules interface {
	Decide(ctx context.Context, r Request) error
}

// RulesFunc is a function as Rules.
type RulesFunc func(ctx context.Context, r Request) error

// Decide calls f.
func (f RulesFunc) Decide(ctx context.Context, r Request) error { return f(ctx, r) }

// AllowAll allows every call: for tests, and for a host whose callers the socket guard or the client it hands out already decides.
func AllowAll() Rules { return RulesFunc(func(context.Context, Request) error { return nil }) }

// Event is a fact the block reports to the host's Observe. It names no claim and no key.
type Event struct {
	Action  string // EventSign, EventRing, EventSealRevoke or EventRefuse
	Op      Op
	Purpose string
	Kid     string // EventSign: the kid of the token; EventRing, EventSealRevoke: the key that changed or was refused
	Reason  string // EventRefuse: the refusal's reason; EventRing: ReasonShortcut when the key skipped its lead; EventSealRevoke: the seal block's reason when it did not take the call, or "unavailable"; EventSign: ReasonFallback when a wrapped pair of an earlier generation signed
	Change  string // EventRing: what happened to the key (ChangeJoined and the rest)
	State   string // EventRing: the state the key is in after it

	// Generation is, for an EventSign by a wrapped pair, the generation of the pair that signed.
	Generation uint64
	// RefusedGeneration is, for an EventSign with ReasonFallback, the newer generation that the seal block refused (its clock was behind)
	// before the earlier pair (Generation) signed.
	RefusedGeneration uint64
}

// The actions of an Event.
const (
	EventSign = "token.sign"
	EventRing = "token.ring"
	// EventSealRevoke is a server's call to the seal block's RevokeWrapped for a wrapped pair that the ring revoked or retired: with no
	// Reason when the seal block took it, and with the reason when it did not. A retirement that failed is tried again after a wait that
	// doubles from a second to a minute, and only the first failure of a pair and the one that brings the wait to the minute are
	// reported; a Revoke that failed is reported every time and is not waited on.
	EventSealRevoke = "token.seal_revoke"
	EventRefuse     = "refusal"
)

// What happened to a key of a ring, in an EventRing and a RingChange.
const (
	ChangeJoined    = "joined"
	ChangeActivated = "activated"
	ChangeRetired   = "retired"
	ChangeDropped   = "dropped"
	ChangeForgotten = "forgotten" // a tombstone left the ring, beyond MaxDropped: a driver that presents the key again adds it as new
	ChangeRevoked   = "revoked"
	ChangeConfirmed = "confirmed"
)

// ReasonShortcut is the reason of a key that became active before its lead: no key of the ring was active (or the first deploy, or a
// restart rotation with AtOnce).
const ReasonShortcut = "shortcut"

// Options is what a host gives the block.
type Options struct {
	// Seal is a client of the seal block that holds the purposes' keys (in its process through socket.InProcess, or on a socket). It is
	// required for every purpose of a key of the key port, and for a server (RoleServer) with a wrapped-pair ring, whose signatures are
	// the seal block's SignWrapped. A minter needs it only for its other purposes.
	Seal sealv1alpha1connect.SealServiceClient
	// Purposes is the host's declaration.
	Purposes []Purpose
	// Rules is the host's rules hook. It is required: use AllowAll for a test.
	Rules Rules
	// Observe receives the block's facts; none when nil. It is called on the path of the call, so it must be quick.
	Observe func(context.Context, Event)
	// Items is a client of the store port that holds the rings (record 0024); required when a purpose has a ring, unused otherwise.
	Items storev1alpha1connect.ItemServiceClient
	// Keys is a client of the key port whose root layer wraps the pairs (record 0050): required for a minter, and refused for a server.
	// The block calls Capabilities and GenerateDataKeyPairWithoutPlaintext, and nothing else; the key port's declaration of the root for
	// this process is encrypt without decrypt. A server holds no root: the seal block opens the blobs.
	Keys keyv1alpha1connect.KeyStoreServiceClient
	// Role is this instance's role on the wrapped pairs, RoleMinter or RoleServer: required when a purpose has a wrapped-pair ring, and
	// there is no default (record 0049).
	Role Role
	// Installation is the installation of the encryption context of the wrapped pairs: one operator, one customer and one environment;
	// required with a wrapped-pair ring. A server's must be the installation the seal block was started with (seal.Options.Installation):
	// the seal block refuses a pair of another one (reason blob, field installation, which the server answers as reason key).
	Installation string
	// RingPrefix is the prefix of the rings' keys in the store; DefaultRingPrefix when empty. A ring is the item RingPrefix + purpose.
	RingPrefix string
	// Node is the node of this instance: the holder of the keys in its slots, as the host names it. The replicas that share a key share
	// a node. The block compares it and never reads it.
	Node string
	// Clock is the time; time.Now when nil.
	Clock func() time.Time
}

// DefaultRingPrefix is the prefix of the rings' keys when the host names none.
const DefaultRingPrefix = "token-ring/"

var typPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.+_-]{0,63}$`)

func (o Options) check() error {
	var problems []error
	add := func(format string, args ...any) { problems = append(problems, fmt.Errorf(format, args...)) }
	wrapped := slices.ContainsFunc(o.Purposes, func(p Purpose) bool { return p.wrapped() != nil })
	if o.Seal == nil && (slices.ContainsFunc(o.Purposes, func(p Purpose) bool { return p.wrapped() == nil }) || (wrapped && o.Role == RoleServer)) {
		add("Seal: no client of the seal block (a purpose of a key of the key port, or a server of a wrapped-pair ring, signs through it)")
	}
	if o.Rules == nil {
		add("Rules: the host gives the rules (AllowAll for a test)")
	}
	problems = append(problems, checkPurposes(o.Purposes)...)
	rings := slices.ContainsFunc(o.Purposes, func(p Purpose) bool { return p.Ring != nil })
	if rings && o.Items == nil {
		add("Items: a purpose has a ring, and there is no client of the store port")
	}
	if wrapped {
		switch o.Role {
		case RoleMinter:
			if o.Keys == nil {
				add("Keys: a minter makes the pairs through the root layer of the key port, and there is no client of it")
			}
		case RoleServer:
			if o.Keys != nil {
				add("Keys: a server holds no root of the key port, the seal block opens the pairs and signs; give the client of the key port to a minter only")
			}
		default:
			add("Role: RoleMinter or RoleServer; there is no default")
		}
		if field := contextField(o.Installation, "-", "-"); field != "" {
			add("Installation: the installation of the encryption context, 1 to %d octets (the key port's context rule)", purpose.MaxContextValue)
		}
	}
	if o.RingPrefix != "" && !validKey(o.RingPrefix) {
		add("RingPrefix: not a key prefix of the store port (printable ASCII, no space)")
	}
	if len(o.Node) > MaxKid || (o.Node != "" && !validKid(o.Node)) {
		add("Node: 1 to 512 printable ASCII characters, or empty")
	}
	if len(problems) > 0 {
		return fmt.Errorf("token: the options: %w", errors.Join(problems...))
	}
	return nil
}

// checkPurposes names every problem of a declaration, never a value.
func checkPurposes(purposes []Purpose) []error {
	var problems []error
	add := func(format string, args ...any) { problems = append(problems, fmt.Errorf(format, args...)) }
	if len(purposes) == 0 {
		add("Purposes: the host declared no purpose")
	}
	seen := map[string]bool{}
	for i, p := range purposes {
		where := fmt.Sprintf("Purposes[%d]", i)
		if p.Name == "" || len(p.Name) > purpose.MaxName {
			add("%s.Name: not a purpose name", where)
		} else if seen[p.Name] {
			add("%s.Name: declared twice", where)
		}
		seen[p.Name] = true
		if len(p.Types) == 0 {
			add("%s.Types: no type", where)
		}
		for j, t := range p.Types {
			if !typPattern.MatchString(t) {
				add("%s.Types[%d]: not a type", where, j)
			} else if slices.Index(p.Types, t) != j {
				add("%s.Types[%d]: named twice", where, j)
			}
		}
		if p.Kid != KidKeyID && p.Kid != KidThumbprint {
			add("%s.Kid: KidKeyID or KidThumbprint", where)
		}
		if p.Algorithm != "" && purpose.DigestLen(p.Algorithm) == 0 {
			add("%s.Algorithm: ES384, ES256 or RS256", where)
		}
		problems = append(problems, checkClass(where, p)...)
		if p.Ring != nil {
			problems = append(problems, checkRing(where+".Ring", p)...)
		}
	}
	held := map[string]string{}
	for _, p := range purposes {
		for _, s := range slotsOf(p) {
			if other, ok := held[s]; ok && other != p.Name {
				add("the slot %q is held by two purposes", s)
			}
			held[s] = p.Name
		}
	}
	return problems
}

// slotsOf are the seal purposes of a purpose: its slots, or its own name.
func slotsOf(p Purpose) []string {
	if p.Ring == nil {
		return []string{p.Name}
	}
	return p.Ring.slots(p.Name)
}

// contextField checks the fields of the encryption context that the block builds by the key port's one rule (purpose.ValidateContext) and
// returns the path of the field at fault, or "". The generation is any uint64, so it is not a parameter.
func contextField(installation, scope, purposeName string) string {
	return purpose.ValidateContext(&keyv1alpha1.EncryptionContext{Domain: RootDomain, Installation: installation, Scope: scope, Purpose: purposeName})
}

// checkClass holds a purpose to its class (record 0049): every purpose declares one, there is no default, and an anchor purpose refuses a
// wrapped-pair source, which no option allows.
func checkClass(where string, p Purpose) []error {
	switch p.Class {
	case ClassAnchor:
		if p.wrapped() != nil {
			return []error{fmt.Errorf("%s.Class: an anchor purpose signs only with a key that never leaves its store; it refuses a wrapped-pair ring (record 0049)", where)}
		}
		return nil
	case ClassWorking:
		return nil
	case 0:
		return []error{fmt.Errorf("%s.Class: ClassAnchor or ClassWorking; there is no default (record 0049)", where)}
	}
	return []error{fmt.Errorf("%s.Class: ClassAnchor or ClassWorking", where)}
}

// checkWrapped holds a wrapped-pair source to the rules of record 0050.
func checkWrapped(where string, p Purpose) []error {
	var problems []error
	add := func(format string, args ...any) { problems = append(problems, fmt.Errorf(format, args...)) }
	r, w := p.Ring, p.Ring.Wrapped
	if p.Algorithm != purpose.ES256 && p.Algorithm != purpose.ES384 {
		add("%s.Algorithm: a wrapped pair is ES256 (P-256) or ES384 (P-384), and the purpose names it", where)
	}
	if p.Kid != KidThumbprint {
		// The block cannot tell an unset Kid from KidKeyID, so it does not guess: a wrapped pair has no key_id of a driver.
		add("%s.Kid: a wrapped pair's kid is its RFC 7638 thumbprint (KidThumbprint)", where)
	}
	if len(r.Slots) > 0 || r.Current != "" || r.Bootstrap != 0 || r.AtOnce || r.Confirm {
		add("%s: a wrapped-pair ring has no slots and no Current, Bootstrap, AtOnce or Confirm: its generations are minted ahead at a fixed time", where)
	}
	if w.Root == "" || len(w.Root) > purpose.MaxName {
		add("%s.Wrapped.Root: not a purpose name of the key port", where)
	}
	if contextField("-", w.Scope, "-") != "" {
		add("%s.Wrapped.Scope: 1 to %d octets (the key port's context rule)", where, purpose.MaxContextValue)
	}
	iv := w.interval()
	if iv < time.Second || iv%time.Second != 0 {
		add("%s.Wrapped.Interval: whole seconds, at least one second", where)
	} else if r.TokenLifetime > 0 && iv <= r.TokenLifetime {
		add("%s.Wrapped.Interval: not longer than TokenLifetime, so a token could outlive its generation's successor (record 0050)", where)
	}
	if r.Overlap > iv {
		add("%s.Overlap: longer than the interval, which a generation does not outlast", where)
	}
	if ahead := w.ahead(r); ahead < r.Lead || (iv >= time.Second && ahead >= iv) {
		add("%s.Wrapped.MintAhead: at least Lead, so that the key is published for its lead, and less than the interval", where)
	}
	return problems
}

func checkRing(where string, p Purpose) []error {
	var problems []error
	add := func(format string, args ...any) { problems = append(problems, fmt.Errorf(format, args...)) }
	r := p.Ring
	if r.Wrapped != nil {
		problems = append(problems, checkWrapped(where, p)...)
	}
	for i, s := range r.Slots {
		if s == "" || len(s) > purpose.MaxName {
			add("%s.Slots[%d]: not a purpose name", where, i)
		} else if slices.Index(r.Slots, s) != i {
			add("%s.Slots[%d]: named twice", where, i)
		}
	}
	if r.Current != "" && !slices.Contains(r.slots(p.Name), r.Current) {
		add("%s.Current: not one of its slots", where)
	}
	if r.CacheMaxAge <= 0 || r.TokenLifetime <= 0 {
		add("%s: CacheMaxAge and TokenLifetime are the host's figures, more than 0", where)
	}
	if r.Lead < r.CacheMaxAge {
		add("%s.Lead: less than CacheMaxAge, so a verifier could meet a kid its cached key set does not have", where)
	}
	if r.Retain < r.TokenLifetime {
		add("%s.Retain: less than TokenLifetime, so a token could outlive its key in the key set", where)
	}
	if r.Bootstrap < 0 || r.Overlap < 0 {
		add("%s: Bootstrap and Overlap are 0 or more", where)
	}
	if r.AtOnce && r.Confirm {
		add("%s: AtOnce and Confirm do not go together (a key that signs at once cannot wait for a confirmation)", where)
	}
	return problems
}

// validKey is a key prefix of the store port: printable ASCII without a space, at most 256 bytes.
func validKey(s string) bool {
	return len(s) <= 256 && !strings.ContainsFunc(s, func(r rune) bool { return r <= 0x20 || r > 0x7e })
}

// SealPurposes is what a host that hosts the seal block for the token block declares to it: a signing purpose for each purpose (for a
// ring, one for each of its slots), with its algorithm, which each purpose must then name. A purpose with a wrapped-pair ring is declared
// seal.UseSignWrapped, of the purpose's own name, ClassWorking, with the ring's interval and the overlap SealOverlap, a few seconds (the
// figures that a server's token.New checks against the seal block's Capabilities; the ring's own Overlap is not the seal block's). The
// host adds its own seal purposes, and starts its key driver with seal.KeyPurposesRoot of the whole list, with the root that SealRoot
// names.
func SealPurposes(purposes []Purpose) ([]seal.Purpose, error) {
	out := make([]seal.Purpose, 0, len(purposes))
	for _, p := range purposes {
		if purpose.DigestLen(p.Algorithm) == 0 {
			return nil, fmt.Errorf("token: the purpose %q names no algorithm (ES384, ES256 or RS256)", p.Name)
		}
		if w := p.wrapped(); w != nil {
			if p.Algorithm != purpose.ES256 && p.Algorithm != purpose.ES384 {
				return nil, fmt.Errorf("token: the purpose %q has a wrapped-pair ring, which is ES256 or ES384", p.Name)
			}
			out = append(out, seal.Purpose{
				Name: p.Name, Use: seal.UseSignWrapped, Algorithm: p.Algorithm, Class: seal.ClassWorking, Interval: w.interval(),
				Overlap: SealOverlap,
			})
			continue
		}
		for _, s := range slotsOf(p) {
			out = append(out, seal.Purpose{Name: s, Use: seal.UseSign, Algorithm: p.Algorithm})
		}
	}
	return out, nil
}

// SealRoot is the ROOT purpose of the key port that the seal block opens the wrapped pairs under (seal.Options.RootPurpose): the
// Wrapped.Root that every purpose with a wrapped-pair ring names, as a seal block has one root. It is empty when no purpose has such a
// ring, and an error when two of them name different roots.
func SealRoot(purposes []Purpose) (string, error) {
	root := ""
	for _, p := range purposes {
		w := p.wrapped()
		switch {
		case w == nil:
		case root == "":
			root = w.Root
		case root != w.Root:
			return "", fmt.Errorf("token: the purposes with a wrapped-pair ring name two roots, %q and %q, and a seal block has one", root, w.Root)
		}
	}
	return root, nil
}
