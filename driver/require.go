package driver

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"connectrpc.com/connect"

	keyv1alpha1 "github.com/truvity/atoom/key/gen/atoom/key/v1alpha1"
	sourcev1alpha1 "github.com/truvity/atoom/source/gen/atoom/source/v1alpha1"
	storev1alpha1 "github.com/truvity/atoom/store/gen/atoom/store/v1alpha1"
)

// Durability is what a host requires of the acknowledged writes of a store binding (record 0012).
type Durability string

const (
	// DurabilityStrict requires a store whose acknowledged write survives a crash and a failover: the durable class of a host's data.
	DurabilityStrict Durability = "strict"
	// DurabilityLossy accepts a store that declares any durability, strict included: the temporary class, which a lost write only
	// shortens. It still refuses a store that declares none.
	DurabilityLossy Durability = "lossy"
)

// Require is what a host requires of one binding, checked at start against the Capabilities of the driver (record 0037, rule 5). The zero
// Require asks nothing but that the driver answers. The fields belong to a port each, and a field of another port than the registry's is
// refused at start as a mistake of the host, not ignored.
type Require struct {
	// Binding is the host's name for the binding ("durable", "temp", "signing"): it appears in every message, so that a host with two
	// bindings of one port sees which one failed. Optional.
	Binding string

	// Store port.

	// Durability is the least durability the store must declare (record 0012). A store that declares none is refused when a durability is
	// required.
	Durability Durability
	// TailLog requires the change log (Capabilities.tail_log).
	TailLog bool
	// Counter requires the counters (Capabilities.counter: the call Add).
	Counter bool
	// CounterIdempotent requires the idempotency key of an add (Capabilities.counter_idempotent, record 0044): a store that does not
	// declare it refuses an add that names a key, so a host that sends keys requires it.
	CounterIdempotent bool

	// Key port.

	// Purposes are the purposes the key store must serve: each must be among the purposes it declares.
	Purposes []string
	// Attests requires a key store that can attest where a key lives.
	Attests bool

	// Source port.

	// Watch lists the ways the source may report a newer version ("NONE", "NOTIFY", "POLL"); the driver's must be one of them. Empty:
	// any.
	Watch []string
}

func (r Require) forStore() bool {
	return r.Durability != "" || r.TailLog || r.Counter || r.CounterIdempotent
}
func (r Require) forKey() bool    { return len(r.Purposes) > 0 || r.Attests }
func (r Require) forSource() bool { return len(r.Watch) > 0 }

// label names the binding in a message: the port and the driver, and the host's name for the binding when it gave one.
func (r Require) label(port, name string) string {
	if r.Binding != "" {
		return fmt.Sprintf("%s %q (binding %q)", port, name, r.Binding)
	}
	return fmt.Sprintf("%s %q", port, name)
}

// appliesTo refuses a requirement that the port cannot check, before anything is opened.
func (r Require) appliesTo(port string, kind portKind) error {
	var wrong []string
	if kind != kindStore && r.forStore() {
		wrong = append(wrong, "durability, tail_log or counter (store)")
	}
	if kind != kindKey && r.forKey() {
		wrong = append(wrong, "purposes or attests (key)")
	}
	if kind != kindSource && r.forSource() {
		wrong = append(wrong, "watch (source)")
	}
	if len(wrong) == 0 {
		return nil
	}
	if kind == kindNone {
		return fail(ErrSettings, nil, "driver: %s requires %s, and the %s port has no Capabilities to check it against", r.label(port, ""), strings.Join(wrong, " and "), port)
	}
	return fail(ErrSettings, nil, "driver: %s requires %s, which the %s port does not have", r.label(port, ""), strings.Join(wrong, " and "), port)
}

// The three Capabilities calls of the ports that have one, as the generated clients have them.
type (
	storeCaps interface {
		Capabilities(context.Context, *connect.Request[storev1alpha1.CapabilitiesRequest]) (*connect.Response[storev1alpha1.CapabilitiesResponse], error)
	}
	keyCaps interface {
		Capabilities(context.Context, *connect.Request[keyv1alpha1.CapabilitiesRequest]) (*connect.Response[keyv1alpha1.CapabilitiesResponse], error)
	}
	sourceCaps interface {
		Capabilities(context.Context, *connect.Request[sourcev1alpha1.CapabilitiesRequest]) (*connect.Response[sourcev1alpha1.CapabilitiesResponse], error)
	}
)

// check is the start-time check of a binding: the call to Capabilities, and the host's requirement against the answer. A port without
// Capabilities (blob, transport, index, destination) has nothing to ask; the entry itself says whether it reached its driver (the socket
// entry dials at start).
func check[C any](ctx context.Context, e Entry[C], c C, kind portKind, req Require) error {
	switch kind {
	case kindStore:
		return checkStore(ctx, e, any(c).(storeCaps), req)
	case kindKey:
		return checkKey(ctx, e, any(c).(keyCaps), req)
	case kindSource:
		return checkSource(ctx, e, any(c).(sourceCaps), req)
	}
	return nil
}

func refused[C any](e Entry[C], req Require, format string, args ...any) error {
	return fail(ErrRefused, nil, "driver: %s is refused: %s", req.label(e.Port, e.Name), fmt.Sprintf(format, args...))
}

func unanswered[C any](e Entry[C], req Require, err error) error {
	return fail(ErrUnreachable, err, "driver: %s does not answer Capabilities", req.label(e.Port, e.Name))
}

func checkStore[C any](ctx context.Context, e Entry[C], c storeCaps, req Require) error {
	res, err := c.Capabilities(ctx, connect.NewRequest(&storev1alpha1.CapabilitiesRequest{}))
	var caps *storev1alpha1.CapabilitiesResponse
	switch {
	case err == nil:
		caps = res.Msg
	case connect.CodeOf(err) == connect.CodeUnimplemented:
		// A driver that does not serve Capabilities is taken to offer every optional call and to declare no durability (store port,
		// "Capabilities"): so tail_log and counter pass, and a required durability is refused below. A driver that serves no Capabilities
		// predates the idempotency key, and does not serve it.
		caps = &storev1alpha1.CapabilitiesResponse{TailLog: true, Counter: true}
	default:
		return unanswered(e, req, err)
	}
	if req.Durability != "" {
		got, want := durabilityRank(caps.GetDurability()), durabilityRankOf(req.Durability)
		if want == 0 {
			return fail(ErrSettings, nil, "driver: %s: the durability %q is not strict or lossy", req.label(e.Port, e.Name), req.Durability)
		}
		if got < want {
			return refused(e, req, "requires durability %q, the driver declared %s", req.Durability, durabilityName(caps.GetDurability()))
		}
	}
	if req.TailLog && !caps.GetTailLog() {
		return refused(e, req, "requires tail_log, the driver declared tail_log false")
	}
	if req.Counter && !caps.GetCounter() {
		return refused(e, req, "requires counter, the driver declared counter false")
	}
	if req.CounterIdempotent && !caps.GetCounterIdempotent() {
		return refused(e, req, "requires counter_idempotent, the driver declared counter_idempotent false")
	}
	return nil
}

func durabilityRank(d storev1alpha1.Durability) int {
	switch d {
	case storev1alpha1.Durability_DURABILITY_STRICT:
		return 2
	case storev1alpha1.Durability_DURABILITY_LOSSY:
		return 1
	}
	return 0
}

func durabilityRankOf(d Durability) int {
	switch d {
	case DurabilityStrict:
		return 2
	case DurabilityLossy:
		return 1
	}
	return 0
}

func durabilityName(d storev1alpha1.Durability) string {
	switch d {
	case storev1alpha1.Durability_DURABILITY_STRICT:
		return `"strict"`
	case storev1alpha1.Durability_DURABILITY_LOSSY:
		return `"lossy"`
	}
	return "none"
}

func checkKey[C any](ctx context.Context, e Entry[C], c keyCaps, req Require) error {
	res, err := c.Capabilities(ctx, connect.NewRequest(&keyv1alpha1.CapabilitiesRequest{}))
	if err != nil {
		return unanswered(e, req, err)
	}
	declared := make([]string, 0, len(res.Msg.GetPurposes()))
	for _, p := range res.Msg.GetPurposes() {
		declared = append(declared, p.GetName())
	}
	var missing []string
	for _, p := range req.Purposes {
		if !slices.Contains(declared, p) {
			missing = append(missing, p)
		}
	}
	if len(missing) > 0 {
		return refused(e, req, "requires the purposes %s, the driver declared %s", quoted(req.Purposes), quoted(declared))
	}
	if req.Attests && !res.Msg.GetAttests() {
		return refused(e, req, "requires attestation, the driver declared attests false")
	}
	return nil
}

func checkSource[C any](ctx context.Context, e Entry[C], c sourceCaps, req Require) error {
	res, err := c.Capabilities(ctx, connect.NewRequest(&sourcev1alpha1.CapabilitiesRequest{}))
	if err != nil {
		if connect.CodeOf(err) == connect.CodeUnimplemented && len(req.Watch) == 0 {
			return nil
		}
		if connect.CodeOf(err) == connect.CodeUnimplemented {
			return refused(e, req, "requires watch %s, the driver declared none", quoted(req.Watch))
		}
		return unanswered(e, req, err)
	}
	if len(req.Watch) > 0 && !slices.Contains(req.Watch, res.Msg.GetWatch().String()) {
		return refused(e, req, "requires watch %s, the driver declared %q", quoted(req.Watch), res.Msg.GetWatch().String())
	}
	return nil
}

func quoted(names []string) string {
	if len(names) == 0 {
		return "none"
	}
	return "[" + strings.Join(names, ", ") + "]"
}
