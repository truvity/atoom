package driver

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"time"
)

// The kinds of refusal. Each error of this package wraps exactly one of them, so that a host tells them apart with errors.Is, and each
// carries a message that names the port, the driver and what was wrong.
var (
	// ErrUnknown is a name that was not added to the registry (record 0037, rule 4).
	ErrUnknown = errors.New("driver: unknown driver")
	// ErrSettings is a settings value that the driver does not take: a key it does not know, a value of the wrong type, a required one
	// missing.
	ErrSettings = errors.New("driver: settings refused")
	// ErrUnreachable is a driver that did not open, or did not answer at start: a socket nobody listens on, a Capabilities call that failed.
	ErrUnreachable = errors.New("driver: not reachable")
	// ErrRefused is a driver that answered, and offers less than the host requires of the binding (rule 5).
	ErrRefused = errors.New("driver: binding refused")
)

// probeTimeout bounds the start-time check of one binding: the dial of a socket and the Capabilities call. A host's own deadline on the
// context is honoured when it is shorter.
const probeTimeout = 10 * time.Second

// Error is a refusal of this package: its Kind (one of the Err values above), what it says, and the error beneath it when there is one.
type Error struct {
	Kind error
	Msg  string
	Err  error
}

func (e *Error) Error() string {
	if e.Err != nil {
		return e.Msg + ": " + e.Err.Error()
	}
	return e.Msg
}

// Unwrap lets errors.Is find the kind and the cause.
func (e *Error) Unwrap() []error {
	if e.Err != nil {
		return []error{e.Kind, e.Err}
	}
	return []error{e.Kind}
}

func fail(kind error, err error, format string, args ...any) *Error {
	return &Error{Kind: kind, Msg: fmt.Sprintf(format, args...), Err: err}
}

// Settings are the settings of one binding, as the host's configuration gave them: a map of names to JSON-like values (strings,
// numbers, booleans, lists and maps). Each entry says which keys it takes; [Decode] reads them strictly.
type Settings map[string]any

// Entry is one driver as a registry holds it: its name (the driver's id, `store-dynamodb`, never a shape), its port, and how to open it
// (record 0037, rule 3). A driver module offers its entry beside its New.
type Entry[C any] struct {
	// Name is the driver's id in the registry. Required, and not holding ':' (OpenSpec splits at it).
	Name string
	// Port is the port the driver serves: "store", "key", "source", "blob", "transport", "index" or "destination". Required. Every entry
	// of one registry names the same port.
	Port string
	// Arg names the settings key that the shorthand `name:ARG` of [Registry.OpenSpec] fills: `socket:/run/x.sock` sets "path" for the
	// socket entry. Empty: the entry takes no shorthand.
	Arg string
	// Open builds the driver from settings, in process (a handler on an in-memory transport) or by dialling its socket, and returns the
	// client of the port and the function that releases what Open made. It decodes settings with [Decode], so that a key it does not
	// know is refused. The registry calls Open once for each binding; the returned close is the host's, and is also called by the
	// registry when the binding's check fails. close may be nil.
	Open func(ctx context.Context, settings Settings) (client C, closeFn func(), err error)
}

// Registry holds the entries of one port. A host builds it, adds the drivers it links and passes it on; there is none of the process.
// It is for the start of a host: build it, then open, and not for concurrent use while adding.
type Registry[C any] struct {
	port    string
	entries map[string]Entry[C]
	order   []string
}

// NewRegistry makes an empty registry for the clients of one port (C is the generated client type, `ItemServiceClient` for the store).
func NewRegistry[C any]() *Registry[C] {
	return &Registry[C]{entries: map[string]Entry[C]{}}
}

// Add adds an entry. It refuses an entry with no name or no Open, a name that is already added, a name with ':', and an entry of another
// port than the ones already added.
func (r *Registry[C]) Add(e Entry[C]) error {
	switch {
	case e.Name == "":
		return fail(ErrSettings, nil, "driver: an entry has no name")
	case strings.Contains(e.Name, ":"):
		return fail(ErrSettings, nil, "driver: the name %q holds ':', which the shorthand name:ARG splits at", e.Name)
	case e.Port == "":
		return fail(ErrSettings, nil, "driver: the entry %q names no port", e.Name)
	case e.Open == nil:
		return fail(ErrSettings, nil, "driver: the entry %q has no Open", e.Name)
	case r.port != "" && e.Port != r.port:
		return fail(ErrSettings, nil, "driver: the entry %q serves the port %q and this registry holds the port %q", e.Name, e.Port, r.port)
	}
	if _, dup := r.entries[e.Name]; dup {
		return fail(ErrSettings, nil, "driver: the %s driver %q is added twice", e.Port, e.Name)
	}
	r.port = e.Port
	r.entries[e.Name] = e
	r.order = append(r.order, e.Name)
	return nil
}

// Names are the names of the entries added, in the order they were added.
func (r *Registry[C]) Names() []string { return slices.Clone(r.order) }

// Open opens the driver named name from settings (nil is none), checks the binding against req at start, and returns the client and
// the function that closes it. A name that was not added is [ErrUnknown]; settings the driver does not take are [ErrSettings]; a driver
// that does not open or answer is [ErrUnreachable]; one that offers less than req asks is [ErrRefused]. Whatever the error, no driver is
// left open.
func (r *Registry[C]) Open(ctx context.Context, name string, settings Settings, req Require) (C, func(), error) {
	var zero C
	e, ok := r.entries[name]
	if !ok {
		return zero, nil, r.unknown(name)
	}
	kind := kindOf[C]()
	if err := req.appliesTo(e.Port, kind); err != nil {
		return zero, nil, err
	}
	c, closeFn, err := e.Open(ctx, settings)
	if err != nil {
		if errors.Is(err, ErrSettings) || errors.Is(err, ErrUnreachable) || errors.Is(err, ErrRefused) {
			return zero, nil, fail(kindOfErr(err), err, "driver: %s", req.label(e.Port, e.Name))
		}
		return zero, nil, fail(ErrUnreachable, err, "driver: %s did not open", req.label(e.Port, e.Name))
	}
	if closeFn == nil {
		closeFn = func() {}
	}
	pctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	if err := check(pctx, e, c, kind, req); err != nil {
		closeFn()
		return zero, nil, err
	}
	return c, closeFn, nil
}

// OpenSpec is Open for the shorthand a configuration spells as one value: `name`, or `name:ARG` for an entry that takes an Arg
// (`socket:/run/store.sock`). The argument fills the settings key the entry names, and a key that settings already holds is refused.
func (r *Registry[C]) OpenSpec(ctx context.Context, spec string, settings Settings, req Require) (C, func(), error) {
	name, arg, has := strings.Cut(spec, ":")
	if !has {
		return r.Open(ctx, name, settings, req)
	}
	var zero C
	e, ok := r.entries[name]
	if !ok {
		return zero, nil, r.unknown(name)
	}
	switch {
	case e.Arg == "":
		return zero, nil, fail(ErrSettings, nil, "driver: %s takes no argument after the name (%q)", req.label(e.Port, e.Name), spec)
	case arg == "":
		return zero, nil, fail(ErrSettings, nil, "driver: %s: the argument after %q is empty (%q)", req.label(e.Port, e.Name), name+":", spec)
	}
	if _, set := settings[e.Arg]; set {
		return zero, nil, fail(ErrSettings, nil, "driver: %s: %q is given twice, in the spec and in the settings", req.label(e.Port, e.Name), e.Arg)
	}
	merged := Settings{e.Arg: arg}
	for k, v := range settings {
		merged[k] = v
	}
	return r.Open(ctx, name, merged, req)
}

func (r *Registry[C]) unknown(name string) error {
	if len(r.order) == 0 {
		return fail(ErrUnknown, nil, "driver: no driver named %q: none is added to this registry", name)
	}
	return fail(ErrUnknown, nil, "driver: no %s driver named %q; added: %s", r.port, name, strings.Join(r.order, ", "))
}

// kindOfErr picks the kind of an error that already wraps one of ours.
func kindOfErr(err error) error {
	for _, k := range []error{ErrSettings, ErrUnreachable, ErrRefused} {
		if errors.Is(err, k) {
			return k
		}
	}
	return ErrUnreachable
}

// portKind says which Capabilities a client type has, found once from the type and not from a value.
type portKind int

const (
	kindNone portKind = iota
	kindStore
	kindKey
	kindSource
)

func kindOf[C any]() portKind {
	t := reflect.TypeFor[C]()
	switch {
	case t.Implements(reflect.TypeFor[storeCaps]()):
		return kindStore
	case t.Implements(reflect.TypeFor[keyCaps]()):
		return kindKey
	case t.Implements(reflect.TypeFor[sourceCaps]()):
		return kindSource
	}
	return kindNone
}
