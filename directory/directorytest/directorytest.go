// Package directorytest is the conformance suite of the directory contract, and the fixture types of the simulated directory
// servers (google/googletest, entra/entratest). A driver's test gives it a [Harness] over the [Fixture] and calls [Run]. It is test
// support: only _test.go files and other test support import it.
package directorytest

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"atoom.id/directory"
	"atoom.id/directory/fixture"
)

// Fixture is the content of a test directory.
type Fixture = fixture.Fixture

// The ids of the fixture of [NewFixture].
const (
	Active    = fixture.Active
	Suspended = fixture.Suspended
	Another   = fixture.Another
	Eng       = fixture.Eng
	Ops       = fixture.Ops
	Mixed     = fixture.Mixed
	Empty     = fixture.Empty
)

// NewFixture returns the fixture the suite runs over.
func NewFixture() Fixture { return fixture.New() }

// Fault is a failure a harness injects into its provider.
type Fault int

const (
	// NoFault clears the fault.
	NoFault Fault = iota
	// FailLaterPage fails every page of a listing after the first.
	FailLaterPage
	// CutLaterPage cuts the body of every page of a listing after the first.
	CutLaterPage
	// ThrottleOnce answers the next request "too many requests" and then works.
	ThrottleOnce
	// ThrottleAlways answers every request "too many requests".
	ThrottleAlways
	// ThrottleLong answers every request "too many requests" with a wait of 30 seconds, within the default limit of a driver.
	ThrottleLong
	// Refuse answers every request "forbidden".
	Refuse
	// Down answers every request "service unavailable".
	Down
)

// Harness is a driver over the fixture.
type Harness struct {
	Directory directory.Directory
	// Inject arms a fault. Nil for a driver that has no provider to fail; its cases are skipped.
	Inject func(Fault)
	// WithTokens is the driver over the same provider with another token source. Nil for a driver that has no token; its cases are
	// skipped.
	WithTokens func(directory.TokenSource) directory.Directory
}

// Factory returns a new harness over the fixture, with every listing longer than one page.
type Factory func(t *testing.T, fixture Fixture) Harness

// Run holds a driver to the contract.
func Run(t *testing.T, factory Factory) {
	t.Helper()
	fx := NewFixture()
	open := func(t *testing.T) Harness { t.Helper(); return factory(t, NewFixture()) }
	ctx := context.Background()

	t.Run("people are complete, with stable ids and the suspended ones", func(t *testing.T) {
		got, err := open(t).Directory.People(ctx)
		if err != nil {
			t.Fatal(err)
		}
		slices.SortFunc(got, func(a, b directory.Person) int { return strings.Compare(a.ID, b.ID) })
		if len(got) != len(fx.People) {
			t.Fatalf("%d people, want %d", len(got), len(fx.People))
		}
		for i := range got {
			samePerson(t, got[i], fx.People[i])
		}
	})

	t.Run("a person by id and by email", func(t *testing.T) {
		d := open(t).Directory
		for _, key := range []string{Active, "ada@example.com", "Ada@Example.com"} {
			p, err := d.Person(ctx, key)
			if err != nil {
				t.Fatalf("%s: %v", key, err)
			}
			samePerson(t, p, fx.People[0])
		}
	})

	t.Run("suspended is not absent", func(t *testing.T) {
		d := open(t).Directory
		p, err := d.Person(ctx, Suspended)
		if err != nil || !p.Suspended {
			t.Fatalf("got %+v, %v; want the person, suspended", p, err)
		}
		for _, key := range []string{"99999", "nobody@example.com"} {
			if _, err := d.Person(ctx, key); !errors.Is(err, directory.ErrNoSuchPerson) {
				t.Errorf("%s: %v, want ErrNoSuchPerson", key, err)
			}
		}
	})

	t.Run("groups are complete, and one by id and by email", func(t *testing.T) {
		d := open(t).Directory
		got, err := d.Groups(ctx)
		if err != nil {
			t.Fatal(err)
		}
		slices.SortFunc(got, func(a, b directory.Group) int { return strings.Compare(a.ID, b.ID) })
		if !slices.Equal(got, fx.Groups) {
			t.Fatalf("groups = %+v, want %+v", got, fx.Groups)
		}
		for _, key := range []string{Eng, "eng@example.com"} {
			g, err := d.Group(ctx, key)
			if err != nil || g != fx.Groups[1] {
				t.Errorf("%s: %+v, %v", key, g, err)
			}
		}
	})

	t.Run("direct members only, a nested group is visible and not followed", func(t *testing.T) {
		d := open(t).Directory
		for key, id := range map[string]string{Eng: Eng, "eng@example.com": Eng, Ops: Ops, Mixed: Mixed} {
			got, err := d.Members(ctx, key)
			if err != nil {
				t.Fatalf("%s: %v", key, err)
			}
			slices.SortFunc(got, func(a, b directory.Member) int { return strings.Compare(a.ID, b.ID) })
			if !slices.Equal(got, fx.Members[id]) {
				t.Fatalf("%s: members = %+v, want %+v", key, got, fx.Members[id])
			}
		}
	})

	t.Run("an empty group is not a missing group", func(t *testing.T) {
		d := open(t).Directory
		got, err := d.Members(ctx, Empty)
		if err != nil || len(got) != 0 {
			t.Fatalf("empty group: %v, %v", got, err)
		}
		for _, key := range []string{"g-none", "none@example.com"} {
			if _, err := d.Group(ctx, key); !errors.Is(err, directory.ErrNoSuchGroup) {
				t.Errorf("Group(%s): %v, want ErrNoSuchGroup", key, err)
			}
			if _, err := d.Members(ctx, key); !errors.Is(err, directory.ErrNoSuchGroup) {
				t.Errorf("Members(%s): %v, want ErrNoSuchGroup", key, err)
			}
		}
	})

	t.Run("an empty or dot key is an error and not an absence", func(t *testing.T) {
		d := open(t).Directory
		for _, key := range []string{"", ".", ".."} {
			if _, err := d.Person(ctx, key); err == nil || errors.Is(err, directory.ErrNoSuchPerson) {
				t.Errorf("Person(%q): %v", key, err)
			}
			if _, err := d.Members(ctx, key); err == nil || errors.Is(err, directory.ErrNoSuchGroup) {
				t.Errorf("Members(%q): %v", key, err)
			}
			if _, err := d.GroupsOf(ctx, key); err == nil || errors.Is(err, directory.ErrNoSuchPerson) {
				t.Errorf("GroupsOf(%q): %v", key, err)
			}
		}
	})

	t.Run("a cancelled context", func(t *testing.T) {
		d := open(t).Directory
		cancelled, cancel := context.WithCancel(ctx)
		cancel()
		for name, call := range calls(d) {
			if err := call(cancelled); !errors.Is(err, context.Canceled) {
				t.Errorf("%s: %v, want context.Canceled", name, err)
			}
		}
	})

	t.Run("a failing token source is never an absence", func(t *testing.T) {
		h := open(t)
		if h.WithTokens == nil {
			t.Skip("the driver has no token")
		}
		failures := []error{directory.ErrNoSuchPerson, directory.ErrNoSuchGroup, directory.ErrInvalid}
		for _, status := range []int{400, 404, 429, 503} {
			failures = append(failures, &directory.Error{Op: "get an access token", Status: status})
		}
		for _, failure := range failures {
			source := func(context.Context) (string, error) { return "", failure }
			for name, call := range calls(h.WithTokens(source)) {
				err := call(ctx)
				if err == nil || errors.Is(err, directory.ErrNoSuchPerson) || errors.Is(err, directory.ErrNoSuchGroup) ||
					errors.Is(err, directory.ErrInvalid) {
					t.Errorf("%v, %s: %v, want an error that is not an absence", failure, name, err)
				}
			}
		}
	})

	faults(t, open)
}

// calls are the seven calls of the contract, each giving its error, and failing the test of a non-empty answer beside an error.
func calls(d directory.Directory) map[string]func(context.Context) error {
	return map[string]func(context.Context) error{
		"Tenant": func(ctx context.Context) error {
			v, err := d.Tenant(ctx)
			return nothingBeside(len(v.ID)+len(v.Domains), err)
		},
		"GroupsOf": func(ctx context.Context) error { v, err := d.GroupsOf(ctx, Active); return nothingBeside(len(v), err) },
		"People":   func(ctx context.Context) error { v, err := d.People(ctx); return nothingBeside(len(v), err) },
		"Groups":   func(ctx context.Context) error { v, err := d.Groups(ctx); return nothingBeside(len(v), err) },
		"Members":  func(ctx context.Context) error { v, err := d.Members(ctx, Eng); return nothingBeside(len(v), err) },
		"Person":   func(ctx context.Context) error { _, err := d.Person(ctx, Active); return err },
		"Group":    func(ctx context.Context) error { _, err := d.Group(ctx, Eng); return err },
	}
}

var errPartial = errors.New("directorytest: a part of a list was returned with an error")

func nothingBeside(n int, err error) error {
	if err != nil && n != 0 {
		return errPartial
	}
	return err
}

var kinds = []error{
	directory.ErrNoSuchPerson, directory.ErrNoSuchGroup, directory.ErrNotAllowed, directory.ErrRateLimited, directory.ErrUnavailable,
}

// only reports whether err is of the kind want and of no other.
func only(err, want error) bool {
	for _, k := range kinds {
		if errors.Is(err, k) != errors.Is(want, k) {
			return false
		}
	}
	return true
}

func faults(t *testing.T, open func(*testing.T) Harness) {
	t.Helper()
	ctx := context.Background()
	armed := func(t *testing.T, f Fault) directory.Directory {
		t.Helper()
		h := open(t)
		if h.Inject == nil {
			t.Skip("the driver has no provider to fail")
		}
		h.Inject(f)
		return h.Directory
	}

	for name, f := range map[string]Fault{"a later page fails": FailLaterPage, "a later page is cut off": CutLaterPage} {
		t.Run(name+", so the list is an error", func(t *testing.T) {
			d := armed(t, f)
			for name, call := range calls(d) {
				if name == "Person" || name == "Group" || name == "Tenant" { // one thing, one answer
					continue
				}
				if err := call(ctx); errors.Is(err, errPartial) || !only(err, directory.ErrUnavailable) {
					t.Errorf("%s: %v, want ErrUnavailable", name, err)
				}
			}
		})
	}

	t.Run("throttling is retried", func(t *testing.T) {
		if _, err := armed(t, ThrottleOnce).People(ctx); err != nil {
			t.Fatal(err)
		}
	})

	for name, c := range map[string]struct {
		fault Fault
		want  error
	}{
		"throttling that lasts is rate limited":  {ThrottleAlways, directory.ErrRateLimited},
		"a refusal is not allowed":               {Refuse, directory.ErrNotAllowed},
		"a provider that is down is unreachable": {Down, directory.ErrUnavailable},
	} {
		t.Run(name+" and not an absence", func(t *testing.T) {
			d := armed(t, c.fault)
			for name, call := range calls(d) {
				if err := call(ctx); !only(err, c.want) {
					t.Errorf("%s: %v, want only %v", name, err, c.want)
				}
			}
		})
	}

	t.Run("a context ends a wait for throttling", func(t *testing.T) {
		d := armed(t, ThrottleLong)
		short, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
		defer cancel()
		start := time.Now()
		if _, err := d.People(short); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("%v, want the context's error", err)
		}
		if since := time.Since(start); since > 5*time.Second {
			t.Fatalf("returned after %s", since)
		}
	})
}

func samePerson(t *testing.T, got, want directory.Person) {
	t.Helper()
	if got.ID != want.ID || got.Email != want.Email || !slices.Equal(got.Aliases, want.Aliases) || got.GivenName != want.GivenName ||
		got.FamilyName != want.FamilyName || got.DisplayName != want.DisplayName || got.Suspended != want.Suspended || got.Guest != want.Guest {
		t.Errorf("person = %+v, want %+v", got, want)
	}
}
