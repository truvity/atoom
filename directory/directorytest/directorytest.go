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
)

// Fixture is the content of a test directory.
type Fixture struct {
	People []directory.Person
	Groups []directory.Group
	// Members maps a group id to its direct members.
	Members map[string][]directory.Member
}

// The ids of the fixture of [NewFixture].
const (
	Active    = "10001"   // ada@example.com, with the alias a.lovelace@example.com
	Suspended = "10002"   // bob@example.com
	Another   = "10003"   // cy@example.com
	Eng       = "g-eng"   // Active, Suspended and the group Ops
	Ops       = "g-ops"   // Another
	Empty     = "g-empty" // nobody
)

// NewFixture returns the fixture the suite runs over.
func NewFixture() Fixture {
	return Fixture{
		People: []directory.Person{
			{ID: Active, Email: "ada@example.com", Aliases: []string{"a.lovelace@example.com"}, GivenName: "Ada", FamilyName: "Lovelace", DisplayName: "Ada Lovelace"},
			{ID: Suspended, Email: "bob@example.com", GivenName: "Bob", FamilyName: "Stone", DisplayName: "Bob Stone", Suspended: true},
			{ID: Another, Email: "cy@example.com", GivenName: "Cy", FamilyName: "Young", DisplayName: "Cy Young"},
		},
		Groups: []directory.Group{
			{ID: Empty, Email: "empty@example.com", Name: "Empty"},
			{ID: Eng, Email: "eng@example.com", Name: "Engineering"},
			{ID: Ops, Email: "ops@example.com", Name: "Operations"},
		},
		Members: map[string][]directory.Member{
			Empty: {},
			Eng: {
				{Kind: directory.KindPerson, ID: Active, Email: "ada@example.com"},
				{Kind: directory.KindPerson, ID: Suspended, Email: "bob@example.com"},
				{Kind: directory.KindGroup, ID: Ops, Email: "ops@example.com"},
			},
			Ops: {{Kind: directory.KindPerson, ID: Another, Email: "cy@example.com"}},
		},
	}
}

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
		for _, key := range []string{Eng, "eng@example.com"} {
			got, err := d.Members(ctx, key)
			if err != nil {
				t.Fatalf("%s: %v", key, err)
			}
			slices.SortFunc(got, func(a, b directory.Member) int { return strings.Compare(a.ID, b.ID) })
			if !slices.Equal(got, fx.Members[Eng]) {
				t.Fatalf("%s: members = %+v, want %+v", key, got, fx.Members[Eng])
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
		for _, status := range []int{400, 404, 429, 503} {
			source := func(context.Context) (string, error) {
				return "", &directory.Error{Op: "get an access token", Status: status}
			}
			for name, call := range calls(h.WithTokens(source)) {
				err := call(ctx)
				if err == nil || errors.Is(err, directory.ErrNoSuchPerson) || errors.Is(err, directory.ErrNoSuchGroup) {
					t.Errorf("%d, %s: %v, want an error that is not an absence", status, name, err)
				}
			}
		}
	})

	faults(t, open)
}

// calls are the five calls of the contract, each giving its error, and failing the test of a non-empty answer beside an error.
func calls(d directory.Directory) map[string]func(context.Context) error {
	return map[string]func(context.Context) error{
		"People":  func(ctx context.Context) error { v, err := d.People(ctx); return nothingBeside(len(v), err) },
		"Groups":  func(ctx context.Context) error { v, err := d.Groups(ctx); return nothingBeside(len(v), err) },
		"Members": func(ctx context.Context) error { v, err := d.Members(ctx, Eng); return nothingBeside(len(v), err) },
		"Person":  func(ctx context.Context) error { _, err := d.Person(ctx, Active); return err },
		"Group":   func(ctx context.Context) error { _, err := d.Group(ctx, Eng); return err },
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
				if name == "Person" || name == "Group" {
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
