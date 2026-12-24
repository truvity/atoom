package memory_test

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"testing"

	"atoom.id/directory"
	"atoom.id/directory/conformance"
	"atoom.id/directory/directorytest"
	"atoom.id/directory/fixture"
	"atoom.id/directory/memory"
)

func snapshot(f fixture.Fixture) memory.Snapshot {
	return memory.Snapshot{People: f.People, Groups: f.Groups, Members: f.Members}
}

func open(t *testing.T, f fixture.Fixture) *memory.Directory {
	t.Helper()
	d, err := memory.New(snapshot(f))
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestSuite(t *testing.T) {
	directorytest.Run(t, func(t *testing.T, f directorytest.Fixture) directorytest.Harness {
		return directorytest.Harness{Directory: open(t, f)}
	})
}

// kit runs the conformance kit over the driver wrap makes of this one.
func kit(t *testing.T, wrap func(*memory.Directory) directory.Directory) []conformance.Result {
	t.Helper()
	failures := map[conformance.Failure]error{
		conformance.Down: directory.ErrUnavailable, conformance.Refused: directory.ErrNotAllowed,
		conformance.BrokenList: directory.ErrUnavailable, conformance.Throttled: directory.ErrRateLimited,
	}
	return conformance.Run(context.Background(), func() (conformance.Harness, error) {
		held := open(t, fixture.WithEveryone(fixture.WithGuest()))
		d := wrap(held)
		client, stop := conformance.InProcess(d, directory.HandlerOptions{})
		t.Cleanup(stop)
		return conformance.Harness{
			Client: client, Guests: true, Everyone: true,
			Break: func(f conformance.Failure) {
				calls := []memory.Call{
					memory.CallPeople, memory.CallPerson, memory.CallGroups, memory.CallGroup, memory.CallMembers,
					memory.CallTenant, memory.CallGroupsOf,
				}
				if f == conformance.BrokenList {
					calls = []memory.Call{memory.CallPeople, memory.CallMembers, memory.CallGroupsOf}
				}
				for _, c := range calls {
					held.Fail(c, failures[f])
				}
			},
			Limited: func(n int) conformance.Client {
				c, stop := conformance.InProcess(d, directory.HandlerOptions{MaxGroupMembers: n})
				t.Cleanup(stop)
				return c
			},
		}, nil
	})
}

func TestPortConformance(t *testing.T) {
	for _, r := range kit(t, func(d *memory.Directory) directory.Directory { return d }) {
		// This driver serves the lists, so the case about a driver that does not is the one that does not apply.
		if r.Err != nil || r.Skipped != (r.Name == "an optional call that is not served: rule") {
			t.Errorf("%s: skipped %v, %v", r.Name, r.Skipped, r.Err)
		}
	}
}

// swallowsMembers takes a failed listing of members as an empty group.
type swallowsMembers struct{ *memory.Directory }

func (d swallowsMembers) Members(ctx context.Context, key string) ([]directory.Member, error) {
	m, err := d.Directory.Members(ctx, key)
	if err != nil && !errors.Is(err, directory.ErrNoSuchGroup) {
		return nil, nil
	}
	return m, err
}

// swallowsGroupsOf takes a failed listing of an account's groups as no group.
type swallowsGroupsOf struct{ *memory.Directory }

func (d swallowsGroupsOf) GroupsOf(ctx context.Context, key string) ([]directory.Group, error) {
	g, err := d.Directory.GroupsOf(ctx, key)
	if err != nil && !errors.Is(err, directory.ErrNoSuchPerson) {
		return nil, nil
	}
	return g, err
}

// throttledIsAbsent takes "too many requests" for "nobody there".
type throttledIsAbsent struct{ *memory.Directory }

func (d throttledIsAbsent) Person(ctx context.Context, key string) (directory.Person, error) {
	p, err := d.Directory.Person(ctx, key)
	if errors.Is(err, directory.ErrRateLimited) {
		return p, directory.ErrNoSuchPerson
	}
	return p, err
}

// drops leaves out the members of one sort.
type drops struct {
	*memory.Directory
	drop func(directory.Member) bool
}

func (d drops) Members(ctx context.Context, key string) ([]directory.Member, error) {
	m, err := d.Directory.Members(ctx, key)
	return slices.DeleteFunc(m, d.drop), err
}

// The kit fails a driver that breaks the contract in one of these ways.
func TestTheKitCatchesABrokenDriver(t *testing.T) {
	const (
		broken    = "a list that breaks is no answer"
		throttled = "a throttled directory: engine, never absent"
		all       = "groups are complete, with all direct members"
	)
	dropping := func(f func(directory.Member) bool) func(*memory.Directory) directory.Directory {
		return func(d *memory.Directory) directory.Directory { return drops{d, f} }
	}
	for name, c := range map[string]struct {
		wrap func(*memory.Directory) directory.Directory
		want string
	}{
		"a failed page of members is empty": {func(d *memory.Directory) directory.Directory { return swallowsMembers{d} }, broken},
		"a failed page of groups is empty":  {func(d *memory.Directory) directory.Directory { return swallowsGroupsOf{d} }, broken},
		"throttled is absent":               {func(d *memory.Directory) directory.Directory { return throttledIsAbsent{d} }, throttled},
		"everyone is dropped":               {dropping(func(m directory.Member) bool { return m.Kind == directory.KindEveryone }), all},
		"other members are dropped":         {dropping(func(m directory.Member) bool { return m.Kind == directory.KindOther }), all},
		"outside members are dropped":       {dropping(func(m directory.Member) bool { return m.ID == fixture.Outside }), all},
	} {
		t.Run(name, func(t *testing.T) {
			var failed []string
			for _, r := range kit(t, c.wrap) {
				if r.Err != nil {
					failed = append(failed, r.Name)
				}
			}
			if !slices.Contains(failed, c.want) {
				t.Errorf("failed cases %q, want %q among them", failed, c.want)
			}
		})
	}
}

func TestTheDocument(t *testing.T) {
	raw, err := json.Marshal(fixture.WithGuest())
	if err != nil {
		t.Fatal(err)
	}
	s, err := memory.Parse(raw)
	if err != nil || len(s.People) != 4 || len(s.Members[fixture.Eng]) != 3 {
		t.Fatal(s, err)
	}
	for _, bad := range []string{`{"persons":[]}`, `{} {}`, `[]`} {
		if _, err := memory.Parse([]byte(bad)); err == nil {
			t.Errorf("%s: accepted", bad)
		}
	}
}

func TestAnAnswerIsACopy(t *testing.T) {
	d := open(t, fixture.New())
	p, err := d.Person(context.Background(), fixture.Active)
	if err != nil {
		t.Fatal(err)
	}
	p.Aliases[0] = "changed@example.com"
	members, err := d.Members(context.Background(), fixture.Eng)
	if err != nil {
		t.Fatal(err)
	}
	members[0] = directory.Member{}
	if _, err := d.Person(context.Background(), "a.lovelace@example.com"); err != nil {
		t.Fatal(err)
	}
	again, err := d.Members(context.Background(), fixture.Eng)
	if err != nil || again[0].ID == "" {
		t.Fatal(again, err)
	}
}

func TestBadSnapshots(t *testing.T) {
	for name, s := range map[string]memory.Snapshot{
		"person without id":  {People: []directory.Person{{}}},
		"two groups, one id": {Groups: []directory.Group{{ID: "a"}, {ID: "a"}}},
		"members of nothing": {Members: map[string][]directory.Member{"x": nil}},
	} {
		if _, err := memory.New(s); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
