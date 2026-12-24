package memory_test

import (
	"context"
	"encoding/json"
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

func TestPortConformance(t *testing.T) {
	failures := map[conformance.Failure]error{
		conformance.Down: directory.ErrUnavailable, conformance.Refused: directory.ErrNotAllowed, conformance.BrokenList: directory.ErrUnavailable,
	}
	for _, r := range conformance.Run(context.Background(), func() (conformance.Harness, error) {
		d := open(t, fixture.WithGuest())
		client, stop := conformance.InProcess(d, directory.HandlerOptions{})
		t.Cleanup(stop)
		return conformance.Harness{
			Client: client, Guests: true,
			Break: func(f conformance.Failure) {
				calls := []memory.Call{
					memory.CallPeople, memory.CallPerson, memory.CallGroups, memory.CallGroup, memory.CallMembers,
					memory.CallTenant, memory.CallGroupsOf,
				}
				if f == conformance.BrokenList {
					calls = []memory.Call{memory.CallPeople, memory.CallMembers}
				}
				for _, c := range calls {
					d.Fail(c, failures[f])
				}
			},
			Limited: func(n int) conformance.Client {
				c, stop := conformance.InProcess(d, directory.HandlerOptions{MaxGroupMembers: n})
				t.Cleanup(stop)
				return c
			},
		}, nil
	}) {
		if r.Err != nil {
			t.Errorf("%s: %v", r.Name, r.Err)
		}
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
