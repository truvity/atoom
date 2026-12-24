package memory_test

import (
	"context"
	"testing"

	"atoom.id/directory"
	"atoom.id/directory/directorytest"
	"atoom.id/directory/memory"
)

func TestConformance(t *testing.T) {
	directorytest.Run(t, func(t *testing.T, f directorytest.Fixture) directorytest.Harness {
		d, err := memory.New(memory.Snapshot(f))
		if err != nil {
			t.Fatal(err)
		}
		return directorytest.Harness{Directory: d}
	})
}

func TestAnAnswerIsACopy(t *testing.T) {
	d, err := memory.New(memory.Snapshot(directorytest.NewFixture()))
	if err != nil {
		t.Fatal(err)
	}
	p, err := d.Person(context.Background(), directorytest.Active)
	if err != nil {
		t.Fatal(err)
	}
	p.Aliases[0] = "changed@example.com"
	members, err := d.Members(context.Background(), directorytest.Eng)
	if err != nil {
		t.Fatal(err)
	}
	members[0] = directory.Member{}
	if _, err := d.Person(context.Background(), "a.lovelace@example.com"); err != nil {
		t.Fatal(err)
	}
	again, err := d.Members(context.Background(), directorytest.Eng)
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
