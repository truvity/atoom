package directory_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"connectrpc.com/connect"

	"atoom.id/common/refusal"
	"atoom.id/directory"
	v1 "atoom.id/directory/gen/atoom/directory/v1alpha1"
)

// two has two groups; the members of the second fail with fail.
type two struct {
	failing
	second string
	fail   func() error
}

func (d two) Groups(context.Context) ([]directory.Group, error) {
	return []directory.Group{{ID: "first"}, {ID: d.second}}, nil
}

func (d two) Group(context.Context, string) (directory.Group, error) {
	return directory.Group{ID: d.second}, nil
}

func (d two) Members(_ context.Context, key string) ([]directory.Member, error) {
	if key == d.second {
		return nil, d.fail()
	}
	return nil, nil
}

// The host is told which group's members could not be read, by the provider's id; the client is told nothing of it.
func TestTheFailingGroupIsNamedToTheHost(t *testing.T) {
	const address = "eng@example.com"
	broken := &directory.Error{Op: "list the members of a group", Class: "broken", Message: "broken", Kind: directory.ErrUnavailable}
	for name, c := range map[string]struct {
		id, named string
		fail      func() error
	}{
		"a driver's error":              {"g-42", "g-42", func() error { return broken }},
		"an error of no kind":           {"g-42", "g-42", func() error { return errors.New("secret") }},
		"a sentinel":                    {"g-42", "g-42", func() error { return directory.ErrNotAllowed }},
		"a panic":                       {"g-42", "g-42", func() error { panic("secret") }},
		"an id that looks like address": {address, "", func() error { return broken }},
		"an id that is none":            {"a secret id", "", func() error { return errors.New("x") }},
	} {
		var h heard
		client := h.serve(t, two{second: c.id, fail: c.fail})
		_, list := directory.ReadGroups(context.Background(), client)
		_, one := client.GetGroup(context.Background(), connect.NewRequest(&v1.GetGroupRequest{Group: &v1.Ref{By: &v1.Ref_Id{Id: "g"}}}))
		for call, answer := range map[string]error{"ListGroups": list, "GetGroup": one} {
			told := h.errs[call]
			// GetGroup's own panic is recovered around the whole call, where the group is not known.
			if name == "a panic" && call == "GetGroup" {
				continue
			}
			if told == nil {
				t.Fatalf("%s, %s: not told", name, call)
			}
			var e *directory.Error
			named := ""
			if errors.As(told, &e) {
				named = e.ObjectID
			}
			if named != c.named || c.named != "" && !strings.Contains(told.Error(), "object "+c.named) {
				t.Errorf("%s, %s: %q, object %q", name, call, told, named)
			}
			if strings.Contains(told.Error(), "secret") || strings.Contains(told.Error(), address) {
				t.Errorf("%s, %s: %q", name, call, told)
			}
			var p *directory.PanicError
			if name == "a panic" && !errors.As(told, &p) {
				t.Errorf("%s, %s: no stack: %v", name, call, told)
			}
			if reason, _ := refusal.Reason(answer); reason == "" || strings.Contains(answer.Error(), c.id) {
				t.Errorf("%s, %s: the client got %v", name, call, answer)
			}
		}
	}
	if broken.ObjectID != "" {
		t.Error("the driver's own error was changed")
	}
}
