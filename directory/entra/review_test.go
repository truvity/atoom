package entra_test

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"

	"atoom.id/directory"
	"atoom.id/directory/directorytest"
)

// Graph leaves out groups of hidden membership without Member.Read.Hidden and says nothing: a short list must not pass as one.
func TestGroupsOfNeedsTheReadingOfHiddenMembers(t *testing.T) {
	s, d := start(t)
	s.Hide(directorytest.Ops)
	got, err := d.GroupsOf(context.Background(), directorytest.Active)
	if !errors.Is(err, directory.ErrNotAllowed) || got != nil {
		t.Fatal(got, err)
	}
	o := s.Options()
	o.ReadsHiddenMembers = true
	got, err = open(t, o).GroupsOf(context.Background(), directorytest.Active)
	if err != nil || len(got) != 2 {
		t.Fatal(got, err)
	}
}

func TestAMembershipThatCannotBeReadIsAnError(t *testing.T) {
	s, _ := start(t)
	o := s.Options()
	o.ReadsHiddenMembers = true
	d := open(t, o)
	s.Override(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/memberOf") {
			_, _ = w.Write([]byte(`{"value":[{"@odata.type":"#microsoft.graph.group","id":"g-eng"}]}`))
			return
		}
		_, _ = w.Write([]byte(`{"id":"1","userPrincipalName":"a@example.com","accountEnabled":true}`))
	})
	got, err := d.GroupsOf(context.Background(), "1")
	if !errors.Is(err, directory.ErrNotAllowed) || got != nil {
		t.Fatal(got, err)
	}
}
