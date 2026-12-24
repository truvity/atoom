package entra_test

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"

	"atoom.id/directory"
	"atoom.id/directory/directorytest"
	"atoom.id/directory/entra/entratest"
)

func TestATenantWithNobodyIsABrokenAnswer(t *testing.T) {
	s, d := start(t)
	s.Override(answer(`{"value":[]}`))
	if got, err := d.People(context.Background()); !errors.Is(err, directory.ErrUnavailable) || got != nil {
		t.Fatal(got, err)
	}
}

func TestARefusedRequestTheDriverBuiltIsNotTheCallers(t *testing.T) {
	s := entratest.New(t, directorytest.NewFixture())
	o := s.Options()
	o.ReadsHiddenMembers = true
	d := open(t, o)
	s.Override(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/members"), strings.HasSuffix(r.URL.Path, "/memberOf"):
			entratest.Error(w, http.StatusBadRequest, "Request_BadRequest", "Invalid object identifier")
		case strings.Contains(r.URL.Path, "/groups/"):
			_, _ = w.Write([]byte(`{"id":"g","displayName":"G"}`))
		default:
			_, _ = w.Write([]byte(`{"id":"u","userPrincipalName":"u@example.com","accountEnabled":true}`))
		}
	})
	_, members := d.Members(context.Background(), "g")
	_, of := d.GroupsOf(context.Background(), "u")
	for name, err := range map[string]error{"members": members, "memberOf": of} {
		var e *directory.Error
		if !errors.Is(err, directory.ErrUnavailable) || errors.Is(err, directory.ErrInvalid) || !errors.As(err, &e) || e.Status != 400 {
			t.Error(name, err)
		}
	}
}

func TestACancelledCallIsNotAQuestionOfGrants(t *testing.T) {
	_, d := start(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := d.GroupsOf(ctx, "u"); !errors.Is(err, context.Canceled) || errors.Is(err, directory.ErrNotAllowed) {
		t.Fatal(err)
	}
}
