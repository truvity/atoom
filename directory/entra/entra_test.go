package entra_test

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"

	"atoom.id/directory"
	"atoom.id/directory/directorytest"
	"atoom.id/directory/entra"
	"atoom.id/directory/entra/entratest"
)

func open(t *testing.T, o entra.Options) *entra.Directory {
	t.Helper()
	d, err := entra.New(o)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func start(t *testing.T) (*entratest.Server, *entra.Directory) {
	t.Helper()
	s := entratest.New(t, directorytest.NewFixture())
	return s, open(t, s.Options())
}

func answer(body string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(body)) }
}

func TestConformance(t *testing.T) {
	directorytest.Run(t, func(t *testing.T, f directorytest.Fixture) directorytest.Harness {
		s := entratest.New(t, f)
		// The groups of a person are answered only by a host that reads hidden memberships.
		options := func() entra.Options {
			o := s.Options()
			o.ReadsHiddenMembers = true
			return o
		}
		with := func(tokens directory.TokenSource) directory.Directory {
			o := options()
			o.Tokens = tokens
			return open(t, o)
		}
		return directorytest.Harness{Directory: open(t, options()), Inject: s.Inject, WithTokens: with}
	})
}

func TestAGuestAndAPersonWithoutMail(t *testing.T) {
	s, d := start(t)
	s.Override(answer(`{"value":[
		{"id":"1","accountEnabled":true,"userType":"Guest","mail":"Eve@Other.example","userPrincipalName":"eve_other.example#EXT#@tenant.example"},
		{"id":"2","accountEnabled":false,"userPrincipalName":"Svc@tenant.example"}]}`))
	got, err := d.People(context.Background())
	if err != nil || len(got) != 2 {
		t.Fatal(got, err)
	}
	if !got[0].Guest || got[0].Email != "eve@other.example" || got[0].Aliases != nil {
		t.Errorf("guest = %+v", got[0])
	}
	if got[1].Email != "svc@tenant.example" || !got[1].Suspended {
		t.Errorf("no mail = %+v", got[1])
	}
}

func TestIncompleteAnswersAreErrors(t *testing.T) {
	for name, c := range map[string]struct {
		body string
		want error
	}{
		"no accountEnabled":      {`{"value":[{"id":"1","userPrincipalName":"a@example.com"}]}`, directory.ErrNotAllowed},
		"no value":               {`{}`, directory.ErrUnavailable},
		"a link to another host": {`{"value":[],"@odata.nextLink":"https://elsewhere.example/v1.0/users?$skiptoken=1"}`, directory.ErrUnavailable},
		"a link out of the API":  {`{"value":[],"@odata.nextLink":"ROOT/other/users"}`, directory.ErrUnavailable},
		"a repeated next link":   {`{"value":[],"@odata.nextLink":"ROOT/v1.0/users?$skiptoken=1"}`, directory.ErrUnavailable},
	} {
		s, d := start(t)
		s.Override(answer(strings.ReplaceAll(c.body, "ROOT", strings.TrimSuffix(s.URL, "/v1.0"))))
		if got, err := d.People(context.Background()); !errors.Is(err, c.want) || got != nil {
			t.Errorf("%s: %v, %v", name, got, err)
		}
	}
}

func TestMemberKindsAndAnUnreadableMember(t *testing.T) {
	members := func(body string) ([]directory.Member, error) {
		s, d := start(t)
		group := `{"id":"g-eng"}`
		s.Override(func(w http.ResponseWriter, r *http.Request) {
			if !strings.HasSuffix(r.URL.Path, "/members") {
				_, _ = w.Write([]byte(group))
				return
			}
			if r.URL.RawQuery != "" {
				t.Error("a query option on the members")
			}
			_, _ = w.Write([]byte(body))
		})
		return d.Members(context.Background(), directorytest.Eng)
	}
	got, err := members(`{"value":[{"@odata.type":"#microsoft.graph.device","id":"d"},{"@odata.type":"#microsoft.graph.group","id":"g"}]}`)
	want := []directory.Member{{Kind: directory.KindOther, ID: "d"}, {Kind: directory.KindGroup, ID: "g"}}
	if err != nil || !slices.Equal(got, want) {
		t.Fatal(got, err)
	}
	// What Graph gives without the permission to read users.
	if got, err := members(`{"value":[{"@odata.type":"#microsoft.graph.user","id":"u"}]}`); !errors.Is(err, directory.ErrNotAllowed) || got != nil {
		t.Fatal(got, err)
	}
}

func TestHiddenMembership(t *testing.T) {
	for _, reads := range []bool{false, true} {
		s := entratest.New(t, directorytest.NewFixture())
		s.Hide(directorytest.Ops)
		o := s.Options()
		o.ReadsHiddenMembers = reads
		got, err := open(t, o).Members(context.Background(), directorytest.Ops)
		if reads && (err != nil || len(got) != 2) {
			t.Errorf("reads hidden: %v, %v", got, err)
		}
		if !reads && (!errors.Is(err, directory.ErrNotAllowed) || got != nil) {
			t.Errorf("does not read hidden: %v, %v", got, err)
		}
	}
}

func TestAnAmbiguousAddressIsAnError(t *testing.T) {
	f := directorytest.NewFixture()
	f.People[2].Aliases = []string{"shared@example.com"}
	f.People[1].Aliases = []string{"shared@example.com"}
	s := entratest.New(t, f)
	_, err := open(t, s.Options()).Person(context.Background(), "shared@example.com")
	if err == nil || errors.Is(err, directory.ErrNoSuchPerson) {
		t.Fatal(err)
	}
}
