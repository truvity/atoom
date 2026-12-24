package google_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"atoom.id/directory"
	"atoom.id/directory/directorytest"
	"atoom.id/directory/google"
	"atoom.id/directory/google/googletest"
)

func TestTenant(t *testing.T) {
	s := googletest.New(t, directorytest.NewFixture())
	s.SetTenant("C0north", googletest.Domain{Name: "North.Example", Verified: true}, googletest.Domain{Name: "claimed.example"},
		googletest.Domain{Name: "south.example", Verified: true})
	for _, account := range []string{"", "ada@example.com"} {
		for _, domains := range []bool{false, true} {
			o := s.Options()
			o.Account, o.Domains = account, domains
			d, err := google.New(o)
			if err != nil {
				t.Fatal(err)
			}
			var want []string
			if domains {
				want = []string{"north.example", "south.example"}
			}
			got, err := d.Tenant(context.Background())
			if err != nil || got.ID != "C0north" || !slices.Equal(got.Domains, want) || d.Info().Domains != domains {
				t.Fatal(account, domains, got, err)
			}
		}
	}
	// A wrong configured account is no statement about anybody the caller asked for.
	o := s.Options()
	o.Account = "nobody@example.com"
	d, err := google.New(o)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Tenant(context.Background()); !errors.Is(err, directory.ErrUnavailable) || errors.Is(err, directory.ErrNoSuchPerson) {
		t.Fatal(err)
	}
}

func TestGroupsOfIsDirectOnly(t *testing.T) {
	_, d := start(t, directory.Limits{})
	for key, want := range map[string][]string{
		// Cy is in ops, and ops is in eng: eng does not reach Cy.
		"cy@example.com":         {"ops@example.com"},
		directorytest.Active:     {"eng@example.com", "ops@example.com"},
		"a.lovelace@example.com": {"eng@example.com", "ops@example.com"},
	} {
		groups, err := d.GroupsOf(context.Background(), key)
		var got []string
		for _, g := range groups {
			got = append(got, g.Email)
		}
		if err != nil || !slices.Equal(got, want) {
			t.Errorf("%s: %v, %v; want %v", key, got, err, want)
		}
	}
	if _, err := d.GroupsOf(context.Background(), "nobody@example.com"); !errors.Is(err, directory.ErrNoSuchPerson) {
		t.Fatal(err)
	}
}

// The driver's own calls fail the same way as the shared ones.
func TestTenantAndGroupsOfFaults(t *testing.T) {
	ctx := context.Background()
	calls := map[string]func(*google.Directory) error{
		"Tenant":   func(d *google.Directory) error { _, err := d.Tenant(ctx); return err },
		"GroupsOf": func(d *google.Directory) error { _, err := d.GroupsOf(ctx, directorytest.Active); return err },
	}
	for fault, want := range map[directorytest.Fault]error{
		directorytest.ThrottleAlways: directory.ErrRateLimited,
		directorytest.Refuse:         directory.ErrNotAllowed,
		directorytest.Down:           directory.ErrUnavailable,
	} {
		for name, call := range calls {
			s, d := start(t, directory.Limits{Attempts: 2})
			s.Inject(fault)
			if err := call(d); !errors.Is(err, want) || errors.Is(err, directory.ErrNoSuchPerson) {
				t.Errorf("%s: %v, want %v", name, err, want)
			}
		}
	}
}

// A 404 is an absence only when the API itself gives its reason.
func TestA404WithoutTheReasonIsNoAbsence(t *testing.T) {
	s, d := start(t, directory.Limits{})
	s.Override(func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "no such page", http.StatusNotFound) })
	ctx := context.Background()
	_, person := d.Person(ctx, "1")
	_, group := d.Group(ctx, "g")
	_, members := d.Members(ctx, "g")
	_, of := d.GroupsOf(ctx, "1")
	for i, err := range []error{person, group, members, of} {
		if !errors.Is(err, directory.ErrUnavailable) || errors.Is(err, directory.ErrNoSuchPerson) || errors.Is(err, directory.ErrNoSuchGroup) {
			t.Errorf("%d: %v", i, err)
		}
	}
}

// A token endpoint that answers 404 says nothing about a person or a group.
func TestA404FromTheTokenEndpointIsNoAbsence(t *testing.T) {
	gone := httptest.NewServer(http.NotFoundHandler())
	defer gone.Close()
	tokens, err := google.RefreshToken("client", "secret", "refresh", google.TokenOptions{TokenURL: gone.URL})
	if err != nil {
		t.Fatal(err)
	}
	s := googletest.New(t, directorytest.NewFixture())
	o := s.Options()
	o.Tokens = tokens
	d, err := google.New(o)
	if err != nil {
		t.Fatal(err)
	}
	_, err = d.Person(context.Background(), "1")
	if err == nil || errors.Is(err, directory.ErrNoSuchPerson) {
		t.Fatal(err)
	}
	if _, err = d.Members(context.Background(), "g-eng"); err == nil || errors.Is(err, directory.ErrNoSuchGroup) {
		t.Fatal(err)
	}
}

func TestADailyLimitIsNotRetried(t *testing.T) {
	s, d := start(t, directory.Limits{})
	s.Override(func(w http.ResponseWriter, _ *http.Request) {
		googletest.Error(w, http.StatusForbidden, "dailyLimitExceeded", "Daily Limit Exceeded")
	})
	_, err := d.People(context.Background())
	if n, _ := s.Requests(); !errors.Is(err, directory.ErrRateLimited) || n != 1 {
		t.Fatal(err, n)
	}
}

// A key asks for the three scopes, and for more only when the host names them.
func TestTheScopesOfAKeyAreTheHostsChoice(t *testing.T) {
	for _, c := range []struct {
		scopes []string
		want   []string
	}{
		{nil, google.Scopes()},
		{append(google.Scopes(), google.ScopeDomains), append(google.Scopes(), google.ScopeDomains)},
	} {
		var asked string
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			parts := strings.Split(r.PostFormValue("assertion"), ".")
			var claims struct {
				Scope string `json:"scope"`
			}
			if len(parts) == 3 {
				payload, _ := base64.RawURLEncoding.DecodeString(parts[1])
				_ = json.Unmarshal(payload, &claims)
			}
			asked = claims.Scope
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "t", "expires_in": 3600})
		}))
		_, key := testKey(t, server.URL)
		tokens, err := google.ServiceAccountKey(key, "admin@example.com", google.TokenOptions{Scopes: c.scopes})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tokens(context.Background()); err != nil {
			t.Fatal(err)
		}
		server.Close()
		if asked != strings.Join(c.want, " ") {
			t.Errorf("asked for %q, want %v", asked, c.want)
		}
	}
	if slices.Contains(google.Scopes(), google.ScopeDomains) {
		t.Error("the domain scope is in the default")
	}
}
