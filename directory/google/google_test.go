package google_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"atoom.id/directory"
	"atoom.id/directory/directorytest"
	"atoom.id/directory/google"
	"atoom.id/directory/google/googletest"
)

func start(t *testing.T, limits directory.Limits) (*googletest.Server, *google.Directory) {
	t.Helper()
	s := googletest.New(t, directorytest.NewFixture())
	o := s.Options()
	if limits.BaseDelay == 0 {
		limits.BaseDelay = time.Millisecond
	}
	o.Limits = limits
	d, err := google.New(o)
	if err != nil {
		t.Fatal(err)
	}
	return s, d
}

func answer(body string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(body)) }
}

func TestConformance(t *testing.T) {
	directorytest.Run(t, func(t *testing.T, f directorytest.Fixture) directorytest.Harness {
		s := googletest.New(t, f)
		d, err := google.New(s.Options())
		if err != nil {
			t.Fatal(err)
		}
		with := func(tokens directory.TokenSource) directory.Directory {
			o := s.Options()
			o.Tokens = tokens
			d, err := google.New(o)
			if err != nil {
				t.Fatal(err)
			}
			return d
		}
		return directorytest.Harness{Directory: d, Inject: s.Inject, WithTokens: with}
	})
}

func TestMemberTypes(t *testing.T) {
	s, d := start(t, directory.Limits{})
	s.Override(answer(`{"kind":"admin#directory#members","members":[{"id":"C1","type":"CUSTOMER"},{"id":"x","email":"X@other.example","type":"EXTERNAL"}]}`))
	got, err := d.Members(context.Background(), "g-eng")
	want := []directory.Member{{Kind: directory.KindEveryone, ID: "C1"}, {Kind: directory.KindOther, ID: "x", Email: "x@other.example"}}
	if err != nil || !slices.Equal(got, want) {
		t.Fatal(got, err)
	}
}

func TestArchivedIsSuspendedAndAGroupAddressIsNoPerson(t *testing.T) {
	s, d := start(t, directory.Limits{})
	s.Override(answer(`{"id":"1","primaryEmail":"A@Example.com","archived":true}`))
	p, err := d.Person(context.Background(), "a@example.com")
	if err != nil || !p.Suspended || p.Email != "a@example.com" {
		t.Fatal(p, err)
	}
	s.Override(func(w http.ResponseWriter, _ *http.Request) {
		googletest.Error(w, http.StatusBadRequest, "invalid", "Type not supported: userKey")
	})
	if _, err := d.Person(context.Background(), "eng@example.com"); !errors.Is(err, directory.ErrNoSuchPerson) {
		t.Fatal(err)
	}
}

func TestRepeatedPageAndWrongAnswerAreErrors(t *testing.T) {
	for name, body := range map[string]string{
		"repeated page":    `{"kind":"admin#directory#users","nextPageToken":"again"}`,
		"not a listing":    `{}`,
		"a person, no id":  `{"kind":"admin#directory#users","users":[{"primaryEmail":"a@example.com"}]}`,
		"trailing garbage": `{"kind":"admin#directory#users"} x`,
	} {
		s, d := start(t, directory.Limits{})
		s.Override(answer(body))
		if got, err := d.People(context.Background()); !errors.Is(err, directory.ErrUnavailable) || got != nil {
			t.Errorf("%s: %v, %v", name, got, err)
		}
	}
}

func TestRetriesAreBounded(t *testing.T) {
	s, d := start(t, directory.Limits{Attempts: 3})
	s.Inject(directorytest.ThrottleAlways)
	if _, err := d.People(context.Background()); !errors.Is(err, directory.ErrRateLimited) {
		t.Fatal(err)
	}
	if n, _ := s.Requests(); n != 3 {
		t.Fatalf("%d requests, want 3", n)
	}
}

func TestAWaitOverTheLimitFailsAtOnce(t *testing.T) {
	s, d := start(t, directory.Limits{MaxDelay: time.Second})
	s.Inject(directorytest.ThrottleLong)
	_, err := d.People(context.Background())
	if n, _ := s.Requests(); !errors.Is(err, directory.ErrRateLimited) || n != 1 {
		t.Fatal(err, n)
	}
}

func TestRequestsInFlightAreBounded(t *testing.T) {
	s, d := start(t, directory.Limits{Concurrency: 2})
	s.Delay(20 * time.Millisecond)
	var wg sync.WaitGroup
	for range 10 {
		wg.Go(func() {
			if _, err := d.Members(context.Background(), "g-eng"); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if _, most := s.Requests(); most > 2 {
		t.Fatalf("%d requests in flight", most)
	}
}

// An error never holds the token, even when the provider echoes it.
func TestErrorsHoldNoToken(t *testing.T) {
	s, d := start(t, directory.Limits{})
	s.Override(func(w http.ResponseWriter, r *http.Request) {
		googletest.Error(w, http.StatusBadRequest, "invalid", "you sent "+r.Header.Get("Authorization"))
	})
	_, err := d.People(context.Background())
	if err == nil || strings.Contains(err.Error(), googletest.Token) {
		t.Fatal(err)
	}
}

func TestARedirectIsNotFollowed(t *testing.T) {
	elsewhere := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("the redirect was followed") }))
	defer elsewhere.Close()
	s, d := start(t, directory.Limits{})
	s.Override(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, elsewhere.URL, http.StatusFound) })
	if _, err := d.People(context.Background()); err == nil {
		t.Fatal("no error")
	}
}

func TestAServerThatIsGoneIsUnreachable(t *testing.T) {
	gone := httptest.NewServer(http.NotFoundHandler())
	gone.Close()
	s := googletest.New(t, directorytest.NewFixture())
	o := s.Options()
	o.BaseURL = gone.URL
	o.Limits.Attempts = 2
	d, err := google.New(o)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Person(context.Background(), "1"); !errors.Is(err, directory.ErrUnavailable) || errors.Is(err, directory.ErrNoSuchPerson) {
		t.Fatal(err)
	}
}
