package google_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"atoom.id/directory"
	"atoom.id/directory/directorytest"
	"atoom.id/directory/google"
	"atoom.id/directory/google/googletest"
)

// A list that is throttled waits without holding its slots, so a read of one thing goes on.
func TestAThrottledListDoesNotHoldUpAPointRead(t *testing.T) {
	s, d := start(t, directory.Limits{Concurrency: 2})
	arrived := make(chan struct{}, 8)
	s.Override(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/members") {
			w.Header().Set("Retry-After", "30")
			googletest.Error(w, http.StatusTooManyRequests, "rateLimitExceeded", "slow down")
			arrived <- struct{}{}
			return
		}
		_, _ = w.Write([]byte(`{"id":"1","primaryEmail":"a@example.com"}`))
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	for range 2 {
		go func() {
			defer func() { done <- struct{}{} }()
			_, _ = d.Members(ctx, "g-eng")
		}()
	}
	defer func() { cancel(); <-done; <-done }()
	<-arrived
	<-arrived
	short, stop := context.WithTimeout(ctx, 5*time.Second)
	defer stop()
	if _, err := d.Person(short, "1"); err != nil {
		t.Fatal(err)
	}
}

func TestTheTenantIsOfTheConfiguredCustomer(t *testing.T) {
	s := googletest.New(t, directorytest.NewFixture())
	for _, account := range []string{"", "ada@example.com"} {
		for customer, ok := range map[string]bool{googletest.CustomerID: true, "C0another": false} {
			o := s.Options()
			o.Account, o.CustomerID = account, customer
			d, err := google.New(o)
			if err != nil {
				t.Fatal(err)
			}
			got, err := d.Tenant(context.Background())
			if ok != (err == nil) || (!ok && (!errors.Is(err, directory.ErrUnavailable) || got.ID != "")) {
				t.Errorf("%q, %s: %v, %v", account, customer, got, err)
			}
		}
	}
}

func TestAGroupHasNoGroupsAsAPersonHas(t *testing.T) {
	_, d := start(t, directory.Limits{})
	// ops is a member of eng, so the API itself would answer eng.
	if got, err := d.GroupsOf(context.Background(), "ops@example.com"); !errors.Is(err, directory.ErrNoSuchPerson) || got != nil {
		t.Fatal(got, err)
	}
}

func TestAWorkspaceWithNobodyIsABrokenAnswer(t *testing.T) {
	s, d := start(t, directory.Limits{})
	s.Override(answer(`{"kind":"admin#directory#users"}`))
	if got, err := d.People(context.Background()); !errors.Is(err, directory.ErrUnavailable) || got != nil {
		t.Fatal(got, err)
	}
}

// Only the provider's own error format says that the request is wrong, and only about the first page.
func TestWhatABadRequestSays(t *testing.T) {
	s, d := start(t, directory.Limits{})
	ctx := context.Background()
	s.Override(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusBadRequest) })
	if _, err := d.Person(ctx, "1"); err == nil || errors.Is(err, directory.ErrInvalid) {
		t.Error("a 400 of anything on the way:", err)
	}
	s.Override(func(w http.ResponseWriter, _ *http.Request) {
		googletest.Error(w, http.StatusBadRequest, "invalid", "Invalid Input")
	})
	if _, err := d.Person(ctx, "1"); !errors.Is(err, directory.ErrInvalid) {
		t.Error("the provider's own 400:", err)
	}
	s.Override(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("pageToken") != "" {
			googletest.Error(w, http.StatusBadRequest, "invalid", "expired page token")
			return
		}
		_, _ = w.Write([]byte(`{"kind":"admin#directory#users","users":[{"id":"1","primaryEmail":"a@example.com"}],"nextPageToken":"2"}`))
	})
	if got, err := d.People(ctx); !errors.Is(err, directory.ErrUnavailable) || errors.Is(err, directory.ErrInvalid) || got != nil {
		t.Error("a later page:", got, err)
	}
}

// tokens serves a token endpoint that answers with each of the answers in turn, and then with the last.
func tokens(t *testing.T, answers ...func(http.ResponseWriter)) (directory.TokenSource, *atomic.Int32) {
	t.Helper()
	var asked atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		answers[min(int(asked.Add(1)), len(answers))-1](w)
	}))
	t.Cleanup(server.Close)
	source, err := google.RefreshToken("client", "secret", "refresh", google.TokenOptions{TokenURL: server.URL})
	if err != nil {
		t.Fatal(err)
	}
	return source, &asked
}

func gives(token string) func(http.ResponseWriter) {
	return func(w http.ResponseWriter) {
		_, _ = w.Write([]byte(`{"access_token":"` + token + `","expires_in":3600}`))
	}
}

func TestTheTokenIsAskedAgain(t *testing.T) {
	unavailable := func(w http.ResponseWriter) { w.WriteHeader(http.StatusServiceUnavailable) }
	refused := func(w http.ResponseWriter) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"invalid_grant"}`))
	}
	for name, c := range map[string]struct {
		answers []func(http.ResponseWriter)
		asked   int32
		want    error
	}{
		"after a server error":            {[]func(http.ResponseWriter){unavailable, gives(googletest.Token)}, 2, nil},
		"within the bound":                {[]func(http.ResponseWriter){unavailable}, 3, directory.ErrUnavailable},
		"not after a refusal":             {[]func(http.ResponseWriter){refused}, 1, directory.ErrNotAllowed},
		"once after the API refuses it":   {[]func(http.ResponseWriter){gives("revoked"), gives(googletest.Token)}, 2, nil},
		"and once only when it stays bad": {[]func(http.ResponseWriter){gives("revoked")}, 2, directory.ErrNotAllowed},
	} {
		s := googletest.New(t, directorytest.NewFixture())
		source, asked := tokens(t, c.answers...)
		o := s.Options()
		o.Tokens, o.Limits.Attempts = source, 3
		d, err := google.New(o)
		if err != nil {
			t.Fatal(err)
		}
		_, err = d.Person(context.Background(), directorytest.Active)
		if (c.want == nil) != (err == nil) || (c.want != nil && !errors.Is(err, c.want)) || asked.Load() != c.asked {
			t.Errorf("%s: %v, asked %d times; want %v and %d", name, err, asked.Load(), c.want, c.asked)
		}
		// What works is kept.
		if c.want == nil {
			if _, err := d.Person(context.Background(), directorytest.Active); err != nil || asked.Load() != c.asked {
				t.Errorf("%s: the next call: %v, asked %d times", name, err, asked.Load())
			}
		}
	}
}
