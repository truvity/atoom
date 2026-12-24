package google_test

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"atoom.id/directory"
	"atoom.id/directory/conformance"
	"atoom.id/directory/google"
	"atoom.id/directory/google/googletest"
)

// open is a driver over the fake with these token source and limits.
func open(t *testing.T, s *googletest.Server, tokens directory.TokenSource, concurrency int) *google.Directory {
	t.Helper()
	o := s.Options()
	o.Tokens = tokens
	o.Limits = directory.Limits{Concurrency: concurrency, BaseDelay: time.Millisecond}
	d, err := google.New(o)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestAPanicInTheTokenSourceKeepsNoSlot(t *testing.T) {
	s, _ := start(t, directory.Limits{})
	s.Override(answer(`{"id":"1","primaryEmail":"a@example.com"}`))
	panics := 3
	d := open(t, s, func(ctx context.Context) (string, error) {
		if panics > 0 {
			panics--
			panic("the host's source")
		}
		return s.Tokens(ctx)
	}, 2)
	for range 3 {
		func() {
			defer func() { _ = recover() }()
			_, _ = d.Person(context.Background(), "1")
		}()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := d.Person(ctx, "1"); err != nil {
		t.Fatal(err)
	}
}

// A host's own source that keeps a token learns that the API refused it.
func TestAHostsCachingSourceLearnsOfARefusedToken(t *testing.T) {
	s, _ := start(t, directory.Limits{})
	// The fake answers 401 to any token but its own.
	s.Override(answer(`{"id":"1","primaryEmail":"a@example.com"}`))
	kept := "old"
	d := open(t, s, func(ctx context.Context) (string, error) {
		if directory.TokenRejected(ctx, kept) {
			kept = googletest.Token
		}
		return kept, nil
	}, 1)
	if _, err := d.Person(context.Background(), "1"); err != nil {
		t.Fatal(err)
	}
}

func TestATokenSourcesErrorIsNoAnswerAboutAKey(t *testing.T) {
	s, _ := start(t, directory.Limits{})
	d := open(t, s, func(context.Context) (string, error) {
		return "", &directory.Error{Op: "get a token", Status: 400, Message: "Type not supported: userKey"}
	}, 1)
	if _, err := d.Person(context.Background(), "1"); err == nil || errors.Is(err, directory.ErrNoSuchPerson) {
		t.Fatal(err)
	}
}

func TestARefusedRequestTheDriverBuiltIsNotTheCallers(t *testing.T) {
	s, d := start(t, directory.Limits{})
	s.Override(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/groups") {
			googletest.Error(w, http.StatusBadRequest, "invalid", "Invalid Input: userKey")
			return
		}
		_, _ = w.Write([]byte(`{"id":"1","primaryEmail":"a@example.com"}`))
	})
	_, err := d.GroupsOf(context.Background(), "a@example.com")
	var e *directory.Error
	if !errors.Is(err, directory.ErrUnavailable) || errors.Is(err, directory.ErrInvalid) || !errors.As(err, &e) || e.Status != 400 || e.Code != "invalid" {
		t.Fatal(err)
	}
}

func TestAMemberOfNoKnownTypeFailsTheList(t *testing.T) {
	s, d := start(t, directory.Limits{})
	for _, typ := range []string{`""`, `"ROBOT"`} {
		s.Override(answer(`{"kind":"admin#directory#members","members":[{"id":"1","email":"a@example.com","type":` + typ + `}]}`))
		if got, err := d.Members(context.Background(), "g"); !errors.Is(err, directory.ErrUnavailable) || got != nil {
			t.Error(typ, got, err)
		}
	}
}

// The operator is told which group to look at, by id, also when it was asked for by address, and through the port.
func TestAMemberOfNoKnownTypeNamesItsGroup(t *testing.T) {
	s, d := start(t, directory.Limits{})
	s.Override(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/members"):
			_, _ = w.Write([]byte(`{"kind":"admin#directory#members","members":[{"id":"1","email":"a@example.com","type":"ROBOT"}]}`))
		case strings.HasSuffix(r.URL.Path, "/groups"):
			_, _ = w.Write([]byte(`{"kind":"admin#directory#groups","groups":[{"id":"g1","email":"eng@example.com"}]}`))
		default:
			_, _ = w.Write([]byte(`{"id":"g1","email":"eng@example.com"}`))
		}
	})
	for _, key := range []string{"g1", "eng@example.com"} {
		var e *directory.Error
		if _, err := d.Members(context.Background(), key); !errors.As(err, &e) || e.Group != "g1" || strings.Contains(err.Error(), "@") {
			t.Error(key, err)
		}
	}
	var heard error
	client, stop := conformance.InProcess(d, directory.HandlerOptions{
		OnError: func(_ context.Context, _ string, err error) { heard = err },
	})
	defer stop()
	if _, err := directory.ReadGroups(context.Background(), client); err == nil {
		t.Fatal("no failure")
	}
	if heard == nil || !strings.Contains(heard.Error(), "group g1") || strings.Contains(heard.Error(), "@") {
		t.Fatal(heard)
	}
}

// The customer id is compared exactly, and the message says so.
func TestTheCustomerIDIsComparedExactly(t *testing.T) {
	s, _ := start(t, directory.Limits{})
	o := s.Options()
	o.CustomerID = strings.ToLower(googletest.CustomerID)
	if o.CustomerID == googletest.CustomerID {
		t.Fatal("the fake's customer id has no upper case")
	}
	d, err := google.New(o)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Tenant(context.Background()); !errors.Is(err, directory.ErrUnavailable) || !strings.Contains(err.Error(), "case included") {
		t.Fatal(err)
	}
}

func TestAMissingConfiguredAccountIsNamed(t *testing.T) {
	s, _ := start(t, directory.Limits{})
	o := s.Options()
	o.Account = "gone@example.com"
	d, err := google.New(o)
	if err != nil {
		t.Fatal(err)
	}
	var e *directory.Error
	if _, err := d.Tenant(context.Background()); !errors.As(err, &e) || e.Status != 404 || e.Class != "the configured account was not found" {
		t.Fatal(err)
	}
}

// told serves the driver as the port and gives what the host hears of a failed list of accounts.
func told(t *testing.T, d directory.Directory) error {
	t.Helper()
	var heard error
	client, stop := conformance.InProcess(d, directory.HandlerOptions{
		OnError: func(_ context.Context, _ string, err error) { heard = err },
	})
	defer stop()
	if _, err := directory.ReadAccounts(context.Background(), client); err == nil {
		t.Fatal("no failure")
	}
	return heard
}

// What the host is told of a directory that is not reachable and of a token that cannot be had, through the port.
func TestTheCauseReachesTheHost(t *testing.T) {
	s, _ := start(t, directory.Limits{})
	o := s.Options()
	o.BaseURL = "http://127.0.0.1:1"
	o.Limits = directory.Limits{Attempts: 1}
	unreachable, err := google.New(o)
	if err != nil {
		t.Fatal(err)
	}
	signIn := open(t, s, func(context.Context) (string, error) {
		return "", errors.New("AADSTS700016: application was not found for bob@example.com")
	}, 1)
	for want, d := range map[string]directory.Directory{"connection refused": unreachable, "AADSTS700016": signIn} {
		got := told(t, d)
		if got == nil || !strings.Contains(got.Error(), want) || strings.Contains(got.Error(), "bob@") || strings.Contains(got.Error(), "127.0.0.1") {
			t.Errorf("%s: %v", want, got)
		}
	}
}
