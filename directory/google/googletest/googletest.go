// Package googletest is a simulated Google Workspace: the part of the Admin SDK Directory API that directory/google calls, served
// over HTTP from a fixture, so that a user of the driver can test without a real tenant. It is test support: only _test.go files
// import it. It shows what the driver does with an answer, not what Google answers.
package googletest

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"atoom.id/directory"
	"atoom.id/directory/directorytest"
	"atoom.id/directory/google"
)

// Token is the access token the server accepts.
const Token = "googletest-access-token" // #nosec G101 -- a fixture of a test server, not a credential

// Server is a simulated Admin SDK with one item a page. It is safe for concurrent use.
type Server struct {
	// URL is the root of the API, the driver's Options.BaseURL.
	URL string

	mu       sync.Mutex
	fixture  directorytest.Fixture
	fault    directorytest.Fault
	override http.HandlerFunc
	delay    time.Duration
	requests int
	flying   int
	most     int
	customer string
	domains  []Domain
}

// Domain is one domain of the simulated Workspace.
type Domain struct {
	Name     string
	Verified bool
}

// CustomerID is the customer id of a new server, which has the verified domain example.com and the unverified unverified.example.
const CustomerID = "C0example"

// SetTenant replaces the customer id and the domains.
func (s *Server) SetTenant(customerID string, domains ...Domain) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.customer, s.domains = customerID, domains
}

// New starts a server over the fixture and stops it when the test ends.
func New(t testing.TB, fixture directorytest.Fixture) *Server {
	t.Helper()
	s := &Server{fixture: fixture, customer: CustomerID, domains: []Domain{{"example.com", true}, {"unverified.example", false}}}
	server := httptest.NewServer(s)
	t.Cleanup(server.Close)
	s.URL = server.URL
	return s
}

// Tokens is a token source the server accepts.
func (s *Server) Tokens(context.Context) (string, error) { return Token, nil }

// Options are driver options that point at the server, with a short backoff.
func (s *Server) Options() google.Options {
	return google.Options{Tokens: s.Tokens, BaseURL: s.URL, Limits: directory.Limits{BaseDelay: time.Millisecond}}
}

// Replace swaps the fixture.
func (s *Server) Replace(fixture directorytest.Fixture) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.fixture = fixture
}

// Inject arms a fault; directorytest.NoFault clears it.
func (s *Server) Inject(f directorytest.Fault) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.fault = f
}

// Override answers every request with h instead of the simulation; nil restores it.
func (s *Server) Override(h http.HandlerFunc) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.override = h
}

// Delay makes every answer wait.
func (s *Server) Delay(d time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.delay = d
}

// Requests is the number of requests received, and the most that were in flight at once.
func (s *Server) Requests() (total, mostInFlight int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.requests, s.most
}

// Error writes a refusal in the API's form.
func Error(w http.ResponseWriter, status int, reason, message string) {
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{
		"code": status, "message": message, "errors": []map[string]string{{"reason": reason}},
	}})
}

// ServeHTTP implements http.Handler.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	s.requests++
	s.flying++
	s.most = max(s.most, s.flying)
	fault, override, delay, fx := s.fault, s.override, s.delay, s.fixture
	customer, domains := s.customer, s.domains
	if fault == directorytest.ThrottleOnce {
		s.fault = directorytest.NoFault
	}
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		s.flying--
		s.mu.Unlock()
	}()
	time.Sleep(delay)

	if r.Header.Get("Authorization") != "Bearer "+Token {
		Error(w, http.StatusUnauthorized, "authError", "Invalid Credentials")
		return
	}
	if r.Method != http.MethodGet {
		Error(w, http.StatusMethodNotAllowed, "", "a write")
		return
	}
	later := r.URL.Query().Get("pageToken") != ""
	switch {
	case fault == directorytest.ThrottleOnce, fault == directorytest.ThrottleAlways:
		// The Admin SDK's other way of saying it: a 403 with a rate-limit reason.
		w.Header().Set("Retry-After", "0")
		Error(w, http.StatusForbidden, "userRateLimitExceeded", "Quota exceeded")
	case fault == directorytest.ThrottleLong:
		w.Header().Set("Retry-After", "30")
		Error(w, http.StatusTooManyRequests, "rateLimitExceeded", "slow down")
	case fault == directorytest.Refuse:
		Error(w, http.StatusForbidden, "forbidden", "Not Authorized to access this resource/api")
	case fault == directorytest.Down:
		Error(w, http.StatusServiceUnavailable, "backendError", "try later")
	case fault == directorytest.FailLaterPage && later:
		Error(w, http.StatusNotFound, "notFound", "gone")
	case fault == directorytest.CutLaterPage && later:
		_, _ = w.Write([]byte(`{"kind": "admin#directory#us`))
	case override != nil:
		override(w, r)
	default:
		serve(w, r, fx, customer, domains)
	}
}

func serve(w http.ResponseWriter, r *http.Request, fx directorytest.Fixture, customer string, domains []Domain) {
	group := func(key string) (directory.Group, bool) {
		for _, g := range fx.Groups {
			if g.ID == key || (g.Email != "" && g.Email == key) {
				return g, true
			}
		}
		return directory.Group{}, false
	}
	// The path may carry the API's own root, as a client that only replaces the host sends it.
	path := strings.TrimPrefix(strings.TrimPrefix(r.URL.Path, "/"), "admin/directory/v1/")
	parts := strings.Split(path, "/")
	person := func(key string) (directory.Person, bool) {
		for _, p := range fx.People {
			if p.ID == key || p.Email == key || slices.Contains(p.Aliases, key) {
				return p, true
			}
		}
		return directory.Person{}, false
	}
	userKey := r.URL.Query().Get("userKey")
	switch {
	case len(parts) == 1 && parts[0] == "users":
		page(w, r, "users", mapped(fx.People, func(p directory.Person) any {
			out := userFields(p)
			out["customerId"] = customer
			return out
		}))
	case len(parts) == 2 && parts[0] == "users":
		if p, ok := person(parts[1]); ok {
			out := userFields(p)
			out["customerId"] = customer
			_ = json.NewEncoder(w).Encode(out)
			return
		}
		Error(w, http.StatusNotFound, "notFound", "Resource Not Found: userKey")
	case len(parts) == 3 && parts[0] == "customer" && parts[2] == "domains":
		list := []map[string]any{}
		for _, d := range domains {
			list = append(list, map[string]any{"domainName": d.Name, "verified": d.Verified})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"kind": "admin#directory#domains", "domains": list})
	case len(parts) == 1 && parts[0] == "groups" && userKey != "":
		p, known := person(userKey)
		of := []directory.Group{}
		for _, g := range fx.Groups {
			for _, m := range fx.Members[g.ID] {
				if m.ID == userKey || m.Email == userKey || (known && (m.ID == p.ID || m.Email == p.Email)) {
					of, known = append(of, g), true
					break
				}
			}
		}
		if !known {
			Error(w, http.StatusNotFound, "notFound", "Resource Not Found: userKey")
			return
		}
		page(w, r, "groups", mapped(of, groupOf))
	case len(parts) == 1 && parts[0] == "groups":
		page(w, r, "groups", mapped(fx.Groups, groupOf))
	case len(parts) == 2 && parts[0] == "groups":
		if g, ok := group(parts[1]); ok {
			_ = json.NewEncoder(w).Encode(groupOf(g))
			return
		}
		Error(w, http.StatusNotFound, "notFound", "Resource Not Found: groupKey")
	case len(parts) == 3 && parts[0] == "groups" && parts[2] == "members":
		g, ok := group(parts[1])
		if !ok {
			Error(w, http.StatusNotFound, "notFound", "Resource Not Found: groupKey")
			return
		}
		page(w, r, "members", mapped(fx.Members[g.ID], memberOf))
	default:
		Error(w, http.StatusNotFound, "notFound", "no such path")
	}
}

func page(w http.ResponseWriter, r *http.Request, what string, items []any) {
	at, _ := strconv.Atoi(r.URL.Query().Get("pageToken"))
	out := map[string]any{"kind": "admin#directory#" + what}
	if at >= 0 && at < len(items) {
		out[what] = items[at : at+1]
	}
	if at+1 < len(items) {
		out["nextPageToken"] = strconv.Itoa(at + 1)
	}
	_ = json.NewEncoder(w).Encode(out)
}

func mapped[T any](in []T, f func(T) any) []any {
	out := make([]any, len(in))
	for i, v := range in {
		out[i] = f(v)
	}
	return out
}

func userFields(p directory.Person) map[string]any {
	return map[string]any{
		"id": p.ID, "primaryEmail": p.Email, "suspended": p.Suspended, "aliases": p.Aliases,
		"emails": []map[string]string{{"address": p.Email}},
		"name":   map[string]string{"givenName": p.GivenName, "familyName": p.FamilyName, "fullName": p.DisplayName},
	}
}

func groupOf(g directory.Group) any {
	return map[string]string{"id": g.ID, "email": g.Email, "name": g.Name}
}

func memberOf(m directory.Member) any {
	kind := map[directory.MemberKind]string{
		directory.KindPerson: "USER", directory.KindGroup: "GROUP", directory.KindEveryone: "CUSTOMER", directory.KindOther: "EXTERNAL",
	}[m.Kind]
	return map[string]string{"id": m.ID, "email": m.Email, "type": kind}
}
