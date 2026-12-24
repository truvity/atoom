// Package entratest is a simulated Entra tenant: the part of Microsoft Graph v1.0 that directory/entra calls, served over HTTP from
// a fixture, so that a user of the driver can test without a real tenant. It is test support: only _test.go files import it. It
// shows what the driver does with an answer, not what Graph answers.
package entratest

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"atoom.id/directory"
	"atoom.id/directory/directorytest"
	"atoom.id/directory/entra"
)

// Token is the access token the server accepts.
const Token = "entratest-access-token" // #nosec G101 -- a fixture of a test server, not a credential

// TenantID is the tenant id of the server; its one verified domain is example.com.
const TenantID = "00000000-0000-0000-0000-0000000000e1"

// Server is a simulated Graph with one item a page. It is safe for concurrent use.
//
// A person's Email is both mail and userPrincipalName. A person is found by the object id or the userPrincipalName, and by a filter
// on mail or a proxy address, as in Graph.
type Server struct {
	// URL is the root of the API with its version, the driver's Options.BaseURL.
	URL string

	mu       sync.Mutex
	root     string
	fixture  directorytest.Fixture
	fault    directorytest.Fault
	hidden   map[string]bool
	override http.HandlerFunc
}

// New starts a server over the fixture and stops it when the test ends.
func New(t testing.TB, fixture directorytest.Fixture) *Server {
	t.Helper()
	s := &Server{fixture: fixture, hidden: map[string]bool{}}
	server := httptest.NewServer(s)
	t.Cleanup(server.Close)
	s.root = server.URL
	s.URL = server.URL + "/v1.0"
	return s
}

// Tokens is a token source the server accepts.
func (s *Server) Tokens(context.Context) (string, error) { return Token, nil }

// Options are driver options that point at the server, with a short backoff.
func (s *Server) Options() entra.Options {
	return entra.Options{Tokens: s.Tokens, BaseURL: s.URL, Limits: directory.Limits{BaseDelay: time.Millisecond}}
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

// Hide gives a group a hidden membership.
func (s *Server) Hide(groupID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.hidden[groupID] = true
}

// Override answers every request with h instead of the simulation; nil restores it.
func (s *Server) Override(h http.HandlerFunc) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.override = h
}

// Error writes a refusal in Graph's form.
func Error(w http.ResponseWriter, status int, code, message string) {
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]string{"code": code, "message": message}})
}

// ServeHTTP implements http.Handler.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	fault, override := s.fault, s.override
	if fault == directorytest.ThrottleOnce {
		s.fault = directorytest.NoFault
	}
	s.mu.Unlock()

	if r.Header.Get("Authorization") != "Bearer "+Token {
		Error(w, http.StatusUnauthorized, "InvalidAuthenticationToken", "no")
		return
	}
	if r.Method != http.MethodGet {
		Error(w, http.StatusMethodNotAllowed, "", "a write")
		return
	}
	later := r.URL.Query().Get("$skiptoken") != ""
	switch {
	case fault == directorytest.ThrottleOnce, fault == directorytest.ThrottleAlways:
		w.Header().Set("Retry-After", "0")
		Error(w, http.StatusTooManyRequests, "TooManyRequests", "slow down")
	case fault == directorytest.ThrottleLong:
		w.Header().Set("Retry-After", "30")
		Error(w, http.StatusTooManyRequests, "TooManyRequests", "slow down")
	case fault == directorytest.Refuse:
		Error(w, http.StatusForbidden, "Authorization_RequestDenied", "Insufficient privileges")
	case fault == directorytest.Down:
		Error(w, http.StatusServiceUnavailable, "serviceNotAvailable", "try later")
	case fault == directorytest.FailLaterPage && later:
		Error(w, http.StatusNotFound, "Request_ResourceNotFound", "gone")
	case fault == directorytest.CutLaterPage && later:
		_, _ = w.Write([]byte(`{"value": [{"id": "`))
	case override != nil:
		override(w, r)
	default:
		s.serve(w, r)
	}
}

func (s *Server) serve(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	fx := s.fixture
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/v1.0/"), "/")
	filter := r.URL.Query().Get("$filter")
	selected := r.URL.Query().Get("$select")
	switch {
	case len(parts) == 1 && parts[0] == "users":
		var items []any
		for _, p := range fx.People {
			if filter == "" || matches(filter, p) {
				items = append(items, userOf(p, selected))
			}
		}
		s.page(w, r, items)
	case len(parts) == 2 && parts[0] == "users":
		for _, p := range fx.People {
			if p.ID == parts[1] || p.Email == parts[1] {
				_ = json.NewEncoder(w).Encode(userOf(p, selected))
				return
			}
		}
		Error(w, http.StatusNotFound, "Request_ResourceNotFound", "no user")
	case len(parts) == 1 && parts[0] == "organization":
		_ = json.NewEncoder(w).Encode(map[string]any{"value": []any{map[string]any{
			"id": TenantID, "verifiedDomains": []any{map[string]string{"name": "example.com"}},
		}}})
	case len(parts) == 3 && parts[0] == "users" && parts[2] == "memberOf":
		for _, p := range fx.People {
			if p.ID != parts[1] {
				continue
			}
			var items []any
			for _, g := range fx.Groups {
				for _, m := range fx.Members[g.ID] {
					if m.ID == p.ID {
						items = append(items, map[string]string{"@odata.type": "#microsoft.graph.group", "id": g.ID, "mail": g.Email, "displayName": g.Name})
						break
					}
				}
			}
			s.page(w, r, items)
			return
		}
		Error(w, http.StatusNotFound, "Request_ResourceNotFound", "no user")
	case len(parts) == 1 && parts[0] == "groups":
		var items []any
		for _, g := range fx.Groups {
			if filter == "" || filter == "mail eq '"+g.Email+"'" {
				items = append(items, s.groupOf(g))
			}
		}
		s.page(w, r, items)
	case len(parts) == 2 && parts[0] == "groups", len(parts) == 3 && parts[0] == "groups" && parts[2] == "members":
		for _, g := range fx.Groups {
			if g.ID != parts[1] {
				continue
			}
			if len(parts) == 2 {
				_ = json.NewEncoder(w).Encode(s.groupOf(g))
				return
			}
			var items []any
			for _, m := range fx.Members[g.ID] {
				items = append(items, memberOf(m))
			}
			s.page(w, r, items)
			return
		}
		Error(w, http.StatusNotFound, "Request_ResourceNotFound", "no group")
	default:
		Error(w, http.StatusNotFound, "Request_ResourceNotFound", "no such path")
	}
}

func matches(filter string, p directory.Person) bool {
	for _, a := range append([]string{p.Email}, p.Aliases...) {
		if strings.Contains(filter, "'smtp:"+a+"'") {
			return true
		}
	}
	return false
}

func (s *Server) page(w http.ResponseWriter, r *http.Request, items []any) {
	at, _ := strconv.Atoi(r.URL.Query().Get("$skiptoken"))
	out := map[string]any{"value": []any{}}
	if at >= 0 && at < len(items) {
		out["value"] = items[at : at+1]
	}
	if at+1 < len(items) {
		q := r.URL.Query()
		q.Set("$skiptoken", strconv.Itoa(at+1))
		out["@odata.nextLink"] = s.root + r.URL.EscapedPath() + "?" + q.Encode()
	}
	_ = json.NewEncoder(w).Encode(out)
}

func userOf(p directory.Person, selected string) any {
	kind := "Member"
	if p.Guest {
		kind = "Guest"
	}
	u := map[string]any{
		"id": p.ID, "userPrincipalName": p.Email, "mail": p.Email, "givenName": p.GivenName, "surname": p.FamilyName,
		"displayName": p.DisplayName, "userType": kind,
	}
	proxies := []string{"SMTP:" + p.Email, "X500:/o=x"}
	for _, a := range p.Aliases {
		proxies = append(proxies, "smtp:"+a)
	}
	u["proxyAddresses"] = proxies
	// As in Graph: accountEnabled only when it is selected.
	if strings.Contains(selected, "accountEnabled") {
		u["accountEnabled"] = !p.Suspended
	}
	return u
}

func (s *Server) groupOf(g directory.Group) any {
	v := map[string]string{"id": g.ID, "mail": g.Email, "displayName": g.Name, "visibility": "Private"}
	if s.hidden[g.ID] {
		v["visibility"] = "HiddenMembership"
	}
	return v
}

func memberOf(m directory.Member) any {
	switch m.Kind {
	case directory.KindPerson:
		return map[string]string{"@odata.type": "#microsoft.graph.user", "id": m.ID, "mail": m.Email, "userPrincipalName": m.Email}
	case directory.KindGroup:
		return map[string]string{"@odata.type": "#microsoft.graph.group", "id": m.ID, "mail": m.Email}
	}
	return map[string]string{"@odata.type": "#microsoft.graph.orgContact", "id": m.ID, "mail": m.Email}
}
