// Package google is the Google Workspace driver of the directory contract, over the Admin SDK Directory API (REST, v1). It only
// reads. The host passes the credential in, as one of two: [RefreshToken] (an administrator's consent to an OAuth client) or
// [ServiceAccountKey] (a key with domain-wide delegation, acting as an administrator). Both give a [directory.TokenSource], which
// is all the driver sees. Nothing is taken from the environment.
//
// Nested groups are not followed.
package google

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"atoom.id/directory"
	"atoom.id/directory/internal/restapi"
)

// The scopes a token must carry. They are read-only.
const (
	ScopeUsers   = "https://www.googleapis.com/auth/admin.directory.user.readonly"
	ScopeGroups  = "https://www.googleapis.com/auth/admin.directory.group.readonly"
	ScopeMembers = "https://www.googleapis.com/auth/admin.directory.group.member.readonly"
)

// ScopeDomains is needed by [Options.Domains] alone, to list the domains. It is not one of [Scopes]: with domain-wide delegation
// one scope that was not granted refuses the whole token request.
const ScopeDomains = "https://www.googleapis.com/auth/admin.directory.domain.readonly"

// Scopes returns the scopes the calls of [directory.Directory] need.
func Scopes() []string { return []string{ScopeUsers, ScopeGroups, ScopeMembers} }

const (
	defaultBaseURL = "https://admin.googleapis.com/admin/directory/v1"
	// myCustomer is the API's name for the tenant of the account the token acts as.
	myCustomer = "my_customer"

	// The largest pages the API gives.
	userPage   = "500"
	groupPage  = "200"
	memberPage = "200"
)

// Options configures the driver.
type Options struct {
	// Tokens gives the access token. Required.
	Tokens directory.TokenSource
	// CustomerID is the Workspace's customer id. Empty is "my_customer", the tenant of the account the token acts as, which is right
	// for both credentials of this package.
	CustomerID string
	// Account is the id or address of a person of the Workspace, normally the administrator the token acts as: Tenant reads the
	// customer id from that record. Empty: from the first person of the listing.
	Account string
	// Domains makes Tenant name the verified domains, which needs [ScopeDomains].
	Domains bool
	// HTTPClient sends the requests (optional).
	HTTPClient *http.Client
	// BaseURL replaces the API's root (optional; for tests).
	BaseURL string
	Limits  directory.Limits
}

// Directory reads one Google Workspace.
type Directory struct {
	api      *restapi.Client
	customer string
	account  string
	domains  bool
}

var _ directory.Directory = (*Directory)(nil)

// New returns the driver. It sends nothing.
func New(o Options) (*Directory, error) {
	if o.BaseURL == "" {
		o.BaseURL = defaultBaseURL
	}
	if o.CustomerID == "" {
		o.CustomerID = myCustomer
	}
	api, err := restapi.New(restapi.Config{
		Tokens: o.Tokens, BaseURL: o.BaseURL, HTTPClient: o.HTTPClient, Limits: o.Limits,
		ProviderError: providerError, Throttled: throttled, Absent: absent,
	})
	if err != nil {
		return nil, err
	}
	return &Directory{api: api, customer: o.CustomerID, account: o.Account, domains: o.Domains}, nil
}

type user struct {
	ID           string `json:"id"`
	CustomerID   string `json:"customerId"`
	PrimaryEmail string `json:"primaryEmail"`
	Name         struct {
		GivenName  string `json:"givenName"`
		FamilyName string `json:"familyName"`
		FullName   string `json:"fullName"`
	} `json:"name"`
	Suspended          bool     `json:"suspended"`
	Archived           bool     `json:"archived"`
	Aliases            []string `json:"aliases"`
	NonEditableAliases []string `json:"nonEditableAliases"`
	Emails             []struct {
		Address string `json:"address"`
	} `json:"emails"`
}

type group struct {
	ID    string `json:"id"`
	Email string `json:"email"`
	Name  string `json:"name"`
}

type member struct {
	ID    string `json:"id"`
	Email string `json:"email"`
	Type  string `json:"type"`
}

// page is one answer of a listing; kind says which.
type page struct {
	Kind          string   `json:"kind"`
	Users         []user   `json:"users"`
	Groups        []group  `json:"groups"`
	Members       []member `json:"members"`
	NextPageToken string   `json:"nextPageToken"`
}

// list reads every page of a listing.
func (d *Directory) list(ctx context.Context, op, kind string, query url.Values, add func(page) error, path ...string) error {
	return restapi.Pages(op, func(token string) (string, error) {
		if token != "" {
			query.Set("pageToken", token)
		}
		var p page
		if err := d.api.Get(ctx, op, d.api.URL(query, path...), &p); err != nil {
			// Only the first page can say that what is listed is not there; a later 404 is a broken listing.
			if token != "" && restapi.NotFound(err) {
				return "", restapi.Refused(op, "a later page was not found", err)
			}
			return "", err
		}
		if p.Kind != kind {
			return "", restapi.Broken(op, "the answer is not the expected listing")
		}
		return p.NextPageToken, add(p)
	})
}

// People implements directory.Directory.
func (d *Directory) People(ctx context.Context) ([]directory.Person, error) {
	const op = "list the people"
	var out []directory.Person
	query := url.Values{"customer": {d.customer}, "maxResults": {userPage}, "projection": {"basic"}, "orderBy": {"email"}}
	err := d.list(ctx, op, "admin#directory#users", query, func(p page) error {
		for _, u := range p.Users {
			person, err := person(op, u)
			if err != nil {
				return err
			}
			out = append(out, person)
		}
		return nil
	}, "users")
	if err != nil {
		return nil, err
	}
	// A Workspace has its administrator at least: no person at all is a broken answer, and would take everybody's access away.
	if len(out) == 0 {
		return nil, restapi.Broken(op, "the listing holds nobody")
	}
	return out, nil
}

// Person implements directory.Directory. An address finds a person by the primary address or an alias.
func (d *Directory) Person(ctx context.Context, key string) (directory.Person, error) {
	const op = "read a person"
	key, err := normalize(op, key)
	if err != nil {
		return directory.Person{}, err
	}
	var u user
	err = d.api.Get(ctx, op, d.api.URL(url.Values{"projection": {"basic"}}, "users", key), &u)
	switch {
	case restapi.NotFound(err), isNotAUser(err):
		return directory.Person{}, directory.ErrNoSuchPerson
	case err != nil:
		return directory.Person{}, err
	}
	return person(op, u)
}

// Groups implements directory.Directory.
func (d *Directory) Groups(ctx context.Context) ([]directory.Group, error) {
	const op = "list the groups"
	var out []directory.Group
	query := url.Values{"customer": {d.customer}, "maxResults": {groupPage}, "orderBy": {"email"}}
	err := d.list(ctx, op, "admin#directory#groups", query, func(p page) error {
		for _, g := range p.Groups {
			group, err := asGroup(op, g)
			if err != nil {
				return err
			}
			out = append(out, group)
		}
		return nil
	}, "groups")
	if err != nil {
		return nil, err
	}
	return out, nil
}

// Group implements directory.Directory.
func (d *Directory) Group(ctx context.Context, key string) (directory.Group, error) {
	const op = "read a group"
	key, err := normalize(op, key)
	if err != nil {
		return directory.Group{}, err
	}
	var g group
	err = d.api.Get(ctx, op, d.api.URL(nil, "groups", key), &g)
	switch {
	case restapi.NotFound(err):
		return directory.Group{}, directory.ErrNoSuchGroup
	case err != nil:
		return directory.Group{}, err
	}
	return asGroup(op, g)
}

// Members implements directory.Directory. Direct members only; a nested group is a member of kind group and is not followed.
func (d *Directory) Members(ctx context.Context, key string) ([]directory.Member, error) {
	const op = "list the members of a group"
	key, err := normalize(op, key)
	if err != nil {
		return nil, err
	}
	out := []directory.Member{}
	unknown := false
	query := url.Values{"maxResults": {memberPage}, "includeDerivedMembership": {"false"}}
	err = d.list(ctx, op, "admin#directory#members", query, func(p page) error {
		for _, m := range p.Members {
			if m.ID == "" && m.Email == "" {
				return restapi.Broken(op, "a member has neither an id nor an address")
			}
			k, known := kind(m.Type)
			// A member of no type or of a type this driver does not know may be a person: the list would be short.
			if !known {
				unknown = true
				return restapi.Broken(op, "a member without a type or of an unknown one")
			}
			out = append(out, directory.Member{Kind: k, ID: m.ID, Email: strings.ToLower(m.Email)})
		}
		return nil
	}, "groups", key, "members")
	switch {
	case restapi.NotFound(err):
		return nil, directory.ErrNoSuchGroup
	case err != nil:
		if unknown {
			d.name(ctx, key, err)
		}
		return nil, err
	}
	return out, nil
}

// name puts the id of the group that key means into a failure, so that an operator can find it. An address is never put there:
// for one the group is read once more, and a group that cannot be read stays unnamed.
func (d *Directory) name(ctx context.Context, key string, failure error) {
	var e *directory.Error
	if !errors.As(failure, &e) {
		return
	}
	if !strings.Contains(key, "@") {
		e.Group = key
	} else if g, err := d.Group(ctx, key); err == nil {
		e.Group = g.ID
	}
}

// normalize checks a key and lower-cases an address. Ids are left as they are.
func normalize(op, key string) (string, error) {
	key = strings.TrimSpace(key)
	if key == "" || key == "." || key == ".." {
		return "", restapi.Fail(op, "not a key", directory.ErrInvalid)
	}
	if strings.Contains(key, "@") {
		key = strings.ToLower(key)
	}
	return key, nil
}

// kind reads the four member types of the API. EXTERNAL is an address from outside the Workspace; anything else is not known.
func kind(t string) (directory.MemberKind, bool) {
	switch strings.ToUpper(t) {
	case "USER":
		return directory.KindPerson, true
	case "GROUP":
		return directory.KindGroup, true
	case "CUSTOMER":
		return directory.KindEveryone, true
	case "EXTERNAL":
		return directory.KindOther, true
	}
	return "", false
}

func asGroup(op string, g group) (directory.Group, error) {
	if g.ID == "" || g.Email == "" {
		return directory.Group{}, restapi.Broken(op, "a group without an id or an address")
	}
	return directory.Group{ID: g.ID, Email: strings.ToLower(g.Email), Name: g.Name}, nil
}

func person(op string, u user) (directory.Person, error) {
	if u.ID == "" || u.PrimaryEmail == "" {
		return directory.Person{}, restapi.Broken(op, "a person without an id or an address")
	}
	out := directory.Person{
		ID: u.ID, Email: strings.ToLower(u.PrimaryEmail),
		GivenName: u.Name.GivenName, FamilyName: u.Name.FamilyName, DisplayName: u.Name.FullName,
		// An archived account cannot sign in either.
		Suspended: u.Suspended || u.Archived,
	}
	all := slices.Concat(u.Aliases, u.NonEditableAliases)
	for _, e := range u.Emails {
		all = append(all, e.Address)
	}
	for _, a := range all {
		a = strings.ToLower(strings.TrimSpace(a))
		if strings.Contains(a, "@") && a != out.Email {
			out.Aliases = append(out.Aliases, a)
		}
	}
	slices.Sort(out.Aliases)
	out.Aliases = slices.Compact(out.Aliases)
	return out, nil
}

// isNotAUser recognises the 400 users.get answers for an address that exists and is not a user (a group, a resource).
func isNotAUser(err error) bool {
	var e *directory.Error
	// The API's own answer: a token source may fail with the same words, and that says nothing about the key.
	return restapi.Answered(err) && errors.As(err, &e) && e.Status == http.StatusBadRequest &&
		strings.Contains(e.Message, "Type not supported: userKey")
}

// providerError reads the Admin SDK's error body: the reason of the first error, and the message.
func providerError(body []byte) (string, string) {
	var v struct {
		Error struct {
			Message string `json:"message"`
			Errors  []struct {
				Reason string `json:"reason"`
			} `json:"errors"`
		} `json:"error"`
	}
	if json.Unmarshal(body, &v) != nil {
		return "", ""
	}
	code := ""
	if len(v.Error.Errors) > 0 {
		code = v.Error.Errors[0].Reason
	}
	return code, v.Error.Message
}

// throttled: the Admin SDK says "rate limit" with a 403 too. A daily limit is not over before the next day, so it is not retried.
func throttled(status int, reason string) (bool, bool) {
	if status != http.StatusForbidden && status != http.StatusTooManyRequests {
		return false, false
	}
	switch reason {
	case "rateLimitExceeded", "userRateLimitExceeded", "quotaExceeded":
		return true, true
	case "dailyLimitExceeded":
		return true, false
	}
	return false, false
}

// absent: only the API's own reason makes a 404 an absence. A 404 without it came from something else on the way.
func absent(reason string) bool { return reason == "notFound" }
