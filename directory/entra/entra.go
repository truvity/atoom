// Package entra is the Microsoft Entra driver of the directory contract, over Microsoft Graph v1.0. It only reads. Its credential
// is a [directory.TokenSource] for Graph that the host passes in (for example from a workload identity). Nothing is taken from the
// environment.
//
// Nested groups are not followed.
package entra

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"atoom.id/directory"
	"atoom.id/directory/internal/restapi"
)

const (
	defaultBaseURL = "https://graph.microsoft.com/v1.0"
	// Scope is the scope a client-credentials token asks Graph for.
	Scope = "https://graph.microsoft.com/.default"

	// pageSize is the largest page Graph gives for users and groups.
	pageSize = "999"

	// userFields and groupFields are named: accountEnabled is returned only when selected.
	userFields  = "id,accountEnabled,mail,userPrincipalName,givenName,surname,displayName,userType,proxyAddresses"
	groupFields = "id,mail,displayName,visibility"

	hiddenMembership = "HiddenMembership"
)

// Options configures the driver.
type Options struct {
	// Tokens gives the Graph access token. Required.
	Tokens directory.TokenSource
	// ReadsHiddenMembers says that the application has Member.Read.Hidden. Without it the members of a group of hidden membership
	// are not allowed: the driver cannot know that an answer about such a group is complete.
	ReadsHiddenMembers bool
	// HTTPClient sends the requests (optional).
	HTTPClient *http.Client
	// BaseURL replaces the API's root (optional): a national cloud's Graph, with its version, or a test server.
	BaseURL string
	Limits  directory.Limits
}

// Directory reads one Entra tenant.
type Directory struct {
	api    *restapi.Client
	hidden bool
}

var _ directory.Directory = (*Directory)(nil)

// New returns the driver. It sends nothing.
func New(o Options) (*Directory, error) {
	if o.BaseURL == "" {
		o.BaseURL = defaultBaseURL
	}
	api, err := restapi.New(restapi.Config{
		Tokens: o.Tokens, BaseURL: o.BaseURL, HTTPClient: o.HTTPClient, Limits: o.Limits, ProviderError: providerError,
		Absent: absent,
	})
	if err != nil {
		return nil, err
	}
	return &Directory{api: api, hidden: o.ReadsHiddenMembers}, nil
}

type user struct {
	ID                string   `json:"id"`
	AccountEnabled    *bool    `json:"accountEnabled"`
	Mail              string   `json:"mail"`
	UserPrincipalName string   `json:"userPrincipalName"`
	GivenName         string   `json:"givenName"`
	Surname           string   `json:"surname"`
	DisplayName       string   `json:"displayName"`
	UserType          string   `json:"userType"`
	ProxyAddresses    []string `json:"proxyAddresses"`
}

type group struct {
	ID          string `json:"id"`
	Mail        string `json:"mail"`
	DisplayName string `json:"displayName"`
	Visibility  string `json:"visibility"`
}

type object struct {
	Type              string `json:"@odata.type"`
	ID                string `json:"id"`
	Mail              string `json:"mail"`
	UserPrincipalName string `json:"userPrincipalName"`
}

// list reads every page of a collection.
func list[T any](ctx context.Context, d *Directory, op string, first *url.URL, add func(T) error) error {
	return restapi.Pages(op, func(link string) (string, error) {
		u := first
		if link != "" {
			var err error
			if u, err = d.api.Link(op, link); err != nil {
				return "", err
			}
		}
		var p struct {
			Value *[]T   `json:"value"`
			Next  string `json:"@odata.nextLink"`
		}
		if err := d.api.Get(ctx, op, u, &p); err != nil {
			// Only the first page can say that what is listed is not there; a later 404 is a broken listing.
			if link != "" && restapi.NotFound(err) {
				return "", restapi.Refused(op, "a later page was not found", err)
			}
			return "", err
		}
		if p.Value == nil {
			return "", restapi.Broken(op, "the answer is not a collection")
		}
		for _, v := range *p.Value {
			if err := add(v); err != nil {
				return "", err
			}
		}
		return p.Next, nil
	})
}

// People implements directory.Directory.
func (d *Directory) People(ctx context.Context) ([]directory.Person, error) {
	const op = "list the people"
	var out []directory.Person
	first := d.api.URL(url.Values{"$select": {userFields}, "$top": {pageSize}}, "users")
	err := list(ctx, d, op, first, func(u user) error {
		p, err := person(op, u)
		out = append(out, p)
		return err
	})
	if err != nil {
		return nil, err
	}
	// A tenant has its administrator at least: no person at all is a broken answer, and would take everybody's access away.
	if len(out) == 0 {
		return nil, restapi.Broken(op, "the listing holds nobody")
	}
	return out, nil
}

// Person implements directory.Directory. An address finds a person by the userPrincipalName, and failing that by the mail address
// or a proxy address. An address that several people hold is an error.
func (d *Directory) Person(ctx context.Context, key string) (directory.Person, error) {
	const op = "read a person"
	key, err := normalize(op, key)
	if err != nil {
		return directory.Person{}, err
	}
	var u user
	err = d.api.Get(ctx, op, d.api.URL(url.Values{"$select": {userFields}}, "users", key), &u)
	switch {
	case err == nil:
		return person(op, u)
	case !restapi.NotFound(err):
		return directory.Person{}, err
	case !strings.Contains(key, "@"):
		return directory.Person{}, directory.ErrNoSuchPerson
	}
	filter := "mail eq " + quote(key) + " or proxyAddresses/any(p:p eq " + quote("smtp:"+key) + ")"
	first := d.api.URL(url.Values{"$select": {userFields}, "$filter": {filter}}, "users")
	var found []user
	if err := list(ctx, d, op, first, func(u user) error { found = append(found, u); return nil }); err != nil {
		return directory.Person{}, err
	}
	switch len(found) {
	case 0:
		return directory.Person{}, directory.ErrNoSuchPerson
	case 1:
		return person(op, found[0])
	}
	return directory.Person{}, restapi.Fail(op, "several people hold the address", nil)
}

// Groups implements directory.Directory.
func (d *Directory) Groups(ctx context.Context) ([]directory.Group, error) {
	const op = "list the groups"
	var out []directory.Group
	first := d.api.URL(url.Values{"$select": {groupFields}, "$top": {pageSize}}, "groups")
	err := list(ctx, d, op, first, func(g group) error {
		v, err := asGroup(op, g)
		out = append(out, v)
		return err
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// Group implements directory.Directory. An address finds a group by its mail address; a group without one is found by id.
func (d *Directory) Group(ctx context.Context, key string) (directory.Group, error) {
	const op = "read a group"
	g, err := d.group(ctx, op, key)
	if err != nil {
		return directory.Group{}, err
	}
	return asGroup(op, g)
}

func (d *Directory) group(ctx context.Context, op, key string) (group, error) {
	key, err := normalize(op, key)
	if err != nil {
		return group{}, err
	}
	if !strings.Contains(key, "@") {
		var g group
		err := d.api.Get(ctx, op, d.api.URL(url.Values{"$select": {groupFields}}, "groups", key), &g)
		if restapi.NotFound(err) {
			return group{}, directory.ErrNoSuchGroup
		}
		return g, err
	}
	first := d.api.URL(url.Values{"$select": {groupFields}, "$filter": {"mail eq " + quote(key)}}, "groups")
	var found []group
	if err := list(ctx, d, op, first, func(g group) error { found = append(found, g); return nil }); err != nil {
		return group{}, err
	}
	switch len(found) {
	case 0:
		return group{}, directory.ErrNoSuchGroup
	case 1:
		return found[0], nil
	}
	return group{}, restapi.Fail(op, "several groups hold the address", nil)
}

// Members implements directory.Directory. Direct members only; a nested group is a member of kind group and is not followed.
//
// Graph v1.0 does not list service principals as members (a known issue of Microsoft's); they are not people.
func (d *Directory) Members(ctx context.Context, key string) ([]directory.Member, error) {
	const op = "list the members of a group"
	g, err := d.group(ctx, op, key)
	if err != nil {
		return nil, err
	}
	if g.ID == "" {
		return nil, restapi.Broken(op, "a group without an id")
	}
	if g.Visibility == hiddenMembership && !d.hidden {
		return nil, restapi.Fail(op, "the group's membership is hidden and the driver is not said to read hidden members",
			directory.ErrNotAllowed)
	}
	out := []directory.Member{}
	// No query option: Graph supports them on this collection only as advanced queries, over an index that may be behind.
	err = list(ctx, d, op, d.api.URL(nil, "groups", g.ID, "members"), func(o object) error {
		m := directory.Member{ID: o.ID, Email: strings.ToLower(o.Mail)}
		switch o.Type {
		case "#microsoft.graph.user":
			m.Kind = directory.KindPerson
			// Without the permission to read users Graph gives the id alone.
			if o.UserPrincipalName == "" {
				return restapi.Fail(op, "a member person cannot be read: is User.Read.All granted?", directory.ErrNotAllowed)
			}
			m.Email = address(o.UserPrincipalName, o.Mail)
		case "#microsoft.graph.group":
			m.Kind = directory.KindGroup
		case "":
			return restapi.Broken(op, "a member without a type")
		default:
			m.Kind = directory.KindOther
		}
		if m.ID == "" {
			return restapi.Broken(op, "a member without an id")
		}
		out = append(out, m)
		return nil
	})
	switch {
	case restapi.NotFound(err):
		return nil, directory.ErrNoSuchGroup
	case err != nil:
		return nil, restapi.Derived(op, err)
	}
	return out, nil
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

// quote writes an OData string literal.
func quote(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }

func asGroup(op string, g group) (directory.Group, error) {
	if g.ID == "" {
		return directory.Group{}, restapi.Broken(op, "a group without an id")
	}
	return directory.Group{ID: g.ID, Email: strings.ToLower(g.Mail), Name: g.DisplayName}, nil
}

func person(op string, u user) (directory.Person, error) {
	if u.ID == "" || u.UserPrincipalName == "" {
		return directory.Person{}, restapi.Broken(op, "a person without an id or a userPrincipalName")
	}
	// A missing accountEnabled is not "enabled".
	if u.AccountEnabled == nil {
		return directory.Person{}, restapi.Fail(op, "accountEnabled was not returned: is User.Read.All granted?", directory.ErrNotAllowed)
	}
	upn := strings.ToLower(u.UserPrincipalName)
	out := directory.Person{
		ID: u.ID, Email: address(u.UserPrincipalName, u.Mail),
		GivenName: u.GivenName, FamilyName: u.Surname, DisplayName: u.DisplayName,
		Suspended: !*u.AccountEnabled,
		Guest:     strings.EqualFold(u.UserType, "Guest"),
	}
	all := []string{}
	if !strings.Contains(upn, "#") {
		all = append(all, upn)
	}
	if u.Mail != "" {
		all = append(all, strings.ToLower(u.Mail))
	}
	for _, p := range u.ProxyAddresses {
		if scheme, address, ok := strings.Cut(p, ":"); ok && strings.EqualFold(scheme, "smtp") {
			all = append(all, strings.ToLower(address))
		}
	}
	for _, a := range all {
		if strings.Contains(a, "@") && a != out.Email {
			out.Aliases = append(out.Aliases, a)
		}
	}
	slices.Sort(out.Aliases)
	out.Aliases = slices.Compact(out.Aliases)
	return out, nil
}

// address is a person's address: the sign-in name (userPrincipalName), other addresses being aliases. A guest's sign-in name
// ("name_domain#EXT#@tenant") is nobody's address, so a guest's is the mail address.
func address(upn, mail string) string {
	if strings.Contains(upn, "#") && mail != "" {
		return strings.ToLower(mail)
	}
	return strings.ToLower(upn)
}

// absent: only Graph's own code makes a 404 an absence. A 404 without it came from something else on the way.
func absent(code string) bool { return code == "Request_ResourceNotFound" }

// providerError reads Graph's error body.
func providerError(body []byte) (string, string) {
	var v struct {
		Error struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if json.Unmarshal(body, &v) != nil {
		return "", ""
	}
	return v.Error.Code, v.Error.Message
}
