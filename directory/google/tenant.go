package google

import (
	"context"
	"net/url"
	"strings"

	"atoom.id/directory"
	"atoom.id/directory/internal/restapi"
)

// What this file holds is the Google driver's alone: it is not part of [directory.Directory].

// Tenant is the Workspace a credential reaches.
type Tenant struct {
	// ID is the customer id.
	ID string
	// Domains are the verified domains, lower-cased, in the API's order. A domain that is not verified is left out: anyone may
	// claim one.
	Domains []string
}

// Tenant reads the customer id and the verified domains. account is the id or address of a person of the Workspace, normally the
// administrator the token acts as: the customer id is read from that person's own record, because reading the customer itself
// needs one more scope. Listing the domains needs [ScopeDomains]. An account the directory does not have is
// [directory.ErrNoSuchPerson].
func (d *Directory) Tenant(ctx context.Context, account string) (Tenant, error) {
	const op = "read the tenant"
	account, err := normalize(op, account)
	if err != nil {
		return Tenant{}, err
	}
	var u struct {
		CustomerID string `json:"customerId"`
	}
	err = d.api.Get(ctx, op, d.api.URL(nil, "users", account), &u)
	switch {
	case restapi.NotFound(err):
		return Tenant{}, directory.ErrNoSuchPerson
	case err != nil:
		return Tenant{}, err
	case u.CustomerID == "":
		return Tenant{}, restapi.Broken(op, "a person without a customer id")
	}
	var list struct {
		Kind    string `json:"kind"`
		Domains []struct {
			Name     string `json:"domainName"`
			Verified bool   `json:"verified"`
		} `json:"domains"`
	}
	if err := d.api.Get(ctx, op, d.api.URL(nil, "customer", d.customer, "domains"), &list); err != nil {
		if restapi.NotFound(err) {
			return Tenant{}, restapi.Broken(op, "the customer's domains were not found")
		}
		return Tenant{}, err
	}
	if list.Kind != "admin#directory#domains" {
		return Tenant{}, restapi.Broken(op, "the answer is not the expected listing")
	}
	out := Tenant{ID: u.CustomerID, Domains: []string{}}
	for _, domain := range list.Domains {
		if !domain.Verified {
			continue
		}
		if domain.Name == "" {
			return Tenant{}, restapi.Broken(op, "a domain without a name")
		}
		out.Domains = append(out.Domains, strings.ToLower(domain.Name))
	}
	return out, nil
}

// GroupsOf returns the groups one person is a direct member of, by id or address. A group that reaches the person only through
// another group is not among them. A key the directory does not have is [directory.ErrNoSuchPerson].
func (d *Directory) GroupsOf(ctx context.Context, key string) ([]directory.Group, error) {
	const op = "list the groups of a person"
	key, err := normalize(op, key)
	if err != nil {
		return nil, err
	}
	out := []directory.Group{}
	query := url.Values{"userKey": {key}, "maxResults": {groupPage}}
	err = d.list(ctx, op, "admin#directory#groups", query, func(p page) error {
		for _, g := range p.Groups {
			group, err := asGroup(op, g)
			if err != nil {
				return err
			}
			out = append(out, group)
		}
		return nil
	}, "groups")
	switch {
	case restapi.NotFound(err):
		return nil, directory.ErrNoSuchPerson
	case err != nil:
		return nil, err
	}
	return out, nil
}

// Probe exercises the credential with the cheapest listing there is: one page of one person.
func (d *Directory) Probe(ctx context.Context) error {
	const op = "probe the directory"
	var p page
	if err := d.api.Get(ctx, op, d.api.URL(url.Values{"customer": {d.customer}, "maxResults": {"1"}}, "users"), &p); err != nil {
		return err
	}
	if p.Kind != "admin#directory#users" {
		return restapi.Broken(op, "the answer is not the expected listing")
	}
	return nil
}
