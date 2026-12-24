package google

import (
	"context"
	"net/url"
	"strings"

	"atoom.id/directory"
	"atoom.id/directory/internal/restapi"
)

// Info implements directory.Directory. The claim "sub" of a Google ID token equals the user id.
func (d *Directory) Info() directory.Info {
	return directory.Info{Directory: "google", AccountIDClaim: "sub", Lists: true, Domains: d.domains}
}

// Tenant implements directory.Directory: the customer id, and with [Options.Domains] the verified domains. The customer id is read
// from a person's own record, because reading the customer itself needs one more scope: the record of [Options.Account], or
// without it of the first person of the listing.
func (d *Directory) Tenant(ctx context.Context) (directory.Tenant, error) {
	const op = "read the tenant"
	id, err := d.customerID(ctx, op)
	if err != nil {
		return directory.Tenant{}, err
	}
	if !d.domains {
		return directory.Tenant{ID: id}, nil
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
			return directory.Tenant{}, restapi.Broken(op, "the customer's domains were not found")
		}
		return directory.Tenant{}, err
	}
	if list.Kind != "admin#directory#domains" {
		return directory.Tenant{}, restapi.Broken(op, "the answer is not the expected listing")
	}
	out := directory.Tenant{ID: id, Domains: []string{}}
	// A domain that is not verified is left out: anyone may claim one.
	for _, domain := range list.Domains {
		if !domain.Verified {
			continue
		}
		if domain.Name == "" {
			return directory.Tenant{}, restapi.Broken(op, "a domain without a name")
		}
		out.Domains = append(out.Domains, strings.ToLower(domain.Name))
	}
	return out, nil
}

func (d *Directory) customerID(ctx context.Context, op string) (string, error) {
	var found user
	if d.account != "" {
		key, err := normalize(op, d.account)
		if err != nil {
			return "", err
		}
		err = d.api.Get(ctx, op, d.api.URL(nil, "users", key), &found)
		if restapi.NotFound(err) {
			return "", restapi.Refused(op, "the configured account was not found", err)
		}
		if err != nil {
			return "", err
		}
	} else {
		var p page
		query := url.Values{"customer": {d.customer}, "maxResults": {"1"}}
		if err := d.api.Get(ctx, op, d.api.URL(query, "users"), &p); err != nil {
			if restapi.NotFound(err) {
				return "", restapi.Broken(op, "the customer's people were not found")
			}
			return "", err
		}
		if p.Kind != "admin#directory#users" || len(p.Users) == 0 {
			return "", restapi.Broken(op, "the answer is not the expected listing")
		}
		found = p.Users[0]
	}
	if found.CustomerID == "" {
		return "", restapi.Broken(op, "a person without a customer id")
	}
	// The lists ask for the configured customer: the tenant named must be that one. The id is compared exactly. Google documents
	// customerId as an opaque string and says nothing of its case, so two ids that differ in case are not taken to be one: a
	// wrong guess would name one tenant and list another, while this one fails with a message that says what to correct.
	if d.customer != myCustomer && found.CustomerID != d.customer {
		return "", restapi.Broken(op, "the account is not of the configured customer (the id is compared exactly, case included)")
	}
	return found.CustomerID, nil
}

// GroupsOf implements directory.Directory: the groups one person is a direct member of. A group that reaches the person only
// through another group is not among them.
func (d *Directory) GroupsOf(ctx context.Context, key string) ([]directory.Group, error) {
	const op = "list the groups of a person"
	// groups.list takes the address of a group too, and answers its parents: the key is first shown to be a person's.
	p, err := d.Person(ctx, key)
	if err != nil {
		return nil, err
	}
	out := []directory.Group{}
	query := url.Values{"userKey": {p.ID}, "maxResults": {groupPage}}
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
		return nil, restapi.Derived(op, err)
	}
	return out, nil
}
