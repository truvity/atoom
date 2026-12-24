package entra

import (
	"context"
	"fmt"
	"net/url"
	"strings"

	"atoom.id/directory"
	"atoom.id/directory/internal/restapi"
)

// Info implements directory.Directory. A person's ID is the object id, which is the "oid" claim of an ID token: "sub" differs for
// each application.
func (d *Directory) Info() directory.Info {
	return directory.Info{Directory: "entra", AccountIDClaim: "oid", Lists: true, Domains: true}
}

// Tenant implements directory.Directory: the tenant id and its verified domains. The application needs Organization.Read.All.
func (d *Directory) Tenant(ctx context.Context) (directory.Tenant, error) {
	const op = "read the tenant"
	var v struct {
		Value []struct {
			ID      string `json:"id"`
			Domains []struct {
				Name string `json:"name"`
			} `json:"verifiedDomains"`
		} `json:"value"`
	}
	if err := d.api.Get(ctx, op, d.api.URL(url.Values{"$select": {"id,verifiedDomains"}}, "organization"), &v); err != nil {
		if restapi.NotFound(err) {
			return directory.Tenant{}, restapi.Broken(op, "the organization was not found")
		}
		return directory.Tenant{}, err
	}
	if len(v.Value) != 1 || v.Value[0].ID == "" {
		return directory.Tenant{}, restapi.Broken(op, "the answer is not one organization")
	}
	out := directory.Tenant{ID: v.Value[0].ID, Domains: []string{}}
	for _, domain := range v.Value[0].Domains {
		if domain.Name == "" {
			return directory.Tenant{}, restapi.Broken(op, "a domain without a name")
		}
		out.Domains = append(out.Domains, strings.ToLower(domain.Name))
	}
	return out, nil
}

// GroupsOf implements directory.Directory: the groups one person is a direct member of. Without Member.Read.Hidden, Graph leaves
// out groups of hidden membership and says nothing of it, so without [Options.ReadsHiddenMembers] the call is not allowed.
func (d *Directory) GroupsOf(ctx context.Context, key string) ([]directory.Group, error) {
	const op = "list the groups of a person"
	if _, err := normalize(op, key); err != nil {
		return nil, err
	}
	// A call that is already over is that, and not a question of grants.
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("directory: %s: %w", op, err)
	}
	if !d.hidden {
		return nil, restapi.Fail(op, "the driver is not said to read hidden members, so the groups of a person may be short",
			directory.ErrNotAllowed)
	}
	p, err := d.Person(ctx, key)
	if err != nil {
		return nil, err
	}
	type membership struct {
		Type string `json:"@odata.type"`
		group
	}
	out := []directory.Group{}
	first := d.api.URL(url.Values{"$top": {pageSize}}, "users", p.ID, "memberOf")
	err = list(ctx, d, op, first, func(m membership) error {
		switch m.Type {
		case "#microsoft.graph.group":
		case "":
			return restapi.Broken(op, "a membership without a type")
		default:
			// A directory role or an administrative unit is no group.
			return nil
		}
		// Without the permission to read groups Graph gives the type and the id alone.
		if m.DisplayName == "" {
			return restapi.Fail(op, "a group cannot be read: is GroupMember.Read.All granted?", directory.ErrNotAllowed)
		}
		g, err := asGroup(op, m.group)
		out = append(out, g)
		return err
	})
	switch {
	case restapi.NotFound(err):
		return nil, directory.ErrNoSuchPerson
	case err != nil:
		return nil, restapi.Derived(op, err)
	}
	return out, nil
}
