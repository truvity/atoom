// Package memory is the in-memory driver of the directory port, for tests and development. What it holds is what the host gave it,
// as a [Snapshot] or as the JSON document of one.
package memory

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"

	"atoom.id/directory"
)

// Snapshot is the content of a directory, and the JSON document the thin main reads.
type Snapshot struct {
	// Tenant is the company's tenant. An empty id is "memory".
	Tenant directory.Tenant   `json:"tenant"`
	People []directory.Person `json:"people"`
	Groups []directory.Group  `json:"groups"`
	// Members maps a group id to its direct members. A group with no entry has no member.
	Members map[string][]directory.Member `json:"members"`
}

// Parse reads the JSON document of a Snapshot: one object, with no unknown member.
func Parse(document []byte) (Snapshot, error) {
	var s Snapshot
	d := json.NewDecoder(bytes.NewReader(document))
	d.DisallowUnknownFields()
	if err := d.Decode(&s); err != nil {
		return Snapshot{}, fmt.Errorf("directory/memory: the document: %w", err)
	}
	if _, err := d.Token(); !errors.Is(err, io.EOF) {
		return Snapshot{}, errors.New("directory/memory: the document: more than one value")
	}
	return s, nil
}

// Call names one call of [directory.Directory], for [Directory.Fail].
type Call string

// The calls a test can order to fail.
const (
	CallPeople   Call = "People"
	CallPerson   Call = "Person"
	CallGroups   Call = "Groups"
	CallGroup    Call = "Group"
	CallMembers  Call = "Members"
	CallTenant   Call = "Tenant"
	CallGroupsOf Call = "GroupsOf"
)

// Directory holds one Snapshot. It is safe for concurrent use.
type Directory struct {
	mu    sync.RWMutex
	s     Snapshot
	fails map[Call]error
}

var _ directory.Directory = (*Directory)(nil)

// New returns a directory holding a copy of s.
func New(s Snapshot) (*Directory, error) {
	d := &Directory{fails: map[Call]error{}}
	if err := d.Replace(s); err != nil {
		return nil, err
	}
	return d, nil
}

// Fail orders every later call of one kind to fail with err; a nil err ends that.
func (d *Directory) Fail(call Call, err error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.fails[call] = err
}

// Replace swaps the content. Every person and group needs an id of its own, and members belong to a group that is there.
func (d *Directory) Replace(s Snapshot) error {
	out := Snapshot{Tenant: s.Tenant, Members: map[string][]directory.Member{}}
	if out.Tenant.ID == "" {
		out.Tenant.ID = "memory"
	}
	out.Tenant.Domains = lowered(out.Tenant.Domains)
	people, groups := map[string]bool{}, map[string]bool{}
	for _, p := range s.People {
		if p.ID == "" || people[p.ID] {
			return errors.New("directory/memory: a person with no id or with the id of another")
		}
		people[p.ID] = true
		p.Email = strings.ToLower(p.Email)
		p.Aliases = lowered(p.Aliases)
		slices.Sort(p.Aliases)
		out.People = append(out.People, p)
	}
	for _, g := range s.Groups {
		if g.ID == "" || groups[g.ID] {
			return errors.New("directory/memory: a group with no id or with the id of another")
		}
		groups[g.ID] = true
		g.Email = strings.ToLower(g.Email)
		out.Groups = append(out.Groups, g)
	}
	for id, members := range s.Members {
		if !groups[id] {
			return fmt.Errorf("directory/memory: members of %q, which is not a group", id)
		}
		copied := slices.Clone(members)
		for i := range copied {
			copied[i].Email = strings.ToLower(copied[i].Email)
		}
		out.Members[id] = copied
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.s = out
	return nil
}

func lowered(in []string) []string {
	var out []string
	for _, v := range in {
		out = append(out, strings.ToLower(v))
	}
	return out
}

// Info implements directory.Directory.
func (d *Directory) Info() directory.Info {
	return directory.Info{Directory: "memory", AccountIDClaim: "sub", Lists: true, Domains: true}
}

// read takes the read lock for one call, unless the call may not go on.
func (d *Directory) read(ctx context.Context, call Call) (func(), error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	d.mu.RLock()
	if err := d.fails[call]; err != nil {
		d.mu.RUnlock()
		return nil, err
	}
	return d.mu.RUnlock, nil
}

// Tenant implements directory.Directory.
func (d *Directory) Tenant(ctx context.Context) (directory.Tenant, error) {
	done, err := d.read(ctx, CallTenant)
	if err != nil {
		return directory.Tenant{}, err
	}
	defer done()
	return directory.Tenant{ID: d.s.Tenant.ID, Domains: slices.Clone(d.s.Tenant.Domains)}, nil
}

// People implements directory.Directory.
func (d *Directory) People(ctx context.Context) ([]directory.Person, error) {
	done, err := d.read(ctx, CallPeople)
	if err != nil {
		return nil, err
	}
	defer done()
	out := slices.Clone(d.s.People)
	for i := range out {
		out[i].Aliases = slices.Clone(out[i].Aliases)
	}
	return out, nil
}

// Person implements directory.Directory. An address finds a person by the primary address or an alias.
func (d *Directory) Person(ctx context.Context, key string) (directory.Person, error) {
	if err := check(key); err != nil {
		return directory.Person{}, err
	}
	done, err := d.read(ctx, CallPerson)
	if err != nil {
		return directory.Person{}, err
	}
	defer done()
	p, ok := d.person(key)
	if !ok {
		return directory.Person{}, directory.ErrNoSuchPerson
	}
	p.Aliases = slices.Clone(p.Aliases)
	return p, nil
}

// person finds a person; the caller holds the lock.
func (d *Directory) person(key string) (directory.Person, bool) {
	email := strings.ToLower(key)
	for _, p := range d.s.People {
		if p.ID == key || (strings.Contains(key, "@") && (p.Email == email || slices.Contains(p.Aliases, email))) {
			return p, true
		}
	}
	return directory.Person{}, false
}

// GroupsOf implements directory.Directory.
func (d *Directory) GroupsOf(ctx context.Context, key string) ([]directory.Group, error) {
	if err := check(key); err != nil {
		return nil, err
	}
	done, err := d.read(ctx, CallGroupsOf)
	if err != nil {
		return nil, err
	}
	defer done()
	p, ok := d.person(key)
	if !ok {
		return nil, directory.ErrNoSuchPerson
	}
	out := []directory.Group{}
	for _, g := range d.s.Groups {
		if slices.ContainsFunc(d.s.Members[g.ID], func(m directory.Member) bool {
			return m.Kind == directory.KindPerson && (m.ID == p.ID || (m.Email != "" && m.Email == p.Email))
		}) {
			out = append(out, g)
		}
	}
	return out, nil
}

// Groups implements directory.Directory.
func (d *Directory) Groups(ctx context.Context) ([]directory.Group, error) {
	done, err := d.read(ctx, CallGroups)
	if err != nil {
		return nil, err
	}
	defer done()
	return slices.Clone(d.s.Groups), nil
}

// Group implements directory.Directory.
func (d *Directory) Group(ctx context.Context, key string) (directory.Group, error) {
	if err := check(key); err != nil {
		return directory.Group{}, err
	}
	done, err := d.read(ctx, CallGroup)
	if err != nil {
		return directory.Group{}, err
	}
	defer done()
	return d.group(key)
}

// Members implements directory.Directory.
func (d *Directory) Members(ctx context.Context, key string) ([]directory.Member, error) {
	if err := check(key); err != nil {
		return nil, err
	}
	done, err := d.read(ctx, CallMembers)
	if err != nil {
		return nil, err
	}
	defer done()
	g, err := d.group(key)
	if err != nil {
		return nil, err
	}
	return slices.Clone(d.s.Members[g.ID]), nil
}

// group finds a group; the caller holds the lock.
func (d *Directory) group(key string) (directory.Group, error) {
	email := strings.ToLower(key)
	for _, g := range d.s.Groups {
		if g.ID == key || (strings.Contains(key, "@") && g.Email == email) {
			return g, nil
		}
	}
	return directory.Group{}, directory.ErrNoSuchGroup
}

func check(key string) error {
	if key == "" || key == "." || key == ".." {
		return directory.ErrInvalid
	}
	return nil
}
