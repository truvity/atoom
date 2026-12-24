// Package memory is the in-memory driver of the directory contract, for tests and development. What it holds is what the host gave
// it.
package memory

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"

	"atoom.id/directory"
)

// Snapshot is the content of a directory.
type Snapshot struct {
	People []directory.Person
	Groups []directory.Group
	// Members maps a group id to its direct members. A group with no entry has no member.
	Members map[string][]directory.Member
}

// Directory holds one Snapshot. It is safe for concurrent use.
type Directory struct {
	mu sync.RWMutex
	s  Snapshot
}

var _ directory.Directory = (*Directory)(nil)

// New returns a directory holding a copy of s.
func New(s Snapshot) (*Directory, error) {
	d := &Directory{}
	if err := d.Replace(s); err != nil {
		return nil, err
	}
	return d, nil
}

// Replace swaps the content. Every person and group needs an id of its own, and members belong to a group that is there.
func (d *Directory) Replace(s Snapshot) error {
	out := Snapshot{Members: map[string][]directory.Member{}}
	people, groups := map[string]bool{}, map[string]bool{}
	for _, p := range s.People {
		if p.ID == "" || people[p.ID] {
			return errors.New("directory/memory: a person with no id or with the id of another")
		}
		people[p.ID] = true
		p.Email = strings.ToLower(p.Email)
		var aliases []string
		for _, a := range p.Aliases {
			aliases = append(aliases, strings.ToLower(a))
		}
		slices.Sort(aliases)
		p.Aliases = aliases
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

// People implements directory.Directory.
func (d *Directory) People(ctx context.Context) ([]directory.Person, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	d.mu.RLock()
	defer d.mu.RUnlock()
	out := slices.Clone(d.s.People)
	for i := range out {
		out[i].Aliases = slices.Clone(out[i].Aliases)
	}
	return out, nil
}

// Person implements directory.Directory. An address finds a person by the primary address or an alias.
func (d *Directory) Person(ctx context.Context, key string) (directory.Person, error) {
	if err := check(ctx, key); err != nil {
		return directory.Person{}, err
	}
	email := strings.ToLower(key)
	d.mu.RLock()
	defer d.mu.RUnlock()
	for _, p := range d.s.People {
		if p.ID == key || (strings.Contains(key, "@") && (p.Email == email || slices.Contains(p.Aliases, email))) {
			p.Aliases = slices.Clone(p.Aliases)
			return p, nil
		}
	}
	return directory.Person{}, directory.ErrNoSuchPerson
}

// Groups implements directory.Directory.
func (d *Directory) Groups(ctx context.Context) ([]directory.Group, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	d.mu.RLock()
	defer d.mu.RUnlock()
	return slices.Clone(d.s.Groups), nil
}

// Group implements directory.Directory.
func (d *Directory) Group(ctx context.Context, key string) (directory.Group, error) {
	if err := check(ctx, key); err != nil {
		return directory.Group{}, err
	}
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.group(key)
}

// Members implements directory.Directory.
func (d *Directory) Members(ctx context.Context, key string) ([]directory.Member, error) {
	if err := check(ctx, key); err != nil {
		return nil, err
	}
	d.mu.RLock()
	defer d.mu.RUnlock()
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

func check(ctx context.Context, key string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if key == "" || key == "." || key == ".." {
		return errors.New("directory/memory: not a key")
	}
	return nil
}
