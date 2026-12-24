// Package fixture is the content the directory drivers are tested with: data only. A simulated provider serves it, and the
// conformance kit (atoom.id/directory/conformance) expects it of a driver.
package fixture

import "atoom.id/directory"

// Fixture is the content of a test directory.
type Fixture struct {
	People []directory.Person `json:"people"`
	Groups []directory.Group  `json:"groups"`
	// Members maps a group id to its direct members.
	Members map[string][]directory.Member `json:"members"`
}

// The ids of the fixture of [New].
const (
	Active    = "10001"   // ada@example.com, with the alias a.lovelace@example.com
	Suspended = "10002"   // bob@example.com
	Another   = "10003"   // cy@example.com
	Guest     = "10004"   // dee@example.com, in [WithGuest] only
	Eng       = "g-eng"   // Active, Suspended and the group Ops
	Ops       = "g-ops"   // Another
	Empty     = "g-empty" // nobody
)

// New returns the fixture: three people, three groups, one group nested in another.
func New() Fixture {
	return Fixture{
		People: []directory.Person{
			{ID: Active, Email: "ada@example.com", Aliases: []string{"a.lovelace@example.com"}, GivenName: "Ada", FamilyName: "Lovelace", DisplayName: "Ada Lovelace"},
			{ID: Suspended, Email: "bob@example.com", GivenName: "Bob", FamilyName: "Stone", DisplayName: "Bob Stone", Suspended: true},
			{ID: Another, Email: "cy@example.com", GivenName: "Cy", FamilyName: "Young", DisplayName: "Cy Young"},
		},
		Groups: []directory.Group{
			{ID: Empty, Email: "empty@example.com", Name: "Empty"},
			{ID: Eng, Email: "eng@example.com", Name: "Engineering"},
			{ID: Ops, Email: "ops@example.com", Name: "Operations"},
		},
		Members: map[string][]directory.Member{
			Empty: {},
			Eng: {
				{Kind: directory.KindPerson, ID: Active, Email: "ada@example.com"},
				{Kind: directory.KindPerson, ID: Suspended, Email: "bob@example.com"},
				{Kind: directory.KindGroup, ID: Ops, Email: "ops@example.com"},
			},
			Ops: {{Kind: directory.KindPerson, ID: Another, Email: "cy@example.com"}},
		},
	}
}

// WithGuest is [New] and one guest, for a directory that has guests (Entra, memory).
func WithGuest() Fixture {
	f := New()
	f.People = append(f.People, directory.Person{ID: Guest, Email: "dee@example.com", GivenName: "Dee", FamilyName: "Poe", DisplayName: "Dee Poe", Guest: true})
	return f
}
