// Package fixture is the content the directory drivers are tested with: data only. A simulated provider serves it, and the
// conformance kit (atoom.id/directory/conformance) expects it of a driver.
package fixture

import (
	"slices"

	"atoom.id/directory"
)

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
	Ops       = "g-ops"   // Active and Another, so that Active has two groups
	Mixed     = "g-mixed" // Outside and Partner, and Everyone in [WithEveryone]
	Empty     = "g-empty" // nobody

	Outside  = "20001"     // guest@outside.example, an account that is not of the company and not among the people
	Partner  = "o-partner" // partner@other.example, a member that is neither an account nor a group
	Everyone = "c-all"     // everyone of the company, in [WithEveryone] only
)

// New returns the fixture: three people, four groups, one group nested in another, and one with members from outside.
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
			{ID: Mixed, Email: "mixed@example.com", Name: "Mixed"},
			{ID: Ops, Email: "ops@example.com", Name: "Operations"},
		},
		Members: map[string][]directory.Member{
			Empty: {},
			Eng: {
				{Kind: directory.KindPerson, ID: Active, Email: "ada@example.com"},
				{Kind: directory.KindPerson, ID: Suspended, Email: "bob@example.com"},
				{Kind: directory.KindGroup, ID: Ops, Email: "ops@example.com"},
			},
			Mixed: {
				{Kind: directory.KindPerson, ID: Outside, Email: "guest@outside.example"},
				{Kind: directory.KindOther, ID: Partner, Email: "partner@other.example"},
			},
			Ops: {
				{Kind: directory.KindPerson, ID: Active, Email: "ada@example.com"},
				{Kind: directory.KindPerson, ID: Another, Email: "cy@example.com"},
			},
		},
	}
}

// WithEveryone adds to the group Mixed of f the member that stands for everyone of the company, for a directory that has one
// (Google, memory). The members of a group stay in the order of their ids.
func WithEveryone(f Fixture) Fixture {
	f.Members[Mixed] = slices.Insert(f.Members[Mixed], 1, directory.Member{Kind: directory.KindEveryone, ID: Everyone})
	return f
}

// WithGuest is [New] and one guest, for a directory that has guests (Entra, memory).
func WithGuest() Fixture {
	f := New()
	f.People = append(f.People, directory.Person{ID: Guest, Email: "dee@example.com", GivenName: "Dee", FamilyName: "Poe", DisplayName: "Dee Poe", Guest: true})
	return f
}
