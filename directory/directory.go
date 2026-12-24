// Package directory is the directory port: a read-only company directory of accounts, groups, the direct members of a group, and
// whether an account is suspended. The contract is atoom.directory.v1alpha1.DirectoryService (the stubs are under gen/); consumers
// call it through the generated client. [NewHandler] serves a driver as the port, and [ReadAccounts] and [ReadGroups] read its
// streams. The drivers are directory/google (Google Workspace), directory/entra (Microsoft Entra) and directory/memory.
//
// The rules every driver keeps, and the package directorytest and the kit directory/conformance hold them to:
//
//   - A full answer or an error. A list is never returned short: a page that fails, a page that is cut off or a paging loop is an error.
//   - A suspended person is present with Suspended set. An absent person is [ErrNoSuchPerson]; an absent group is [ErrNoSuchGroup].
//     Any other error says nothing about whether they exist.
//   - A person carries the provider's stable id beside the email. An email can be renamed and reused; the id cannot.
//   - Nested groups are not followed. Members are direct members only; a nested group is a member of kind [KindGroup], neither
//     expanded nor dropped. A caller that grants by membership decides what it means, and by default grants nothing through it.
//   - Requests in flight are bounded ([Limits]), a context is respected, throttling is retried a bounded number of times, and an error
//     never holds a credential or a token.
//   - The host passes the credential in. No driver reads an environment variable or a file to find one.
package directory

import "context"

// Info says what a driver serves: the answer of the port's Capabilities.
type Info struct {
	// Directory is the directory behind the driver: "google", "entra" or "memory".
	Directory string
	// AccountIDClaim is the claim of the directory's ID token that equals a person's ID: "sub" or "oid".
	AccountIDClaim string
	// Lists says that the lists are served: all people, all groups and the groups of a person.
	Lists bool
	// Domains says that Tenant names the verified domains.
	Domains bool
}

// Tenant is the company's tenant a credential reaches.
type Tenant struct {
	// ID is the directory's own id of the tenant.
	ID string `json:"id"`
	// Domains are the verified domains, lower-cased; empty when [Info.Domains] is false.
	Domains []string `json:"domains,omitempty"`
}

// Directory reads one company directory: what a driver implements, and what [NewHandler] serves as the port. A consumer calls the
// port through its generated client (record 0009). Implementations are safe for concurrent use.
//
// A key names a person or a group by the provider's id or by an email address: a key with "@" is an address. Which addresses find a
// person or a group is the driver's to say.
type Directory interface {
	// People returns every person of the directory, suspended ones included.
	People(ctx context.Context) ([]Person, error)

	// Person returns one person. An authoritative absence is ErrNoSuchPerson.
	Person(ctx context.Context, key string) (Person, error)

	// Groups returns every group of the directory, without members.
	Groups(ctx context.Context) ([]Group, error)

	// Group returns one group. An authoritative absence is ErrNoSuchGroup.
	Group(ctx context.Context, key string) (Group, error)

	// Members returns the direct members of one group; nested groups are not followed. An authoritative absence of the group is
	// ErrNoSuchGroup; a group with no member is an empty list and no error.
	Members(ctx context.Context, key string) ([]Member, error)

	// Info says what the driver serves. It sends nothing.
	Info() Info

	// Tenant returns the tenant. It reaches the provider, so it proves the credential.
	Tenant(ctx context.Context) (Tenant, error)

	// GroupsOf returns the groups one person is a direct member of. An authoritative absence of the person is ErrNoSuchPerson.
	GroupsOf(ctx context.Context, key string) ([]Group, error)
}

// Person is one account of the directory.
type Person struct {
	// ID is the provider's stable id of the person, as the provider writes it (Google: the user id; Entra: the object id, never the
	// per-application subject of a token).
	ID string `json:"id"`
	// Email is the primary address, lower-cased.
	Email string `json:"email"`
	// Aliases are the person's other addresses, lower-cased and sorted.
	Aliases []string `json:"aliases,omitempty"`

	GivenName  string `json:"givenName,omitempty"`
	FamilyName string `json:"familyName,omitempty"`
	// DisplayName is not part of the port's account.
	DisplayName string `json:"displayName,omitempty"`

	// Suspended is true for a person who exists and may not sign in.
	Suspended bool `json:"suspended,omitempty"`
	// Guest is true when the provider says the person is from outside the company (Entra userType "Guest"; never set by Google).
	Guest bool `json:"guest,omitempty"`
}

// Group is one group of the directory.
type Group struct {
	// ID is the provider's stable id of the group.
	ID string `json:"id"`
	// Email is the group's address, lower-cased. It is empty for a group with no mail address (an Entra security group).
	Email string `json:"email,omitempty"`
	// Name is the group's display name. Names need not be unique.
	Name string `json:"name,omitempty"`
}

// MemberKind says what a member of a group is.
type MemberKind string

const (
	// KindPerson is a person. A member person may be absent from People: an address from outside the directory.
	KindPerson MemberKind = "person"
	// KindGroup is a nested group. Its members are not part of the answer.
	KindGroup MemberKind = "group"
	// KindEveryone stands for every person of the company (Google's member of type CUSTOMER). Who they are is not part of the answer.
	KindEveryone MemberKind = "everyone"
	// KindOther is anything else: a device, a contact, a service principal.
	KindOther MemberKind = "other"
)

// Member is one direct member of a group.
type Member struct {
	Kind MemberKind `json:"kind"`
	// ID is the provider's stable id of the member.
	ID string `json:"id,omitempty"`
	// Email is the member's address, lower-cased; empty when the member has none.
	Email string `json:"email,omitempty"`
}

// TokenSource returns a bearer token for the provider's API. A driver calls it before every request, also from several goroutines at
// once, so it should cache. Its error is wrapped, so errors.Is finds what it wraps, and its text is not repeated in the driver's
// error. A source that caches asks [TokenRejected] whether the API has just refused the token it holds, and fetches a new one.
type TokenSource func(ctx context.Context) (string, error)
