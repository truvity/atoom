// Package conformance is the conformance kit of the directory port: the cases a driver of
// atoom.directory.v1alpha1.DirectoryService is held to, through a client of the port. The driver under test holds the content of
// atoom.id/directory/fixture: [atoom.id/directory/fixture.New], with WithGuest when its directory has guests and WithEveryone
// when it has a member that stands for everyone. Cases that need a failure to be ordered, or a lower limit, are skipped when the
// [Harness] cannot do that, as over a socket alone: a run with skipped cases does not show what they are about.
package conformance

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"connectrpc.com/connect"

	"atoom.id/common/call"
	"atoom.id/common/refusal"
	"atoom.id/directory"
	"atoom.id/directory/fixture"
	v1 "atoom.id/directory/gen/atoom/directory/v1alpha1"
	"atoom.id/directory/gen/atoom/directory/v1alpha1/directoryv1alpha1connect"
	"atoom.id/socket"
)

// Client is a client of the port.
type Client = directoryv1alpha1connect.DirectoryServiceClient

// InProcess serves a driver in this process and returns its client and the function that stops it.
func InProcess(d directory.Directory, o directory.HandlerOptions) (Client, func()) {
	path, h := directory.NewHandler(d, o)
	hc, stop := socket.InProcess(path, h)
	return directoryv1alpha1connect.NewDirectoryServiceClient(hc, "http://directory", call.ClientOptions()...), stop
}

// Dial returns a client of the driver that listens on a UNIX socket.
func Dial(path string) Client {
	return directoryv1alpha1connect.NewDirectoryServiceClient(socket.Client(path), "http://directory", call.ClientOptions()...)
}

// Failure is a failure the host of the kit orders of the directory behind the driver.
type Failure int

const (
	// Down orders that the directory cannot be asked.
	Down Failure = iota
	// Refused orders that the directory refuses the driver.
	Refused
	// BrokenList orders that a list fails after it has begun: of accounts, of the members of a group, and of the groups of an
	// account.
	BrokenList
	// Throttled orders that the directory answers "too many requests" for as long as the driver asks.
	Throttled
)

// Harness is one driver under test.
type Harness struct {
	Client Client
	// Guests says that the driver's content is fixture.WithGuest.
	Guests bool
	// Everyone says that the driver's content is fixture.WithEveryone.
	Everyone bool
	// Break orders a failure; nil when the host cannot.
	Break func(Failure)
	// Limited is the same driver served with HandlerOptions.MaxGroupMembers; nil when the host cannot.
	Limited func(maxGroupMembers int) Client
	// Close frees the harness (optional).
	Close func()
}

// errSkip says that a case does not apply to this harness.
var errSkip = errors.New("skipped")

// Result is the outcome of one case.
type Result struct {
	Name    string
	Skipped bool
	Err     error
}

type testCase struct {
	name string
	run  func(context.Context, Harness, fixture.Fixture) error
}

// Run runs every case, each over a harness of its own.
func Run(ctx context.Context, open func() (Harness, error)) []Result {
	var out []Result
	for _, c := range suite {
		r := Result{Name: c.name}
		h, err := open()
		if err != nil {
			r.Err = err
			out = append(out, r)
			continue
		}
		want := fixture.New()
		if h.Guests {
			want = fixture.WithGuest()
		}
		if h.Everyone {
			want = fixture.WithEveryone(want)
		}
		err = c.run(ctx, h, want)
		if errors.Is(err, errSkip) {
			r.Skipped = true
		} else {
			r.Err = err
		}
		if h.Close != nil {
			h.Close()
		}
		out = append(out, r)
	}
	return out
}

var suite = []testCase{
	{"capabilities and tenant", caseCapabilities},
	{"accounts are complete, with permanent ids and the suspended ones", caseAccounts},
	{"an account by id and by address", caseAccount},
	{"a guest is told apart", caseGuest},
	{"only an absence is absent", caseAbsent},
	{"groups are complete, with all direct members", caseGroups},
	{"a full group by id and by address, a nested group reported and not opened", caseGroup},
	{"the groups of an account are the direct ones", caseGroupsOf},
	{"a reference that is none is refused: schema", caseSchema},
	{"a list that breaks is no answer", caseBroken},
	{"a directory that cannot be asked: engine", func(ctx context.Context, h Harness, _ fixture.Fixture) error {
		return caseFailing(ctx, h, Down, connect.CodeUnavailable, directory.ReasonEngine)
	}},
	{"a directory that refuses the driver: denied", func(ctx context.Context, h Harness, _ fixture.Fixture) error {
		return caseFailing(ctx, h, Refused, connect.CodePermissionDenied, directory.ReasonDenied)
	}},
	{"a throttled directory: engine, never absent", func(ctx context.Context, h Harness, _ fixture.Fixture) error {
		return caseFailing(ctx, h, Throttled, connect.CodeUnavailable, directory.ReasonEngine)
	}},
	{"a group over the host's limit is refused, never cut: bound", caseBound},
	{"an optional call that is not served: rule", caseRule},
}

func byID(id string) *v1.Ref     { return &v1.Ref{By: &v1.Ref_Id{Id: id}} }
func byAddress(a string) *v1.Ref { return &v1.Ref{By: &v1.Ref_Address{Address: a}} }

// ref is a reference by address when the key has an "@", and by id otherwise.
func ref(key string) *v1.Ref {
	if strings.Contains(key, "@") {
		return byAddress(key)
	}
	return byID(key)
}

func getAccount(ctx context.Context, c Client, r *v1.Ref) (*v1.Account, error) {
	res, err := c.GetAccount(ctx, connect.NewRequest(&v1.GetAccountRequest{Account: r}))
	if err != nil {
		return nil, err
	}
	return res.Msg.GetAccount(), nil
}

func getGroup(ctx context.Context, c Client, r *v1.Ref) (*v1.Group, error) {
	res, err := c.GetGroup(ctx, connect.NewRequest(&v1.GetGroupRequest{Group: r}))
	if err != nil {
		return nil, err
	}
	return res.Msg.GetGroup(), nil
}

func groupsOf(ctx context.Context, c Client, r *v1.Ref) ([]*v1.Group, error) {
	res, err := c.ListGroupsOf(ctx, connect.NewRequest(&v1.ListGroupsOfRequest{Account: r}))
	if err != nil {
		return nil, err
	}
	return res.Msg.GetGroups(), nil
}

// refused checks the code and the reason of a refusal.
func refused(what string, err error, code connect.Code, reason string) error {
	if err == nil {
		return fmt.Errorf("%s: answered, want %s/%s", what, code, reason)
	}
	got, _ := refusal.Reason(err)
	if connect.CodeOf(err) != code || got != reason {
		return fmt.Errorf("%s: %s/%s (%w), want %s/%s", what, connect.CodeOf(err), got, err, code, reason)
	}
	return nil
}

func caseCapabilities(ctx context.Context, h Harness, _ fixture.Fixture) error {
	caps, err := h.Client.Capabilities(ctx, connect.NewRequest(&v1.CapabilitiesRequest{}))
	if err != nil {
		return err
	}
	if c := caps.Msg; c.GetDirectory() == "" || (c.GetAccountIdClaim() != "sub" && c.GetAccountIdClaim() != "oid") {
		return fmt.Errorf("directory %q, claim %q", c.GetDirectory(), c.GetAccountIdClaim())
	}
	tenant, err := h.Client.GetTenant(ctx, connect.NewRequest(&v1.GetTenantRequest{}))
	if err != nil {
		return err
	}
	if tenant.Msg.GetId() == "" {
		return errors.New("a tenant with no id")
	}
	if !caps.Msg.GetDomains() && len(tenant.Msg.GetDomains()) != 0 {
		return errors.New("domains that Capabilities does not declare")
	}
	return nil
}

func sameAccount(got *v1.Account, want directory.Person) error {
	state := v1.AccountState_ACCOUNT_STATE_ACTIVE
	if want.Suspended {
		state = v1.AccountState_ACCOUNT_STATE_SUSPENDED
	}
	if got.GetId() != want.ID || got.GetAddress() != want.Email || got.GetState() != state || got.GetGuest() != want.Guest ||
		!slices.Equal(got.GetAliases(), want.Aliases) || got.GetGivenName() != want.GivenName || got.GetFamilyName() != want.FamilyName {
		return fmt.Errorf("account %v, want %+v", got, want)
	}
	return nil
}

func caseAccounts(ctx context.Context, h Harness, want fixture.Fixture) error {
	got, err := directory.ReadAccounts(ctx, h.Client)
	if err != nil {
		return err
	}
	slices.SortFunc(got, func(a, b *v1.Account) int { return strings.Compare(a.GetId(), b.GetId()) })
	if len(got) != len(want.People) {
		return fmt.Errorf("%d accounts, want %d", len(got), len(want.People))
	}
	for i := range got {
		if err := sameAccount(got[i], want.People[i]); err != nil {
			return err
		}
	}
	return nil
}

func caseAccount(ctx context.Context, h Harness, want fixture.Fixture) error {
	for _, key := range []string{fixture.Active, "ada@example.com", "Ada@Example.com"} {
		a, err := getAccount(ctx, h.Client, ref(key))
		if err != nil {
			return fmt.Errorf("%s: %w", key, err)
		}
		if err := sameAccount(a, want.People[0]); err != nil {
			return err
		}
	}
	s, err := getAccount(ctx, h.Client, byID(fixture.Suspended))
	if err != nil || s.GetState() != v1.AccountState_ACCOUNT_STATE_SUSPENDED {
		return fmt.Errorf("a suspended account: %v, %w", s, err)
	}
	return nil
}

func caseGuest(ctx context.Context, h Harness, _ fixture.Fixture) error {
	if !h.Guests {
		return errSkip
	}
	a, err := getAccount(ctx, h.Client, byID(fixture.Guest))
	if err != nil {
		return err
	}
	if !a.GetGuest() {
		return errors.New("the guest is not marked")
	}
	return nil
}

func caseAbsent(ctx context.Context, h Harness, _ fixture.Fixture) error {
	var errs []error
	for _, key := range []string{"99999", "nobody@example.com", "eng@example.com"} {
		_, err := getAccount(ctx, h.Client, ref(key))
		errs = append(errs, refused("GetAccount "+key, err, connect.CodeNotFound, directory.ReasonAbsent))
	}
	for _, key := range []string{"g-none", "none@example.com"} {
		_, err := getGroup(ctx, h.Client, ref(key))
		errs = append(errs, refused("GetGroup "+key, err, connect.CodeNotFound, directory.ReasonAbsent))
	}
	_, err := groupsOf(ctx, h.Client, byAddress("nobody@example.com"))
	errs = append(errs, refused("ListGroupsOf", err, connect.CodeNotFound, directory.ReasonAbsent))
	return errors.Join(errs...)
}

// members is a group's direct members as comparable values.
func members(g *v1.Group) []string {
	var out []string
	for _, m := range g.GetMembers() {
		out = append(out, m.GetKind().String()+" "+m.GetId()+" "+m.GetAddress())
	}
	slices.Sort(out)
	return out
}

func sameGroup(got *v1.Group, want directory.Group, of []directory.Member) error {
	kinds := map[directory.MemberKind]v1.MemberKind{
		directory.KindPerson:   v1.MemberKind_MEMBER_KIND_ACCOUNT,
		directory.KindGroup:    v1.MemberKind_MEMBER_KIND_GROUP,
		directory.KindEveryone: v1.MemberKind_MEMBER_KIND_EVERYONE,
		directory.KindOther:    v1.MemberKind_MEMBER_KIND_OTHER,
	}
	var expected []string
	for _, m := range of {
		expected = append(expected, kinds[m.Kind].String()+" "+m.ID+" "+m.Email)
	}
	slices.Sort(expected)
	if got.GetId() != want.ID || got.GetAddress() != want.Email || got.GetName() != want.Name || !slices.Equal(members(got), expected) {
		return fmt.Errorf("group %v, want %+v with %v", got, want, expected)
	}
	return nil
}

func caseGroups(ctx context.Context, h Harness, want fixture.Fixture) error {
	got, err := directory.ReadGroups(ctx, h.Client)
	if err != nil {
		return err
	}
	slices.SortFunc(got, func(a, b *v1.Group) int { return strings.Compare(a.GetId(), b.GetId()) })
	if len(got) != len(want.Groups) {
		return fmt.Errorf("%d groups, want %d", len(got), len(want.Groups))
	}
	var errs []error
	for i, g := range want.Groups {
		errs = append(errs, sameGroup(got[i], g, want.Members[g.ID]))
	}
	return errors.Join(errs...)
}

func caseGroup(ctx context.Context, h Harness, want fixture.Fixture) error {
	for key, id := range map[string]string{fixture.Eng: fixture.Eng, "eng@example.com": fixture.Eng, fixture.Mixed: fixture.Mixed} {
		g, err := getGroup(ctx, h.Client, ref(key))
		if err != nil {
			return fmt.Errorf("%s: %w", key, err)
		}
		i := slices.IndexFunc(want.Groups, func(w directory.Group) bool { return w.ID == id })
		if err := sameGroup(g, want.Groups[i], want.Members[id]); err != nil {
			return err
		}
	}
	empty, err := getGroup(ctx, h.Client, byID(fixture.Empty))
	if err != nil || len(empty.GetMembers()) != 0 {
		return fmt.Errorf("an empty group is a group: %v, %w", empty, err)
	}
	return nil
}

func caseGroupsOf(ctx context.Context, h Harness, _ fixture.Fixture) error {
	// Cy is in ops, and ops is in eng: eng does not reach Cy.
	for key, want := range map[string][]string{
		"cy@example.com":         {"ops@example.com"},
		fixture.Active:           {"eng@example.com", "ops@example.com"},
		"a.lovelace@example.com": {"eng@example.com", "ops@example.com"},
	} {
		groups, err := groupsOf(ctx, h.Client, ref(key))
		if err != nil {
			return fmt.Errorf("%s: %w", key, err)
		}
		var got []string
		for _, g := range groups {
			got = append(got, g.GetAddress())
		}
		slices.Sort(got)
		if !slices.Equal(got, want) {
			return fmt.Errorf("%s: %v, want %v", key, got, want)
		}
	}
	return nil
}

func caseSchema(ctx context.Context, h Harness, _ fixture.Fixture) error {
	var errs []error
	for name, r := range map[string]*v1.Ref{
		"no reference": nil, "empty id": byID(""), "a dot": byID(".."), "an address as id": byID("ada@example.com"),
		"an id as address": byAddress(fixture.Active), "empty address": byAddress(""),
	} {
		_, err := getAccount(ctx, h.Client, r)
		errs = append(errs, refused("GetAccount, "+name, err, connect.CodeInvalidArgument, directory.ReasonSchema))
		_, err = getGroup(ctx, h.Client, r)
		errs = append(errs, refused("GetGroup, "+name, err, connect.CodeInvalidArgument, directory.ReasonSchema))
	}
	return errors.Join(errs...)
}

func caseBroken(ctx context.Context, h Harness, _ fixture.Fixture) error {
	if h.Break == nil {
		return errSkip
	}
	h.Break(BrokenList)
	accounts, err := directory.ReadAccounts(ctx, h.Client)
	if len(accounts) != 0 {
		return errors.New("a part of the accounts was returned")
	}
	first := refused("ListAccounts", err, connect.CodeUnavailable, directory.ReasonEngine)
	groups, err := directory.ReadGroups(ctx, h.Client)
	if len(groups) != 0 {
		return errors.New("a part of the groups was returned")
	}
	// A group whose members stop part way, and an account whose groups do.
	_, one := getGroup(ctx, h.Client, byID(fixture.Eng))
	_, of := groupsOf(ctx, h.Client, byID(fixture.Active))
	return errors.Join(first,
		refused("ListGroups", err, connect.CodeUnavailable, directory.ReasonEngine),
		refused("GetGroup", one, connect.CodeUnavailable, directory.ReasonEngine),
		refused("ListGroupsOf", of, connect.CodeUnavailable, directory.ReasonEngine))
}

// caseFailing: under a failure every call refuses with the one code and reason, and none says absent.
func caseFailing(ctx context.Context, h Harness, f Failure, code connect.Code, reason string) error {
	if h.Break == nil {
		return errSkip
	}
	h.Break(f)
	var errs []error
	check := func(what string, err error) { errs = append(errs, refused(what, err, code, reason)) }
	_, err := h.Client.GetTenant(ctx, connect.NewRequest(&v1.GetTenantRequest{}))
	check("GetTenant", err)
	_, err = getAccount(ctx, h.Client, byID(fixture.Active))
	check("GetAccount", err)
	_, err = getGroup(ctx, h.Client, byID(fixture.Eng))
	check("GetGroup", err)
	_, err = directory.ReadAccounts(ctx, h.Client)
	check("ListAccounts", err)
	_, err = directory.ReadGroups(ctx, h.Client)
	check("ListGroups", err)
	_, err = groupsOf(ctx, h.Client, byID(fixture.Active))
	check("ListGroupsOf", err)
	return errors.Join(errs...)
}

func caseBound(ctx context.Context, h Harness, _ fixture.Fixture) error {
	if h.Limited == nil {
		return errSkip
	}
	c := h.Limited(2)
	_, err := getGroup(ctx, c, byID(fixture.Eng))
	if err := refused("GetGroup of three with a limit of two", err, connect.CodeFailedPrecondition, directory.ReasonBound); err != nil {
		return err
	}
	_, err = getGroup(ctx, c, byID(fixture.Ops))
	return err
}

func caseRule(ctx context.Context, h Harness, _ fixture.Fixture) error {
	caps, err := h.Client.Capabilities(ctx, connect.NewRequest(&v1.CapabilitiesRequest{}))
	if err != nil {
		return err
	}
	if caps.Msg.GetLists() {
		return errSkip
	}
	_, err = directory.ReadAccounts(ctx, h.Client)
	first := refused("ListAccounts", err, connect.CodeUnimplemented, directory.ReasonRule)
	_, err = directory.ReadGroups(ctx, h.Client)
	return errors.Join(first, refused("ListGroups", err, connect.CodeUnimplemented, directory.ReasonRule))
}
