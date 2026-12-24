package directory

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"

	"connectrpc.com/connect"

	"atoom.id/common/refusal"

	v1 "atoom.id/directory/gen/atoom/directory/v1alpha1"
	"atoom.id/directory/gen/atoom/directory/v1alpha1/directoryv1alpha1connect"
)

// The reasons of the port's refusals: a closed list.
const (
	ReasonAbsent = "absent" // not_found: the directory was asked and has no such account or group
	ReasonEngine = "engine" // unavailable: the directory could not be asked
	ReasonDenied = "denied" // permission_denied: the directory refused the driver itself
	ReasonBound  = "bound"  // failed_precondition: the group is larger than the host's limit; it is never cut
	ReasonSchema = "schema" // invalid_argument: an empty reference, or one the directory cannot hold
	ReasonRule   = "rule"   // unimplemented: an optional call that the driver does not serve
)

// The sizes of one message of a stream.
const (
	accountsPerMessage = 200
	membersPerMessage  = 500
	// groupReaders is how many groups' members ListGroups reads at once. The driver bounds its requests besides.
	groupReaders = 8
)

// HandlerOptions is the host's rules of one served directory.
type HandlerOptions struct {
	// MaxGroupMembers is the most members GetGroup answers; a larger group is refused with the reason bound, never cut. 0 is no limit.
	MaxGroupMembers int
	// Connect options of the handler: interceptors, for one.
	Connect []connect.HandlerOption
}

// NewHandler serves a driver as the port DirectoryService and returns the path and the handler. Join it to a client in one process
// with socket.InProcess, or serve it on a UNIX socket with socket.Serve.
func NewHandler(d Directory, o HandlerOptions) (string, http.Handler) {
	return directoryv1alpha1connect.NewDirectoryServiceHandler(&service{d: d, o: o}, o.Connect...)
}

type service struct {
	d Directory
	o HandlerOptions
}

// refuse turns a driver's error into the port's. Only an absence says anything about a person or a group.
func refuse(err error, field string) error {
	switch {
	case errors.Is(err, context.Canceled):
		return connect.NewError(connect.CodeCanceled, errors.New("canceled"))
	case errors.Is(err, ErrNoSuchPerson), errors.Is(err, ErrNoSuchGroup):
		return refusal.New(connect.CodeNotFound, ReasonAbsent, field)
	case errors.Is(err, ErrNotAllowed):
		return refusal.New(connect.CodePermissionDenied, ReasonDenied, "")
	case errors.Is(err, ErrInvalid):
		return refusal.New(connect.CodeInvalidArgument, ReasonSchema, field)
	case errors.Is(err, ErrRateLimited), errors.Is(err, ErrUnavailable):
		return refusal.New(connect.CodeUnavailable, ReasonEngine, "")
	case errors.Is(err, context.DeadlineExceeded):
		return connect.NewError(connect.CodeDeadlineExceeded, errors.New("deadline exceeded"))
	}
	var e *Error
	if errors.As(err, &e) && e.Status == http.StatusBadRequest {
		return refusal.New(connect.CodeInvalidArgument, ReasonSchema, field)
	}
	return refusal.New(connect.CodeUnavailable, ReasonEngine, "")
}

// key is the driver's key of a reference: an id has no "@" and an address has one.
func key(ref *v1.Ref, field string) (string, error) {
	var k string
	var address bool
	switch by := ref.GetBy().(type) {
	case *v1.Ref_Id:
		k = by.Id
	case *v1.Ref_Address:
		k, address = strings.ToLower(by.Address), true
	}
	if k == "" || k == "." || k == ".." || strings.Contains(k, "@") != address {
		return "", refusal.New(connect.CodeInvalidArgument, ReasonSchema, field)
	}
	return k, nil
}

func (s *service) lists() error {
	if !s.d.Info().Lists {
		return refusal.New(connect.CodeUnimplemented, ReasonRule, "")
	}
	return nil
}

func (s *service) Capabilities(context.Context, *connect.Request[v1.CapabilitiesRequest]) (*connect.Response[v1.CapabilitiesResponse], error) {
	i := s.d.Info()
	return connect.NewResponse(&v1.CapabilitiesResponse{
		Directory: i.Directory, AccountIdClaim: i.AccountIDClaim, Lists: i.Lists, Domains: i.Domains,
	}), nil
}

func (s *service) GetTenant(ctx context.Context, _ *connect.Request[v1.GetTenantRequest]) (*connect.Response[v1.GetTenantResponse], error) {
	t, err := s.d.Tenant(ctx)
	if err != nil {
		// Whatever was not found on the way, it is not a person the caller asked about.
		if errors.Is(err, ErrNoSuchPerson) {
			return nil, refusal.New(connect.CodeUnavailable, ReasonEngine, "")
		}
		return nil, refuse(err, "")
	}
	return connect.NewResponse(&v1.GetTenantResponse{Id: t.ID, Domains: t.Domains}), nil
}

func (s *service) GetAccount(ctx context.Context, r *connect.Request[v1.GetAccountRequest]) (*connect.Response[v1.GetAccountResponse], error) {
	k, err := key(r.Msg.GetAccount(), "account")
	if err != nil {
		return nil, err
	}
	p, err := s.d.Person(ctx, k)
	if err != nil {
		return nil, refuse(err, "account")
	}
	return connect.NewResponse(&v1.GetAccountResponse{Account: account(p)}), nil
}

func (s *service) GetGroup(ctx context.Context, r *connect.Request[v1.GetGroupRequest]) (*connect.Response[v1.GetGroupResponse], error) {
	k, err := key(r.Msg.GetGroup(), "group")
	if err != nil {
		return nil, err
	}
	g, err := s.d.Group(ctx, k)
	if err != nil {
		return nil, refuse(err, "group")
	}
	members, err := s.d.Members(ctx, g.ID)
	if err != nil {
		return nil, refuse(err, "group")
	}
	if s.o.MaxGroupMembers > 0 && len(members) > s.o.MaxGroupMembers {
		return nil, refusal.New(connect.CodeFailedPrecondition, ReasonBound, "group")
	}
	return connect.NewResponse(&v1.GetGroupResponse{Group: group(g, members)}), nil
}

func (s *service) ListAccounts(ctx context.Context, _ *connect.Request[v1.ListAccountsRequest], out *connect.ServerStream[v1.ListAccountsResponse]) error {
	if err := s.lists(); err != nil {
		return err
	}
	people, err := s.d.People(ctx)
	if err != nil {
		return listRefuse(err)
	}
	for chunk := range slices.Chunk(people, accountsPerMessage) {
		m := &v1.ListAccountsResponse{}
		for _, p := range chunk {
			m.Accounts = append(m.Accounts, account(p))
		}
		if err := out.Send(m); err != nil {
			return err
		}
	}
	return nil
}

// listRefuse: a list has no subject, so nothing that goes wrong in it is an absence.
func listRefuse(err error) error {
	if errors.Is(err, ErrNoSuchPerson) || errors.Is(err, ErrNoSuchGroup) {
		return refusal.New(connect.CodeUnavailable, ReasonEngine, "")
	}
	return refuse(err, "")
}

func (s *service) ListGroups(ctx context.Context, _ *connect.Request[v1.ListGroupsRequest], out *connect.ServerStream[v1.ListGroupsResponse]) error {
	if err := s.lists(); err != nil {
		return err
	}
	groups, err := s.d.Groups(ctx)
	if err != nil {
		return listRefuse(err)
	}
	// A batch of groups is read at once and sent in the directory's order; the first failure ends the stream.
	for batch := range slices.Chunk(groups, groupReaders) {
		members, err := s.membersOf(ctx, batch)
		if err != nil {
			return listRefuse(err)
		}
		for i, g := range batch {
			rest := members[i]
			for {
				n := min(len(rest), membersPerMessage)
				if err := out.Send(&v1.ListGroupsResponse{Group: group(g, rest[:n])}); err != nil {
					return err
				}
				if rest = rest[n:]; len(rest) == 0 {
					break
				}
			}
		}
	}
	return nil
}

// membersOf reads the members of several groups at once. The first failure cancels the others.
func (s *service) membersOf(ctx context.Context, groups []Group) ([][]Member, error) {
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	out := make([][]Member, len(groups))
	done := make(chan struct{})
	for i, g := range groups {
		go func() {
			defer func() { done <- struct{}{} }()
			members, err := s.d.Members(ctx, g.ID)
			if err != nil {
				cancel(err)
				return
			}
			out[i] = members
		}()
	}
	for range groups {
		<-done
	}
	if err := context.Cause(ctx); err != nil {
		return nil, err
	}
	return out, nil
}

func (s *service) ListGroupsOf(ctx context.Context, r *connect.Request[v1.ListGroupsOfRequest]) (*connect.Response[v1.ListGroupsOfResponse], error) {
	if err := s.lists(); err != nil {
		return nil, err
	}
	k, err := key(r.Msg.GetAccount(), "account")
	if err != nil {
		return nil, err
	}
	groups, err := s.d.GroupsOf(ctx, k)
	if err != nil {
		return nil, refuse(err, "account")
	}
	m := &v1.ListGroupsOfResponse{}
	for _, g := range groups {
		m.Groups = append(m.Groups, group(g, nil))
	}
	return connect.NewResponse(m), nil
}

func account(p Person) *v1.Account {
	state := v1.AccountState_ACCOUNT_STATE_ACTIVE
	if p.Suspended {
		state = v1.AccountState_ACCOUNT_STATE_SUSPENDED
	}
	return &v1.Account{
		Id: p.ID, State: state, Guest: p.Guest, Address: p.Email, Aliases: p.Aliases,
		GivenName: p.GivenName, FamilyName: p.FamilyName,
	}
}

var memberKinds = map[MemberKind]v1.MemberKind{
	KindPerson:   v1.MemberKind_MEMBER_KIND_ACCOUNT,
	KindGroup:    v1.MemberKind_MEMBER_KIND_GROUP,
	KindEveryone: v1.MemberKind_MEMBER_KIND_EVERYONE,
	KindOther:    v1.MemberKind_MEMBER_KIND_OTHER,
}

func group(g Group, members []Member) *v1.Group {
	out := &v1.Group{Id: g.ID, Address: g.Email, Name: g.Name}
	for _, m := range members {
		kind, ok := memberKinds[m.Kind]
		if !ok {
			kind = v1.MemberKind_MEMBER_KIND_OTHER
		}
		out.Members = append(out.Members, &v1.Member{Id: m.ID, Kind: kind, Address: m.Email})
	}
	return out
}
