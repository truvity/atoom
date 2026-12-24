package directory

import (
	"context"
	"errors"
	"net/http"
	"runtime/debug"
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
	// OnError, when set, is told of every failure of the driver behind a refusal, which the port itself does not carry: for the
	// host's log. procedure is the call's (directoryv1alpha1connect.DirectoryServiceGetGroupProcedure). err matches the error kinds
	// of this package, and an [*Error] in it has the operation, the HTTP status, the provider's code (also a sign-in service's
	// code found in a token source's error) and a short class: the driver's own words and what went wrong with the connection
	// (DNS, TLS, connection refused, timeout). No provider's message and no cause's text is passed on. Code and Class are passed
	// on as whoever built the [*Error] wrote them: the drivers of this module, or a host's own [TokenSource], which must put no
	// token, credential or person's address in either. A panic of the driver is told too, as a [*PanicError] with the stack and
	// without the value of the panic. It runs on the goroutine of the call and must not block.
	//
	// The panic is recovered, so net/http logs nothing: a host that sets no OnError sees nothing of a failure or a panic.
	OnError func(ctx context.Context, procedure string, err error)
}

// report tells the host of a driver's failure, with the safe parts only.
func (s *service) report(ctx context.Context, procedure string, err error) {
	if s.o.OnError == nil {
		return
	}
	// The host's hook must not turn a refusal into a dropped connection.
	defer func() { _ = recover() }()
	s.o.OnError(ctx, procedure, scrub(err))
}

// NewHandler serves a driver as the port DirectoryService and returns the path and the handler. Join it to a client in one process
// with socket.InProcess, or serve it on a UNIX socket with socket.Serve.
func NewHandler(d Directory, o HandlerOptions) (string, http.Handler) {
	s := &service{d: d, o: o}
	// The last interceptor is the innermost: the host's own see the refusal that a panic becomes.
	options := append(slices.Clone(o.Connect), connect.WithInterceptors(recovery{s}))
	return directoryv1alpha1connect.NewDirectoryServiceHandler(s, options...)
}

// recovery turns a panic of the driver into the refusal that says the directory could not be asked, and tells the host.
type recovery struct{ s *service }

func (r recovery) recovered(ctx context.Context, procedure string, err *error) {
	switch p := recover(); p {
	case nil:
	case http.ErrAbortHandler:
		panic(p)
	default:
		r.s.report(ctx, procedure, &PanicError{stack: debug.Stack()})
		*err = refusal.New(connect.CodeUnavailable, ReasonEngine, "")
	}
}

func (r recovery) WrapUnary(next connect.UnaryFunc) connect.UnaryFunc {
	return func(ctx context.Context, request connect.AnyRequest) (response connect.AnyResponse, err error) {
		defer r.recovered(ctx, request.Spec().Procedure, &err)
		return next(ctx, request)
	}
}

func (r recovery) WrapStreamingClient(next connect.StreamingClientFunc) connect.StreamingClientFunc {
	return next
}

func (r recovery) WrapStreamingHandler(next connect.StreamingHandlerFunc) connect.StreamingHandlerFunc {
	return func(ctx context.Context, conn connect.StreamingHandlerConn) (err error) {
		defer r.recovered(ctx, conn.Spec().Procedure, &err)
		return next(ctx, conn)
	}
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
	return refusal.New(connect.CodeUnavailable, ReasonEngine, "")
}

// refuseRead is the refusal of a read of one thing.
func (s *service) refuseRead(ctx context.Context, procedure string, err error, field string) error {
	s.report(ctx, procedure, err)
	return refuse(err, field)
}

// refuseList is the refusal of a list and of the tenant. They ask about nothing the caller named, so nothing that goes wrong in
// them is an absence or a fault of the request.
func (s *service) refuseList(ctx context.Context, procedure string, err error) error {
	s.report(ctx, procedure, err)
	if errors.Is(err, ErrNoSuchPerson) || errors.Is(err, ErrNoSuchGroup) || errors.Is(err, ErrInvalid) {
		return refusal.New(connect.CodeUnavailable, ReasonEngine, "")
	}
	return refuse(err, "")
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
		return nil, s.refuseList(ctx, directoryv1alpha1connect.DirectoryServiceGetTenantProcedure, err)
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
		return nil, s.refuseRead(ctx, directoryv1alpha1connect.DirectoryServiceGetAccountProcedure, err, "account")
	}
	return connect.NewResponse(&v1.GetAccountResponse{Account: account(p)}), nil
}

func (s *service) GetGroup(ctx context.Context, r *connect.Request[v1.GetGroupRequest]) (*connect.Response[v1.GetGroupResponse], error) {
	k, err := key(r.Msg.GetGroup(), "group")
	if err != nil {
		return nil, err
	}
	const procedure = directoryv1alpha1connect.DirectoryServiceGetGroupProcedure
	g, err := s.d.Group(ctx, k)
	if err != nil {
		return nil, s.refuseRead(ctx, procedure, err, "group")
	}
	members, err := s.d.Members(ctx, g.ID)
	if err != nil {
		err = &about{id: g.ID, err: err}
		// The id is the directory's own: a driver that calls it wrong says nothing about the caller's request.
		if errors.Is(err, ErrInvalid) {
			return nil, s.refuseList(ctx, procedure, err)
		}
		return nil, s.refuseRead(ctx, procedure, err, "group")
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
		return s.refuseList(ctx, directoryv1alpha1connect.DirectoryServiceListAccountsProcedure, err)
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

func (s *service) ListGroups(ctx context.Context, _ *connect.Request[v1.ListGroupsRequest], out *connect.ServerStream[v1.ListGroupsResponse]) error {
	if err := s.lists(); err != nil {
		return err
	}
	const procedure = directoryv1alpha1connect.DirectoryServiceListGroupsProcedure
	groups, err := s.d.Groups(ctx)
	if err != nil {
		return s.refuseList(ctx, procedure, err)
	}
	// A batch of groups is read at once and sent in the directory's order; the first failure ends the stream.
	for batch := range slices.Chunk(groups, groupReaders) {
		members, err := s.membersOf(ctx, batch)
		if err != nil {
			return s.refuseList(ctx, procedure, err)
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
			// net/http recovers a panic of the call's own goroutine only: one here would end the host's process.
			defer func() {
				if recover() != nil {
					cancel(&about{id: g.ID, err: &PanicError{stack: debug.Stack()}})
				}
			}()
			members, err := s.d.Members(ctx, g.ID)
			if err != nil {
				cancel(&about{id: g.ID, err: err})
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
		return nil, s.refuseRead(ctx, directoryv1alpha1connect.DirectoryServiceListGroupsOfProcedure, err, "account")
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
