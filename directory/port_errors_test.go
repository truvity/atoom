package directory_test

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"

	"connectrpc.com/connect"

	"atoom.id/common/refusal"
	"atoom.id/directory"
	v1 "atoom.id/directory/gen/atoom/directory/v1alpha1"
	"atoom.id/directory/gen/atoom/directory/v1alpha1/directoryv1alpha1connect"
)

// failing is a driver whose every call fails the same way; with no error its members are a panic.
type failing struct{ err error }

func (failing) Info() directory.Info {
	return directory.Info{Directory: "test", AccountIDClaim: "sub", Lists: true}
}

func (d failing) Tenant(context.Context) (directory.Tenant, error) { return directory.Tenant{}, d.err }

func (d failing) People(context.Context) ([]directory.Person, error) { return nil, d.err }

func (d failing) Person(context.Context, string) (directory.Person, error) {
	return directory.Person{}, d.err
}

func (d failing) Groups(context.Context) ([]directory.Group, error) {
	if d.err == nil {
		return []directory.Group{{ID: "g"}}, nil
	}
	return nil, d.err
}

func (d failing) Group(context.Context, string) (directory.Group, error) {
	return directory.Group{}, d.err
}

func (d failing) Members(context.Context, string) ([]directory.Member, error) {
	panic("text of the panic")
}

func (d failing) GroupsOf(context.Context, string) ([]directory.Group, error) { return nil, d.err }

// calls makes every call of the port and gives each one's error.
func calls(c directoryv1alpha1connect.DirectoryServiceClient) (ofTheDirectory, ofOneThing map[string]error) {
	ctx := context.Background()
	ref := &v1.Ref{By: &v1.Ref_Id{Id: "x"}}
	_, tenant := c.GetTenant(ctx, connect.NewRequest(&v1.GetTenantRequest{}))
	_, accounts := directory.ReadAccounts(ctx, c)
	_, groups := directory.ReadGroups(ctx, c)
	_, account := c.GetAccount(ctx, connect.NewRequest(&v1.GetAccountRequest{Account: ref}))
	_, group := c.GetGroup(ctx, connect.NewRequest(&v1.GetGroupRequest{Group: ref}))
	_, of := c.ListGroupsOf(ctx, connect.NewRequest(&v1.ListGroupsOfRequest{Account: ref}))
	return map[string]error{"GetTenant": tenant, "ListAccounts": accounts, "ListGroups": groups},
		map[string]error{"GetAccount": account, "GetGroup": group, "ListGroupsOf": of}
}

func is(err error, code connect.Code, reason string) bool {
	got, _ := refusal.Reason(err)
	return connect.CodeOf(err) == code && got == reason
}

// A request the provider calls wrong is the caller's fault only where the caller named something.
func TestOnlyAReadOfOneThingIsRefusedAsSchema(t *testing.T) {
	invalid := &directory.Error{Op: "read", Status: 400, Code: "invalid", Kind: directory.ErrInvalid}
	lists, one := calls(serve(t, failing{invalid}))
	for name, err := range lists {
		if !is(err, connect.CodeUnavailable, directory.ReasonEngine) {
			t.Errorf("%s: %v, want engine", name, err)
		}
	}
	for name, err := range one {
		if !is(err, connect.CodeInvalidArgument, directory.ReasonSchema) {
			t.Errorf("%s: %v, want schema", name, err)
		}
	}
	// A 400 that is not in the provider's own format, from a proxy for one, says nothing about the request.
	lists, one = calls(serve(t, failing{&directory.Error{Op: "read", Status: 400}}))
	for _, m := range []map[string]error{lists, one} {
		for name, err := range m {
			if !is(err, connect.CodeUnavailable, directory.ReasonEngine) {
				t.Errorf("%s: %v, want engine", name, err)
			}
		}
	}
}

// heard collects what OnError is told.
type heard struct {
	mu   sync.Mutex
	errs map[string]error
}

func (h *heard) serve(t *testing.T, d directory.Directory) directoryv1alpha1connect.DirectoryServiceClient {
	t.Helper()
	h.errs = map[string]error{}
	return serveWith(t, d, directory.HandlerOptions{OnError: func(_ context.Context, procedure string, err error) {
		h.mu.Lock()
		defer h.mu.Unlock()
		h.errs[procedure[strings.LastIndex(procedure, "/")+1:]] = err
	}})
}

func TestTheHostIsToldTheDriversError(t *testing.T) {
	cause := errors.New("cause-with-a-credential")
	var h heard
	calls(h.serve(t, failing{&directory.Error{Op: "read", Code: "forbidden", Kind: directory.ErrNotAllowed, Err: cause}}))
	if len(h.errs) != 6 {
		t.Fatalf("told of %d calls, want 6: %v", len(h.errs), h.errs)
	}
	for name, err := range h.errs {
		var e *directory.Error
		if !errors.Is(err, directory.ErrNotAllowed) || !errors.As(err, &e) || e.Code != "forbidden" || errors.Is(err, cause) ||
			strings.Contains(err.Error(), "credential") {
			t.Errorf("%s: %v", name, err)
		}
	}
	// An error of no kind may say anything: nothing of it is handed on.
	calls(h.serve(t, failing{errors.New("cause-with-a-credential")}))
	for name, err := range h.errs {
		if err == nil || strings.Contains(err.Error(), "credential") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// The members of the groups of a list are read on goroutines of the port's own, where net/http recovers nothing.
func TestAPanicInAListOfGroupsIsARefusal(t *testing.T) {
	var h heard
	_, err := directory.ReadGroups(context.Background(), h.serve(t, failing{}))
	if !is(err, connect.CodeUnavailable, directory.ReasonEngine) {
		t.Fatal(err)
	}
	if got := h.errs["ListGroups"]; got == nil || strings.Contains(got.Error(), "text of the panic") {
		t.Fatal(got)
	}
}

func TestAbsentNeedsTheReason(t *testing.T) {
	_, one := calls(serve(t, failing{directory.ErrNoSuchPerson}))
	if !directory.IsAbsent(one["GetAccount"]) {
		t.Error(one["GetAccount"])
	}
	// A route that is not there is not_found too, and says nothing about an account.
	for _, err := range []error{connect.NewError(connect.CodeNotFound, errors.New("no such route")), directory.ErrNoSuchPerson, nil} {
		if directory.IsAbsent(err) {
			t.Error(err)
		}
	}
}

// garbled answers lists with messages that a reader must not take.
type garbled struct {
	directoryv1alpha1connect.UnimplementedDirectoryServiceHandler
	account *v1.Account
	group   *v1.ListGroupsResponse
}

func (g garbled) ListAccounts(_ context.Context, _ *connect.Request[v1.ListAccountsRequest], out *connect.ServerStream[v1.ListAccountsResponse]) error {
	return out.Send(&v1.ListAccountsResponse{Accounts: []*v1.Account{g.account}})
}

func (g garbled) ListGroups(_ context.Context, _ *connect.Request[v1.ListGroupsRequest], out *connect.ServerStream[v1.ListGroupsResponse]) error {
	return out.Send(g.group)
}

func TestTheReadHelpersRefuseAMessageThatSaysNothing(t *testing.T) {
	for name, g := range map[string]garbled{
		"no group, no state": {account: &v1.Account{Id: "1"}, group: &v1.ListGroupsResponse{}},
		"no id":              {account: &v1.Account{State: v1.AccountState_ACCOUNT_STATE_ACTIVE}, group: &v1.ListGroupsResponse{Group: &v1.Group{}}},
	} {
		c := serveHandler(t, g)
		if accounts, err := directory.ReadAccounts(context.Background(), c); err == nil || accounts != nil {
			t.Errorf("%s: accounts %v, %v", name, accounts, err)
		}
		if groups, err := directory.ReadGroups(context.Background(), c); err == nil || groups != nil {
			t.Errorf("%s: groups %v, %v", name, groups, err)
		}
	}
}
