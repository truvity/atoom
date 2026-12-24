package directory_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"connectrpc.com/connect"

	"atoom.id/common/refusal"
	"atoom.id/directory"
	v1 "atoom.id/directory/gen/atoom/directory/v1alpha1"
	"atoom.id/directory/gen/atoom/directory/v1alpha1/directoryv1alpha1connect"
)

// large is a driver with more accounts and members than one message holds; only what a test needs is implemented.
type large struct {
	directory.Directory
	lists bool
	fail  error
}

func (d large) Info() directory.Info {
	return directory.Info{Directory: "test", AccountIDClaim: "sub", Lists: d.lists}
}

func (d large) People(context.Context) ([]directory.Person, error) {
	out := make([]directory.Person, 450)
	for i := range out {
		out[i].ID = strconv.Itoa(i)
	}
	return out, nil
}

func (d large) Groups(context.Context) ([]directory.Group, error) {
	out := make([]directory.Group, 20)
	for i := range out {
		out[i].ID = "g" + strconv.Itoa(i)
	}
	return out, nil
}

func (d large) Members(_ context.Context, key string) ([]directory.Member, error) {
	switch key {
	case "g1":
		return make([]directory.Member, 1201), nil
	case "g17":
		return nil, d.fail
	}
	return nil, nil
}

func (d large) Tenant(context.Context) (directory.Tenant, error) {
	return directory.Tenant{}, d.fail
}

func serve(t *testing.T, d directory.Directory) directoryv1alpha1connect.DirectoryServiceClient {
	t.Helper()
	return serveWith(t, d, directory.HandlerOptions{})
}

func serveWith(t *testing.T, d directory.Directory, o directory.HandlerOptions) directoryv1alpha1connect.DirectoryServiceClient {
	t.Helper()
	_, h := directory.NewHandler(d, o)
	return client(t, h)
}

func serveHandler(t *testing.T, s directoryv1alpha1connect.DirectoryServiceHandler) directoryv1alpha1connect.DirectoryServiceClient {
	t.Helper()
	_, h := directoryv1alpha1connect.NewDirectoryServiceHandler(s)
	return client(t, h)
}

func client(t *testing.T, h http.Handler) directoryv1alpha1connect.DirectoryServiceClient {
	t.Helper()
	s := httptest.NewServer(h)
	t.Cleanup(s.Close)
	return directoryv1alpha1connect.NewDirectoryServiceClient(s.Client(), s.URL)
}

func TestLongListsComeInSeveralMessagesAndJoin(t *testing.T) {
	c := serve(t, large{lists: true})
	accounts, err := directory.ReadAccounts(context.Background(), c)
	if err != nil || len(accounts) != 450 {
		t.Fatal(len(accounts), err)
	}
	groups, err := directory.ReadGroups(context.Background(), c)
	if err != nil || len(groups) != 20 || len(groups[1].GetMembers()) != 1201 || groups[1].GetId() != "g1" {
		t.Fatal(len(groups), err)
	}
}

// A failure after messages were sent leaves the reader with nothing, and a group that went away in between is not "absent".
func TestAFailureLateInAStreamIsNoAnswer(t *testing.T) {
	for _, fail := range []error{directory.ErrNoSuchGroup, directory.ErrUnavailable, errors.New("something else")} {
		c := serve(t, large{lists: true, fail: fail})
		groups, err := directory.ReadGroups(context.Background(), c)
		reason, _ := refusal.Reason(err)
		if groups != nil || connect.CodeOf(err) != connect.CodeUnavailable || reason != directory.ReasonEngine {
			t.Errorf("%v: %d groups, %v", fail, len(groups), err)
		}
	}
}

func TestListsThatAreNotServed(t *testing.T) {
	c := serve(t, large{})
	_, accounts := directory.ReadAccounts(context.Background(), c)
	_, groups := directory.ReadGroups(context.Background(), c)
	_, of := c.ListGroupsOf(context.Background(), connect.NewRequest(&v1.ListGroupsOfRequest{}))
	for i, err := range []error{accounts, groups, of} {
		reason, _ := refusal.Reason(err)
		if connect.CodeOf(err) != connect.CodeUnimplemented || reason != directory.ReasonRule {
			t.Errorf("%d: %v", i, err)
		}
	}
}

// A refusal carries no text of the driver's error.
func TestARefusalRepeatsNothingOfTheDriver(t *testing.T) {
	c := serve(t, large{fail: &directory.Error{Op: "read", Kind: directory.ErrNotAllowed, Message: "provider-text"}})
	_, err := c.GetTenant(context.Background(), connect.NewRequest(&v1.GetTenantRequest{}))
	if reason, _ := refusal.Reason(err); reason != directory.ReasonDenied || connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatal(err)
	}
	var e *connect.Error
	if !errors.As(err, &e) || e.Message() == "" || errors.Is(err, directory.ErrNotAllowed) {
		t.Fatal(err)
	}
}
