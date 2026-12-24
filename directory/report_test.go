package directory_test

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"syscall"
	"testing"

	"connectrpc.com/connect"

	"atoom.id/directory"
	v1 "atoom.id/directory/gen/atoom/directory/v1alpha1"
)

// The host is told what an operator needs, and nothing that names somebody: no provider's message, no cause's text.
func TestWhatTheHostIsToldIsSafeAndUseful(t *testing.T) {
	const private = "bob@example.com"
	silent := func(cause error) error {
		return &directory.Error{
			Op: "read", Class: "no answer", Message: "no answer about " + private, Kind: directory.ErrUnavailable,
			Err: &url.Error{Op: "Get", URL: "https://api.example/users/" + private + "?token=secret", Err: cause},
		}
	}
	for name, c := range map[string]struct {
		err  error
		want []string
	}{
		"DNS": {silent(&net.DNSError{Err: "no such host", Name: private}), []string{"no answer", "DNS"}},
		"TLS": {silent(x509.UnknownAuthorityError{}), []string{"TLS"}},
		"refused connection": {
			silent(&net.OpError{Op: "dial", Err: syscall.ECONNREFUSED}), []string{"connection refused"},
		},
		"timeout": {silent(context.DeadlineExceeded), []string{"timeout"}},
		"the provider's refusal": {
			&directory.Error{Op: "read", Status: 403, Code: "Authorization_RequestDenied", Message: "no access for " + private, Kind: directory.ErrNotAllowed},
			[]string{"403", "Authorization_RequestDenied"},
		},
		"a code that is no code": {
			&directory.Error{Op: "read", Status: 400, Code: private, Kind: directory.ErrInvalid}, []string{"400"},
		},
		"a token source of no kind": {
			&directory.Error{
				Op: "read", Class: "the token source failed", Message: "the token source failed",
				Err: errors.New("AADSTS700016: application was not found for " + private + " secret"),
			},
			[]string{"the token source failed", "AADSTS700016"},
		},
		"an error of no kind": {fmt.Errorf("AADSTS50034 %s secret", private), []string{"AADSTS50034", "the driver failed"}},
	} {
		var h heard
		calls(h.serve(t, failing{c.err}))
		got := h.errs["GetAccount"]
		if got == nil {
			t.Fatalf("%s: not told", name)
		}
		for _, w := range c.want {
			if !strings.Contains(got.Error(), w) {
				t.Errorf("%s: %q lacks %q", name, got, w)
			}
		}
		for _, secret := range []string{private, "secret", "api.example"} {
			if strings.Contains(got.Error(), secret) {
				t.Errorf("%s: %q holds %q", name, got, secret)
			}
		}
		var e *directory.Error
		if errors.As(got, &e) && (e.Err != nil || strings.Contains(e.Message+e.Code+e.Class, private)) {
			t.Errorf("%s: %+v", name, e)
		}
	}
}

// panicking is a driver whose every call panics.
type panicking struct{ failing }

func (panicking) Tenant(context.Context) (directory.Tenant, error)   { panic("text of the panic") }
func (panicking) People(context.Context) ([]directory.Person, error) { panic("text of the panic") }
func (panicking) Person(context.Context, string) (directory.Person, error) {
	panic("text of the panic")
}
func (panicking) Groups(context.Context) ([]directory.Group, error)      { panic("text of the panic") }
func (panicking) Group(context.Context, string) (directory.Group, error) { panic("text of the panic") }
func (panicking) GroupsOf(context.Context, string) ([]directory.Group, error) {
	panic("text of the panic")
}

func TestAPanicOfTheDriverIsARefusalAndIsTold(t *testing.T) {
	var h heard
	lists, one := calls(h.serve(t, panicking{}))
	for _, m := range []map[string]error{lists, one} {
		for name, err := range m {
			if !is(err, connect.CodeUnavailable, directory.ReasonEngine) {
				t.Errorf("%s: %v", name, err)
			}
			told := h.errs[name]
			var p *directory.PanicError
			if !errors.As(told, &p) || strings.Contains(told.Error(), "text of the panic") {
				t.Errorf("%s: told %v", name, told)
				continue
			}
			// The stack leads to where it panicked, and holds nothing of the value.
			if stack := string(p.Stack()); !strings.Contains(stack, "report_test.go") && !strings.Contains(stack, "port_errors_test.go") ||
				strings.Contains(stack, "text of the panic") {
				t.Errorf("%s: stack %s", name, stack)
			}
		}
	}
}

func TestAPanicOfTheHostsHookStillAnswers(t *testing.T) {
	hook := directory.HandlerOptions{OnError: func(context.Context, string, error) { panic("the hook") }}
	for _, d := range []directory.Directory{failing{directory.ErrUnavailable}, panicking{}} {
		lists, one := calls(serveWith(t, d, hook))
		for _, m := range []map[string]error{lists, one} {
			for name, err := range m {
				if !is(err, connect.CodeUnavailable, directory.ReasonEngine) {
					t.Errorf("%s: %v", name, err)
				}
			}
		}
	}
}

// found has the group and calls the request for its members wrong.
type found struct{ failing }

func (found) Group(context.Context, string) (directory.Group, error) {
	return directory.Group{ID: "g"}, nil
}

func (found) Members(context.Context, string) ([]directory.Member, error) {
	return nil, directory.ErrInvalid
}

func TestAWrongRequestForTheMembersOfAFoundGroupIsNotTheCallers(t *testing.T) {
	c := serve(t, found{})
	_, err := c.GetGroup(context.Background(), connect.NewRequest(&v1.GetGroupRequest{Group: &v1.Ref{By: &v1.Ref_Id{Id: "g"}}}))
	if !is(err, connect.CodeUnavailable, directory.ReasonEngine) {
		t.Fatal(err)
	}
}
