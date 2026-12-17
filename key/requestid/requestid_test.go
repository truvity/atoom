package requestid_test

import (
	"errors"
	"fmt"
	"testing"

	"connectrpc.com/connect"

	"github.com/truvity/atoom/key/requestid"
)

func TestAttachAndOf(t *testing.T) {
	err := requestid.Attach(connect.NewError(connect.CodePermissionDenied, errors.New("denied")), "req-1")
	if got, ok := requestid.Of(fmt.Errorf("wrapped: %w", err)); !ok || got != "req-1" {
		t.Fatalf("Of = %q, %v", got, ok)
	}
	if got := err.Details()[0].Type(); got != "atoom.key.v1alpha1.StoreRequestInfo" {
		t.Fatalf("detail type = %q", got)
	}
}

func TestNothingToRead(t *testing.T) {
	plain := connect.NewError(connect.CodeInternal, errors.New("x"))
	if got := requestid.Attach(plain, ""); got != plain || len(plain.Details()) != 0 {
		t.Fatal("an empty identifier added a detail")
	}
	if _, ok := requestid.Of(plain); ok {
		t.Fatal("a refusal with no detail has an identifier")
	}
	if _, ok := requestid.Of(errors.New("x")); ok {
		t.Fatal("a plain error has an identifier")
	}
	if _, ok := requestid.Of(nil); ok {
		t.Fatal("nil has an identifier")
	}
	if requestid.Attach(nil, "x") != nil {
		t.Fatal("Attach of nil is not nil")
	}
}
