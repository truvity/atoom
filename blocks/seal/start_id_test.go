package seal_test

import (
	"context"
	"testing"

	"connectrpc.com/connect"

	sealv1alpha1 "github.com/truvity/atoom/blocks/seal/gen/atoom/seal/v1alpha1"
)

// Every start of the block has a start_id of its own, and Capabilities, SignWrapped and RevokeWrapped all answer it, so that a caller
// sees that the block was started again, and so lost the pairs it refused.
func TestEveryStartHasItsOwnStartID(t *testing.T) {
	startOf := func() string {
		e := startW(t, setup{purposes: wrappedOnly(nil)})
		caps, err := e.client.Capabilities(context.Background(), connect.NewRequest(&sealv1alpha1.CapabilitiesRequest{}))
		if err != nil {
			t.Fatal(err)
		}
		id := caps.Msg.GetStartId()
		p := e.mint(t, wsES256, "tenant-1", wGen)
		signed, err := e.signWrapped(p.request("x"))
		if err != nil {
			t.Fatal(err)
		}
		revoked, err := e.client.RevokeWrapped(context.Background(), connect.NewRequest(p.revokeRequest()))
		if err != nil {
			t.Fatal(err)
		}
		if id == "" || signed.GetStartId() != id || revoked.Msg.GetStartId() != id {
			t.Fatalf("Capabilities says %q, SignWrapped %q and RevokeWrapped %q, want one and the same", id, signed.GetStartId(), revoked.Msg.GetStartId())
		}
		return id
	}
	if a, b := startOf(), startOf(); a == b {
		t.Fatalf("two starts answer the same start_id %q", a)
	}
}
