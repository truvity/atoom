package awskms_test

// The driver's entry in a registry (record 0037). It makes no call to AWS: the entry's client is made from the SDK's configuration and
// is not used until a key is needed, and Capabilities is the driver's own answer.

import (
	"context"
	"errors"
	"testing"

	"github.com/truvity/atoom/driver"
	"github.com/truvity/atoom/key/awskms"
	"github.com/truvity/atoom/key/gen/atoom/key/v1alpha1/keyv1alpha1connect"
	"github.com/truvity/atoom/key/purpose"
)

func TestTheEntryBindsTheDriverByNameAndHoldsItToItsPurposes(t *testing.T) {
	t.Setenv("AWS_ACCESS_KEY_ID", "test")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "test")
	reg := driver.NewRegistry[keyv1alpha1connect.KeyStoreServiceClient]()
	if err := reg.Add(awskms.Entry()); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	s := driver.Settings{
		"region":      "eu-west-1",
		"aliasPrefix": "installation-a",
		"purposes":    []purpose.Declaration{{Name: "assertion", Algorithm: purpose.ES256, Operations: []purpose.Operation{purpose.Sign}}},
	}
	_, closeFn, err := reg.Open(ctx, "key-awskms", s, driver.Require{Purposes: []string{"assertion"}})
	if err != nil {
		t.Fatal(err)
	}
	closeFn()
	if _, _, err = reg.Open(ctx, "key-awskms", s, driver.Require{Purposes: []string{"assertion", "other"}}); !errors.Is(err, driver.ErrRefused) {
		t.Fatalf("a purpose the driver was not declared: %v", err)
	}
	// An attestation is what KMS cannot give.
	if _, _, err = reg.Open(ctx, "key-awskms", s, driver.Require{Attests: true}); !errors.Is(err, driver.ErrRefused) {
		t.Fatalf("attestation: %v", err)
	}
	if _, _, err = reg.Open(ctx, "key-awskms", driver.Settings{"region": "eu-west-1"}, driver.Require{}); !errors.Is(err, driver.ErrSettings) {
		t.Fatalf("no purposes: %v", err)
	}
	if _, _, err = reg.Open(ctx, "key-awskms", driver.Settings{"purposes": s["purposes"], "alias": "x"}, driver.Require{}); !errors.Is(err, driver.ErrSettings) {
		t.Fatalf("an unknown key: %v", err)
	}
}
