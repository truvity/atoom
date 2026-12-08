package dynamodb_test

// The driver's entry in a registry (record 0037). It makes no call to AWS: the entry's client is made from the SDK's configuration and
// is not used until a request, and Capabilities is the driver's own answer.

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/truvity/atoom/driver"
	"github.com/truvity/atoom/store/dynamodb"
	"github.com/truvity/atoom/store/gen/atoom/store/v1alpha1/storev1alpha1connect"
)

func TestTheEntryBindsTheDriverByNameAndHoldsItToItsCapabilities(t *testing.T) {
	t.Setenv("AWS_ACCESS_KEY_ID", "test")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "test")
	reg := driver.NewRegistry[storev1alpha1connect.ItemServiceClient]()
	if err := reg.Add(dynamodb.Entry()); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	s := driver.Settings{"table": "atoom-test", "region": "eu-west-1"}
	_, closeFn, err := reg.Open(ctx, "store-dynamodb", s, driver.Require{Durability: driver.DurabilityStrict, Counter: true})
	if err != nil {
		t.Fatal(err)
	}
	closeFn()
	// DynamoDB keeps no change log the contract could use: a host that needs the log refuses it at start.
	_, _, err = reg.Open(ctx, "store-dynamodb", s, driver.Require{Binding: "watched", TailLog: true})
	if !errors.Is(err, driver.ErrRefused) || !strings.Contains(err.Error(), "declared tail_log false") {
		t.Fatalf("err = %v, want ErrRefused for tail_log", err)
	}
	if _, _, err = reg.Open(ctx, "store-dynamodb", driver.Settings{"tabel": "x"}, driver.Require{}); !errors.Is(err, driver.ErrSettings) {
		t.Fatalf("an unknown key: %v", err)
	}
	if _, _, err = reg.Open(ctx, "store-dynamodb", driver.Settings{"table": "x"}, driver.Require{}); !errors.Is(err, driver.ErrSettings) {
		t.Fatalf("a table name DynamoDB refuses: %v", err)
	}
}
