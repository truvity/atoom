package postgres_test

// The driver's entry in a registry (record 0037): a Go host binds the PostgreSQL driver by name, in process, with no AWS setting, and the
// start holds it to the durability and the optional calls the host requires. These tests need the PostgreSQL of local_test.go.

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"

	"connectrpc.com/connect"

	"github.com/truvity/atoom/driver"
	storev1alpha1 "github.com/truvity/atoom/store/gen/atoom/store/v1alpha1"
	"github.com/truvity/atoom/store/gen/atoom/store/v1alpha1/storev1alpha1connect"
	"github.com/truvity/atoom/store/postgres"
)

func TestTheEntryBindsTheDriverByName(t *testing.T) {
	pool := localPool(t)
	schema := fmt.Sprintf("atoom_entry_%d_%d", os.Getpid(), schemaSeq.Add(1))
	t.Cleanup(func() { _, _ = pool.Exec(context.Background(), `DROP SCHEMA IF EXISTS "`+schema+`" CASCADE`) })

	reg := driver.NewRegistry[storev1alpha1connect.ItemServiceClient]()
	if err := reg.Add(postgres.Entry()); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	settings := driver.Settings{"dsn": os.Getenv("ATOOM_POSTGRES_DSN"), "schema": schema, "sweepInterval": "1m"}
	c, closeFn, err := reg.Open(ctx, "store-postgres", settings, driver.Require{Binding: "durable", Durability: driver.DurabilityStrict, TailLog: true, Counter: true})
	if err != nil {
		t.Fatal(err)
	}
	defer closeFn()
	// The binding works: a put and a get through the generated client.
	_, err = c.Transact(ctx, connect.NewRequest(&storev1alpha1.TransactRequest{
		Puts: []*storev1alpha1.Put{{Key: []byte("entry/a"), Value: []byte("v")}},
	}))
	if err != nil {
		t.Fatal(err)
	}
	got, err := c.Get(ctx, connect.NewRequest(&storev1alpha1.ItemGetRequest{Key: []byte("entry/a"), Linearizable: true}))
	if err != nil || string(got.Msg.GetItem().GetValue()) != "v" {
		t.Fatalf("get: %v %v", got, err)
	}
}

func TestTheEntryRefusesItsSettingsAtStart(t *testing.T) {
	reg := driver.NewRegistry[storev1alpha1connect.ItemServiceClient]()
	_ = reg.Add(postgres.Entry())
	ctx := context.Background()
	for name, s := range map[string]driver.Settings{
		"an unknown key":   {"dsn": "postgres://x", "dynamodbTable": "t"},
		"a bad duration":   {"dsn": "postgres://x", "retention": "soon"},
		"a retention cap":  {"dsn": "postgres://x", "retention": "9999h"},
		"a bad schema key": {"dsn": "postgres://x", "schema": 7},
	} {
		if _, _, err := reg.Open(ctx, "store-postgres", s, driver.Require{}); !errors.Is(err, driver.ErrSettings) {
			t.Errorf("%s: err = %v, want ErrSettings", name, err)
		}
	}
	_, _, err := reg.Open(ctx, "store-postgres", driver.Settings{"dsn": "postgres://x", "dynamodbTable": "t"}, driver.Require{})
	if err == nil || !strings.Contains(err.Error(), `"dynamodbTable"`) {
		t.Fatalf("the unknown key is not named: %v", err)
	}
}

func TestTheEntryIsUnreachableWhenThereIsNoServer(t *testing.T) {
	reg := driver.NewRegistry[storev1alpha1connect.ItemServiceClient]()
	_ = reg.Add(postgres.Entry())
	_, _, err := reg.Open(context.Background(), "store-postgres", driver.Settings{"dsn": "postgres://nobody@127.0.0.1:1/none?connect_timeout=1&sslmode=disable"}, driver.Require{})
	if !errors.Is(err, driver.ErrUnreachable) {
		t.Fatalf("err = %v, want ErrUnreachable", err)
	}
}
