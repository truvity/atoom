package software_test

// The driver's entry in a registry (record 0037): a Go host binds the software key driver by name, with no AWS setting, and the start
// holds it to the purposes the host requires.

import (
	"context"
	"errors"
	"strings"
	"testing"

	"connectrpc.com/connect"

	"github.com/truvity/atoom/driver"
	keyv1alpha1 "github.com/truvity/atoom/key/gen/atoom/key/v1alpha1"
	"github.com/truvity/atoom/key/gen/atoom/key/v1alpha1/keyv1alpha1connect"
	"github.com/truvity/atoom/key/purpose"
	"github.com/truvity/atoom/key/software"
)

func entrySettings(t *testing.T) driver.Settings {
	t.Helper()
	return driver.Settings{
		"stateDir": shortDir(t),
		"purposes": []purpose.Declaration{{Name: "assertion", Algorithm: purpose.ES256, Operations: []purpose.Operation{purpose.Sign}}},
	}
}

func TestTheEntryBindsTheDriverByName(t *testing.T) {
	reg := driver.NewRegistry[keyv1alpha1connect.KeyStoreServiceClient]()
	if err := reg.Add(software.Entry()); err != nil {
		t.Fatal(err)
	}
	if got := reg.Names(); len(got) != 1 || got[0] != "key-software" {
		t.Fatalf("Names = %v", got)
	}
	ctx := context.Background()
	c, closeFn, err := reg.Open(ctx, "key-software", entrySettings(t), driver.Require{Binding: "assertions", Purposes: []string{"assertion"}})
	if err != nil {
		t.Fatal(err)
	}
	defer closeFn()
	res, err := c.Ensure(ctx, connect.NewRequest(&keyv1alpha1.EnsureRequest{Purpose: "assertion", Algorithm: purpose.ES256}))
	if err != nil {
		t.Fatal(err)
	}
	if !res.Msg.GetCreated() || len(res.Msg.GetSpkiDer()) == 0 {
		t.Fatalf("Ensure made no key: %v", res.Msg)
	}
}

func TestTheEntryRefusesAMissingPurposeAtStart(t *testing.T) {
	reg := driver.NewRegistry[keyv1alpha1connect.KeyStoreServiceClient]()
	_ = reg.Add(software.Entry())
	_, _, err := reg.Open(context.Background(), "key-software", entrySettings(t), driver.Require{Binding: "sessions", Purposes: []string{"assertion", "wrapping"}})
	if !errors.Is(err, driver.ErrRefused) {
		t.Fatalf("err = %v, want ErrRefused", err)
	}
	for _, w := range []string{`key "key-software"`, `binding "sessions"`, "[assertion, wrapping]", "[assertion]"} {
		if !strings.Contains(err.Error(), w) {
			t.Errorf("%q lacks %q", err, w)
		}
	}
}

func TestTheEntryRefusesItsSettingsStrictly(t *testing.T) {
	reg := driver.NewRegistry[keyv1alpha1connect.KeyStoreServiceClient]()
	_ = reg.Add(software.Entry())
	ctx := context.Background()
	s := entrySettings(t)
	s["state_dir"] = "/x"
	if _, _, err := reg.Open(ctx, "key-software", s, driver.Require{}); !errors.Is(err, driver.ErrSettings) || !strings.Contains(err.Error(), `"state_dir"`) {
		t.Fatalf("an unknown key: %v", err)
	}
	if _, _, err := reg.Open(ctx, "key-software", driver.Settings{"stateDir": shortDir(t)}, driver.Require{}); !errors.Is(err, driver.ErrSettings) {
		t.Fatalf("no purposes: %v", err)
	}
}
