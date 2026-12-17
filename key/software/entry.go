package software

import (
	"context"

	"github.com/truvity/atoom/common/call"
	"github.com/truvity/atoom/driver"
	"github.com/truvity/atoom/key/gen/atoom/key/v1alpha1/keyv1alpha1connect"
	"github.com/truvity/atoom/key/purpose"
	atoomsocket "github.com/truvity/atoom/socket"
)

// EntryName is the name of the driver's entry in a registry: the driver's id (docs/packages.md).
const EntryName = "key-software"

// EntrySettings are the settings of the entry (record 0037, rule 3); the keys are the json tags, and a key not listed is refused.
type EntrySettings struct {
	// StateDir is Options.StateDir. Required.
	StateDir string `json:"stateDir"`
	// Purposes is Options.Purposes: the host's declaration. Required.
	Purposes []purpose.Declaration `json:"purposes"`
	// LabRoot is Options.LabRoot: the lab root, for development and lab hosts only (record 0049). Off when absent.
	LabRoot bool `json:"labRoot"`
}

// Entry is the driver as a registry binds it (package driver, record 0037): it opens the state directory and mounts the handler in this
// process, on an in-memory transport, so that the host calls it through the generated client as it would a socket. The returned close
// stops the transport.
func Entry() driver.Entry[keyv1alpha1connect.KeyStoreServiceClient] {
	return driver.Entry[keyv1alpha1connect.KeyStoreServiceClient]{
		Name: EntryName,
		Port: "key",
		Open: func(_ context.Context, settings driver.Settings) (keyv1alpha1connect.KeyStoreServiceClient, func(), error) {
			s, err := driver.Decode[EntrySettings](settings)
			if err != nil {
				return nil, nil, err
			}
			if s.StateDir == "" || len(s.Purposes) == 0 {
				return nil, nil, driver.SettingsError("stateDir and purposes are required")
			}
			svc, err := New(Options{StateDir: s.StateDir, Purposes: s.Purposes, LabRoot: s.LabRoot})
			if err != nil {
				return nil, nil, err
			}
			path, h := svc.Handler()
			hc, stop := atoomsocket.InProcess(path, h)
			return keyv1alpha1connect.NewKeyStoreServiceClient(hc, "http://key", call.ClientOptions()...), stop, nil
		},
	}
}
