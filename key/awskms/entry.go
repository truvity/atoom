package awskms

import (
	"context"

	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/kms"

	"github.com/truvity/atoom/common/call"
	"github.com/truvity/atoom/driver"
	"github.com/truvity/atoom/key/gen/atoom/key/v1alpha1/keyv1alpha1connect"
	"github.com/truvity/atoom/key/purpose"
	atoomsocket "github.com/truvity/atoom/socket"
)

// EntryName is the name of the driver's entry in a registry: the driver's id (docs/packages.md).
const EntryName = "key-awskms"

// EntrySettings are the settings of the entry (record 0037, rule 3); the keys are the json tags, and a key not listed is refused.
type EntrySettings struct {
	// Purposes is Options.Purposes: the host's declaration. Required.
	Purposes []purpose.Declaration `json:"purposes"`
	// AliasPrefix, KeyIDs and CreateKeys are the fields of Options of the same names.
	AliasPrefix string            `json:"aliasPrefix"`
	KeyIDs      map[string]string `json:"keyIds"`
	CreateKeys  bool              `json:"createKeys"`
	// Region is the AWS region; empty is the SDK's default configuration (the environment, the shared files, the instance).
	Region string `json:"region"`
}

// Entry is the driver as a registry binds it (package driver, record 0037), in process: it makes the KMS client from the SDK's default
// configuration (credentials, endpoint and the rest are the host's environment) and mounts the handler on an in-memory transport. New
// calls nothing, so the start does not know whether the keys are there: the first call that needs a key looks it up. A host that binds
// it with a ROOT purpose that allows decrypt or encrypt, or a purpose that allows agree (the ECDH shared secret), sees key material in the
// clear in its own process, and hardens its own main first
// (github.com/truvity/atoom/common/harden, records 0049 and 0055); the entry does not.
func Entry() driver.Entry[keyv1alpha1connect.KeyStoreServiceClient] {
	return driver.Entry[keyv1alpha1connect.KeyStoreServiceClient]{
		Name: EntryName,
		Port: "key",
		Open: func(ctx context.Context, settings driver.Settings) (keyv1alpha1connect.KeyStoreServiceClient, func(), error) {
			s, err := driver.Decode[EntrySettings](settings)
			if err != nil {
				return nil, nil, err
			}
			if len(s.Purposes) == 0 {
				return nil, nil, driver.SettingsError("purposes are required")
			}
			var load []func(*config.LoadOptions) error
			if s.Region != "" {
				load = append(load, config.WithRegion(s.Region))
			}
			cfg, err := config.LoadDefaultConfig(ctx, load...)
			if err != nil {
				return nil, nil, err
			}
			svc, err := New(Options{KMS: kms.NewFromConfig(cfg), Purposes: s.Purposes, AliasPrefix: s.AliasPrefix, KeyIDs: s.KeyIDs, CreateKeys: s.CreateKeys})
			if err != nil {
				return nil, nil, driver.SettingsError("%v", err)
			}
			path, h := svc.Handler()
			hc, stop := atoomsocket.InProcess(path, h)
			return keyv1alpha1connect.NewKeyStoreServiceClient(hc, "http://key", call.ClientOptions()...), stop, nil
		},
	}
}
