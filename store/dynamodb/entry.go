package dynamodb

import (
	"context"

	"github.com/aws/aws-sdk-go-v2/config"
	awsdynamodb "github.com/aws/aws-sdk-go-v2/service/dynamodb"

	"github.com/truvity/atoom/common/call"
	"github.com/truvity/atoom/driver"
	atoomsocket "github.com/truvity/atoom/socket"
	"github.com/truvity/atoom/store/gen/atoom/store/v1alpha1/storev1alpha1connect"
)

// EntryName is the name of the driver's entry in a registry: the driver's id (docs/packages.md).
const EntryName = "store-dynamodb"

// EntrySettings are the settings of the entry (record 0037, rule 3); the keys are the json tags, and a key not listed is refused.
type EntrySettings struct {
	// Table is Options.Table; empty is DefaultTable. The table is the host's: the entry does not make it.
	Table string `json:"table"`
	// Region is the AWS region; empty is the SDK's default configuration (the environment, the shared files, the instance).
	Region string `json:"region"`
}

// Entry is the driver as a registry binds it (package driver, record 0037), in process: it makes the DynamoDB client from the SDK's
// default configuration (credentials, endpoint and the rest are the host's environment) and mounts the handler on an in-memory
// transport. It calls DynamoDB at no time before the first request, so it does not know whether the table is there: the host's
// deployment makes it, and `dynamodb check` verifies it.
func Entry() driver.Entry[storev1alpha1connect.ItemServiceClient] {
	return driver.Entry[storev1alpha1connect.ItemServiceClient]{
		Name: EntryName,
		Port: "store",
		Open: func(ctx context.Context, settings driver.Settings) (storev1alpha1connect.ItemServiceClient, func(), error) {
			s, err := driver.Decode[EntrySettings](settings)
			if err != nil {
				return nil, nil, err
			}
			var load []func(*config.LoadOptions) error
			if s.Region != "" {
				load = append(load, config.WithRegion(s.Region))
			}
			cfg, err := config.LoadDefaultConfig(ctx, load...)
			if err != nil {
				return nil, nil, err
			}
			svc, err := New(Options{DynamoDB: awsdynamodb.NewFromConfig(cfg), Table: s.Table})
			if err != nil {
				return nil, nil, driver.SettingsError("%v", err)
			}
			path, h := svc.Handler()
			hc, stop := atoomsocket.InProcess(path, h)
			return storev1alpha1connect.NewItemServiceClient(hc, "http://store", call.ClientOptions()...), stop, nil
		},
	}
}
