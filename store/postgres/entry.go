package postgres

import (
	"context"
	"time"

	"github.com/truvity/atoom/common/call"
	"github.com/truvity/atoom/driver"
	atoomsocket "github.com/truvity/atoom/socket"
	"github.com/truvity/atoom/store/gen/atoom/store/v1alpha1/storev1alpha1connect"
)

// EntryName is the name of the driver's entry in a registry: the driver's id (docs/packages.md).
const EntryName = "store-postgres"

// EntrySettings are the settings of the entry (record 0037, rule 3); the keys are the json tags, and a key not listed is refused. They
// are Settings (how to reach PostgreSQL), the schema and the sweeper's two values; durations are text such as "30s".
type EntrySettings struct {
	// DSN, Host, Port, Database, User, PasswordFile, TLSCA, TLSCert, TLSKey, TLSServerName and MaxConns are the fields of Settings.
	DSN           string `json:"dsn"`
	Host          string `json:"host"`
	Port          uint16 `json:"port"`
	Database      string `json:"database"`
	User          string `json:"user"`
	PasswordFile  string `json:"passwordFile"`
	TLSCA         string `json:"tlsCa"`
	TLSCert       string `json:"tlsCert"`
	TLSKey        string `json:"tlsKey"`
	TLSServerName string `json:"tlsServerName"`
	MaxConns      int32  `json:"maxConns"`
	// Schema is Options.Schema; empty is DefaultSchema.
	Schema string `json:"schema"`
	// SweepInterval and Retention are SweepOptions.Interval and Retention as durations ("30s", "1h"); empty is the default.
	SweepInterval string `json:"sweepInterval"`
	Retention     string `json:"retention"`
}

// Entry is the driver as a registry binds it (package driver, record 0037), in process, as Run serves it: it makes the pool, makes the
// tables if they are absent, runs the sweeper beside the handler and mounts the handler on an in-memory transport. The returned close
// stops the sweeper and the transport and closes the pool. Nothing here asks for DynamoDB or any AWS setting.
func Entry() driver.Entry[storev1alpha1connect.ItemServiceClient] {
	return driver.Entry[storev1alpha1connect.ItemServiceClient]{
		Name: EntryName,
		Port: "store",
		Open: openEntry,
	}
}

func openEntry(ctx context.Context, settings driver.Settings) (storev1alpha1connect.ItemServiceClient, func(), error) {
	s, err := driver.Decode[EntrySettings](settings)
	if err != nil {
		return nil, nil, err
	}
	var sweep SweepOptions
	for _, d := range []struct {
		name, text string
		to         *time.Duration
	}{{"sweepInterval", s.SweepInterval, &sweep.Interval}, {"retention", s.Retention, &sweep.Retention}} {
		if d.text == "" {
			continue
		}
		v, err := time.ParseDuration(d.text)
		if err != nil {
			return nil, nil, driver.SettingsError("%s is not a duration", d.name)
		}
		*d.to = v
	}
	if err := sweep.check(); err != nil {
		return nil, nil, driver.SettingsError("%v", err)
	}
	pool, err := Open(ctx, Settings{DSN: s.DSN, Host: s.Host, Port: s.Port, Database: s.Database, User: s.User, PasswordFile: s.PasswordFile,
		TLSCA: s.TLSCA, TLSCert: s.TLSCert, TLSKey: s.TLSKey, TLSServerName: s.TLSServerName, MaxConns: s.MaxConns})
	if err != nil {
		return nil, nil, err
	}
	svc, err := New(Options{Pool: pool, Schema: s.Schema})
	if err != nil {
		pool.Close()
		return nil, nil, err
	}
	if err := EnsureSchema(ctx, pool, svc.t.schema); err != nil {
		pool.Close()
		return nil, nil, err
	}
	sweepCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	done := make(chan struct{})
	go func() {
		defer close(done)
		svc.RunSweeper(sweepCtx, sweep)
	}()
	path, h := svc.Handler()
	hc, stop := atoomsocket.InProcess(path, h)
	closeFn := func() {
		stop()
		cancel()
		<-done
		pool.Close()
	}
	return storev1alpha1connect.NewItemServiceClient(hc, "http://store", call.ClientOptions()...), closeFn, nil
}
