// Command postgres is the thin main of the PostgreSQL item driver: it serves the item port over the tables of one PostgreSQL schema, on a
// UNIX socket, and does nothing else. The library (github.com/truvity/atoom/store/postgres) is the driver; a Go program that needs the
// driver inside its own process links the library instead and needs no socket.
//
//	postgres serve --socket PATH [connection] [--schema NAME] [--sweep-interval 30s] [--changelog-retention 1h]
//	               [--allow-uid UID]... [--allow-any-uid] [--socket-gid GID] [--socket-mode MODE]
//	postgres create-schema [connection] [--schema NAME]
//	postgres check [connection] [--schema NAME]
//	postgres schema [--schema NAME]
//	postgres version  (also --version)
//
// The connection is --dsn (a libpq connection string; without it the libpq environment variables PGHOST, PGSSLMODE and the others),
// and the explicit values that replace what it says: --host, --port, --database, --user, --password-file, and TLS with --tls-ca,
// --tls-cert, --tls-key and --tls-server-name (verify-full; the certificate and the key are read again at each new connection). serve waits
// up to a minute for the server, makes the tables if they are absent, serves the contract on the socket and sweeps until SIGINT or
// SIGTERM. create-schema makes the tables and checks them; check checks them (exit 3 when the server or the tables are not right); schema
// prints the SQL that makes them, for a host whose driver role may not create tables. The socket is guarded
// (github.com/truvity/atoom/socket, docs/socket-guard.md): mode 0600 and the uid of the process by default. The exit status is 0 on
// success, 1 on a failure, 2 on a usage error, 3 when check finds the store not right.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"runtime/debug"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	atoomsocket "github.com/truvity/atoom/socket"
	"github.com/truvity/atoom/store/postgres"
)

// version is stamped at build time (-ldflags "-X main.version=..."); a build without it reports the module version.
var version = ""

// startWait is how long serve waits for the server.
var startWait = time.Minute

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		_, _ = fmt.Fprintln(stderr, "usage: postgres serve|create-schema|check|schema|version")
		return 2
	}
	switch args[0] {
	case "version", "--version":
		_, _ = fmt.Fprintln(stdout, versionString())
		return 0
	case "serve":
		return serve(args[1:], stderr)
	case "create-schema":
		return schemaCmd(args[1:], stderr, true)
	case "check":
		return schemaCmd(args[1:], stderr, false)
	case "schema":
		return printSchema(args[1:], stdout, stderr)
	default:
		_, _ = fmt.Fprintf(stderr, "postgres: unknown command %q (serve, create-schema, check, schema or version)\n", args[0])
		return 2
	}
}

func versionString() string {
	if version != "" {
		return version
	}
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" {
		return bi.Main.Version
	}
	return "(devel)"
}

// connFlags are the flags of the connection, shared by serve, create-schema and check.
type connFlags struct {
	s      postgres.Settings
	port   uint
	schema string
}

func (c *connFlags) register(fs *flag.FlagSet) {
	fs.StringVar(&c.s.DSN, "dsn", "", "a libpq connection string (keyword/value or URL); empty reads PGHOST and the other libpq variables")
	fs.StringVar(&c.s.Host, "host", "", "the server's host, replacing the connection string's")
	fs.UintVar(&c.port, "port", 0, "the server's port, replacing the connection string's")
	fs.StringVar(&c.s.Database, "database", "", "the database, replacing the connection string's")
	fs.StringVar(&c.s.User, "user", "", "the role to connect as, replacing the connection string's")
	fs.StringVar(&c.s.PasswordFile, "password-file", "", "a file holding the password, read at each new connection")
	fs.StringVar(&c.s.TLSCA, "tls-ca", "", "the PEM file of the server's certificate authority: TLS with the server's certificate and name verified")
	fs.StringVar(&c.s.TLSCert, "tls-cert", "", "the PEM file of the client certificate (needs --tls-ca and --tls-key)")
	fs.StringVar(&c.s.TLSKey, "tls-key", "", "the PEM file of the client certificate's key")
	fs.StringVar(&c.s.TLSServerName, "tls-server-name", "", "the name the server's certificate must hold; empty is the host")
	fs.StringVar(&c.schema, "schema", postgres.DefaultSchema, "the PostgreSQL schema of the store's tables")
}

func (c *connFlags) settings() (postgres.Settings, error) {
	if c.port > 65535 {
		return c.s, errors.New("--port: at most 65535")
	}
	c.s.Port = uint16(c.port)
	return c.s, postgres.CheckSchemaName(c.schema)
}

func printSchema(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("postgres schema", flag.ContinueOnError)
	fs.SetOutput(stderr)
	schema := fs.String("schema", postgres.DefaultSchema, "the PostgreSQL schema of the store's tables")
	epoch := fs.Int64("epoch", 0, "the epoch of the log the SQL makes; 0 draws a random one")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		return 2
	}
	sql, err := postgres.SchemaScript(*schema, *epoch)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "postgres schema:", err)
		return 2
	}
	_, _ = fmt.Fprint(stdout, sql)
	return 0
}

// schemaCmd makes the tables (create-schema) or checks them (check).
func schemaCmd(args []string, stderr io.Writer, create bool) int {
	name := "postgres check"
	if create {
		name = "postgres create-schema"
	}
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	var c connFlags
	c.register(fs)
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		return 2
	}
	s, err := c.settings()
	if err != nil {
		_, _ = fmt.Fprintln(stderr, name+":", err)
		return 2
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	pool, err := postgres.Open(ctx, s)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, name+":", err)
		return 1
	}
	defer pool.Close()
	if create {
		err = postgres.EnsureSchema(ctx, pool, c.schema)
	} else {
		err = postgres.CheckSchema(ctx, pool, c.schema)
	}
	if err != nil {
		_, _ = fmt.Fprintln(stderr, name+":", err)
		if create {
			return 1
		}
		return 3
	}
	return 0
}

func serve(args []string, stderr io.Writer) int {
	fs := flag.NewFlagSet("postgres serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var guard atoomsocket.Flags
	guard.Register(fs)
	var c connFlags
	c.register(fs)
	socket := fs.String("socket", "", "the UNIX socket to serve on (required)")
	interval := fs.Duration("sweep-interval", postgres.DefaultSweepInterval, "how often the sweeper frees expired items and trims the change log")
	retention := fs.Duration("changelog-retention", postgres.DefaultRetention, "how long the change log keeps a row (at most 168h)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *socket == "" || fs.NArg() != 0 {
		_, _ = fmt.Fprintln(stderr, "postgres serve: --socket is required")
		return 2
	}
	if *interval <= 0 || *retention <= 0 || *retention > postgres.MaxRetention {
		_, _ = fmt.Fprintln(stderr, "postgres serve: --sweep-interval must be above 0, and --changelog-retention above 0 and at most 168h")
		return 2
	}
	s, err := c.settings()
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "postgres serve:", err)
		return 2
	}
	cfg, err := guard.Config(*socket)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "postgres serve:", err)
		return 2
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	pool, err := postgres.Open(ctx, s)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "postgres:", err)
		return 1
	}
	defer pool.Close()
	if err := waitForServer(ctx, pool, c.schema, stderr); err != nil {
		_, _ = fmt.Fprintln(stderr, "postgres:", err)
		return 1
	}
	host := postgres.Host{Serve: func(ctx context.Context, path string, h http.Handler) error {
		return atoomsocket.Serve(ctx, cfg, path, h)
	}}
	opts := postgres.Options{Pool: pool, Schema: c.schema}
	sweep := postgres.SweepOptions{Interval: *interval, Retention: *retention}
	if err := postgres.Run(ctx, opts, sweep, host); err != nil {
		_, _ = fmt.Fprintln(stderr, "postgres:", err)
		return 1
	}
	return 0
}

// waitForServer makes the tables, trying again every second for startWait: a driver that starts with its database may begin first.
func waitForServer(ctx context.Context, pool *pgxpool.Pool, schema string, stderr io.Writer) error {
	return postgres.EnsureSchemaWithin(ctx, pool, schema, startWait, func(err error) {
		_, _ = fmt.Fprintln(stderr, "postgres: the server is not ready; trying again:", err)
	})
}
