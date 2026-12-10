// Package postgres is the PostgreSQL driver of the item port of atoom, atoom.store.v1alpha1.ItemService: versioned items with an expiry,
// declared indexes and a change log, kept in five tables of one PostgreSQL schema. The Go module is github.com/truvity/atoom/store/postgres.
//
// It is a library and a thin main. The library is the Connect handler and the logic behind it: New takes a pgx pool and the name of the
// schema and returns a Service that a program mounts in process (Handler), or on a server the host provides (Run); RunSweeper frees
// expired items and trims the change log; Settings and Open make the pool from a connection string or explicit values with TLS client
// certificates; EnsureSchema and CheckSchema make and check the tables. The main (cmd/postgres) serves the library on a UNIX socket.
//
// How it maps the contract (record 0029, docs/design.md): an item is a row of items and its index entries rows of entries; a Transact is
// one READ COMMITTED transaction that first takes a transaction-scoped advisory lock for every key it names, in one sorted order, then
// checks the conditions on what it reads and writes; the change log's sequence is a counter in the meta row that a transaction raises
// when it writes a log row, so log rows commit in the order of their sequences; reads go to the primary, and a linearizable one is
// refused on a standby.
package postgres

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/truvity/atoom/store/gen/atoom/store/v1alpha1/storev1alpha1connect"
)

// Defaults of the sweeper and the log.
const (
	// DefaultSweepInterval is how often the sweeper runs.
	DefaultSweepInterval = 30 * time.Second
	// DefaultRetention is how long the change log keeps a row.
	DefaultRetention = time.Hour
	// MaxRetention is the longest retention the driver takes.
	MaxRetention = 7 * 24 * time.Hour
	// tailPoll is how often a TailLog stream looks for new rows.
	tailPoll = 200 * time.Millisecond
	// tailBatch is the most rows one look of a tail takes.
	tailBatch = 500
)

// Options are what the driver needs.
type Options struct {
	// Pool is the connection pool (Open makes one from Settings). Required. The host closes it.
	Pool *pgxpool.Pool
	// Schema is the PostgreSQL schema of the store's tables. Empty is DefaultSchema.
	Schema string
	// Caller names the caller of a call for the journal line of a refusal; none when nil. The host knows its callers.
	Caller func(context.Context) string
	// Logger receives every line the driver writes. nil means slog.Default(), read at each line; the host decides where the lines go.
	Logger *slog.Logger
	// IdempotencyKeys is the number N of the newest idempotency keys of an item that the driver keeps (record 0044): the add that records
	// a key past N removes the oldest of the item in the same statement, and never refuses for it. 0 is DefaultIdempotencyKeys; the most
	// is MaxIdempotencyKeys.
	IdempotencyKeys int
}

// DefaultIdempotencyKeys is the number of the newest idempotency keys of an item that the driver keeps when the host names none.
const DefaultIdempotencyKeys = 128

// MaxIdempotencyKeys is the most Options.IdempotencyKeys takes.
const MaxIdempotencyKeys = 4096

// Host is what a program that runs the driver provides.
type Host struct {
	// Serve serves the handler of the item service on the host's own listener until ctx ends, and returns nil when it ends so.
	Serve func(ctx context.Context, path string, h http.Handler) error
	// HandlerOptions are the Connect options of the handler: the read limit, the interceptors of the host.
	HandlerOptions []connect.HandlerOption
}

// Service implements the item port over the tables of one schema.
type Service struct {
	storev1alpha1connect.UnimplementedItemServiceHandler
	pool   *pgxpool.Pool
	t      tables
	caller func(context.Context) string
	logger *slog.Logger
	now    func() time.Time
	// idemKeys is how many idempotency keys of an item are kept (Options.IdempotencyKeys).
	idemKeys int
}

// New returns the service. It calls nothing: EnsureSchema makes the tables.
func New(opts Options) (*Service, error) {
	if opts.Pool == nil {
		return nil, errors.New("postgres: Options.Pool is required")
	}
	schema := opts.Schema
	if schema == "" {
		schema = DefaultSchema
	}
	if err := CheckSchemaName(schema); err != nil {
		return nil, err
	}
	idem := opts.IdempotencyKeys
	if idem == 0 {
		idem = DefaultIdempotencyKeys
	}
	if idem < 1 || idem > MaxIdempotencyKeys {
		return nil, fmt.Errorf("postgres: Options.IdempotencyKeys is %d, want 1 to %d", idem, MaxIdempotencyKeys)
	}
	return &Service{pool: opts.Pool, t: tablesOf(schema), caller: opts.Caller, logger: opts.Logger, now: time.Now, idemKeys: idem}, nil
}

// log is the logger of the driver: the host's Options.Logger, or slog.Default() read now when the host gave none.
func (s *Service) log() *slog.Logger {
	if s.logger != nil {
		return s.logger
	}
	return slog.Default()
}

// Handler returns the Connect handler of the item service, to mount on a server or an in-memory transport.
func (s *Service) Handler(opts ...connect.HandlerOption) (string, http.Handler) {
	return storev1alpha1connect.NewItemServiceHandler(s, opts...)
}

// Run serves the item port on the host's server until ctx ends. It makes the tables if they are absent and runs the sweeper beside the
// handler, every interval with the retention given (zero values are the defaults).
func Run(ctx context.Context, opts Options, sweep SweepOptions, host Host) error {
	if host.Serve == nil {
		return errors.New("postgres: the host has no Serve")
	}
	svc, err := New(opts)
	if err != nil {
		return err
	}
	if err := sweep.check(); err != nil {
		return err
	}
	if err := EnsureSchema(ctx, svc.pool, svc.t.schema); err != nil {
		return err
	}
	svc.log().Info("postgres item driver starting", "schema", svc.t.schema)
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		svc.RunSweeper(ctx, sweep)
	}()
	path, h := svc.Handler(host.HandlerOptions...)
	err = host.Serve(ctx, path, h)
	cancel()
	<-done
	return err
}
