package postgres_test

// The refusals behind the driver's strict durability (record 0012), with no PostgreSQL: the driver refuses to start on a server that runs
// with fsync off or that is a standby, and refuses a linearizable read that reaches a standby. A test cannot put a shared server in either
// state, so these run against a listener that speaks enough of PostgreSQL's wire protocol (the startup, then simple queries) to answer
// the statements the driver sends with the settings a test picks. The pool is pgx's, set to the simple protocol; the driver is unchanged.
// Each refusal has a control: the same fake as a primary with fsync on, where the driver goes past the check.

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgproto3"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/truvity/atoom/common/refusal"
	atoomsocket "github.com/truvity/atoom/socket"
	storev1alpha1 "github.com/truvity/atoom/store/gen/atoom/store/v1alpha1"
	"github.com/truvity/atoom/store/gen/atoom/store/v1alpha1/storev1alpha1connect"
	"github.com/truvity/atoom/store/postgres"
)

// The type OIDs of the columns the fake answers.
const (
	oidBool       = 16
	oidBytea      = 17
	oidInt8       = 20
	oidText       = 25
	oidByteaArray = 1001
	oidTextArray  = 1009
)

type column struct {
	name string
	oid  uint32
}

// fakeServer is a PostgreSQL server as the driver sees it: its fsync setting and whether it is in recovery (a standby).
type fakeServer struct {
	fsync    string
	recovery bool
}

// fakePool starts the fake and returns a pgx pool of it.
func fakePool(t *testing.T, fsync string, recovery bool) *pgxpool.Pool {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	srv := fakeServer{fsync: fsync, recovery: recovery}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go srv.serve(c)
		}
	}()
	cfg, err := pgxpool.ParseConfig(fmt.Sprintf("postgres://atoom@%s/atoom?sslmode=disable", ln.Addr()))
	if err != nil {
		t.Fatal(err)
	}
	cfg.ConnConfig.DefaultQueryExecMode = pgx.QueryExecModeSimpleProtocol
	pool, err := pgxpool.NewWithConfig(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	return pool
}

func (f fakeServer) serve(c net.Conn) {
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(30 * time.Second))
	be := pgproto3.NewBackend(c, c)
	msg, err := be.ReceiveStartupMessage()
	if err != nil {
		return
	}
	if _, ok := msg.(*pgproto3.StartupMessage); !ok {
		return
	}
	be.Send(&pgproto3.AuthenticationOk{})
	for _, p := range [][2]string{
		{"server_version", "17.0"}, {"standard_conforming_strings", "on"}, {"client_encoding", "UTF8"},
		{"DateStyle", "ISO, MDY"}, {"integer_datetimes", "on"}, {"TimeZone", "UTC"},
	} {
		be.Send(&pgproto3.ParameterStatus{Name: p[0], Value: p[1]})
	}
	be.Send(&pgproto3.ReadyForQuery{TxStatus: 'I'})
	if be.Flush() != nil {
		return
	}
	for {
		msg, err := be.Receive()
		if err != nil {
			return
		}
		switch m := msg.(type) {
		case *pgproto3.Query:
			f.answer(be, m.String)
		case *pgproto3.Terminate:
			return
		default:
			be.Send(&pgproto3.ErrorResponse{Severity: "ERROR", Code: "0A000", Message: "the fake speaks the simple protocol only"})
			be.Send(&pgproto3.ReadyForQuery{TxStatus: 'I'})
		}
		if be.Flush() != nil {
			return
		}
	}
}

// answer answers one statement of the driver by its shape: the settings of the start, the look for the tables, the three reads that name
// pg_is_in_recovery() (Get, Query, the head of TailLog) and the poll of a tail. The store is empty, at log head 1 under epoch 1.
func (f fakeServer) answer(be *pgproto3.Backend, q string) {
	rec := []byte("f")
	if f.recovery {
		rec = []byte("t")
	}
	itemCols := []column{
		{"key", oidText}, {"version", oidInt8}, {"value", oidBytea}, {"expires_at", oidInt8}, {"counter", oidInt8},
		{"names", oidTextArray}, {"values", oidByteaArray},
	}
	noItem := make([][]byte, len(itemCols))
	switch {
	case strings.Contains(q, "-- ping"):
		be.Send(&pgproto3.EmptyQueryResponse{})
		be.Send(&pgproto3.ReadyForQuery{TxStatus: 'I'})
	case strings.Contains(q, "current_setting('fsync')"):
		result(be, []column{{"fsync", oidText}, {"rec", oidBool}}, [][]byte{[]byte(f.fsync), rec})
	case strings.Contains(q, "to_regclass"):
		result(be, []column{{"to_regclass", oidText}}, [][]byte{nil})
	case strings.Contains(q, "log_floor") && strings.Contains(q, "pg_is_in_recovery()"):
		result(be, []column{{"log_head", oidInt8}, {"log_floor", oidInt8}, {"log_epoch", oidInt8}, {"rec", oidBool}},
			[][]byte{[]byte("1"), []byte("1"), []byte("1"), rec})
	case strings.Contains(q, "l.seq"): // a poll of a tail: the floor and the epoch, and no row after the position
		result(be, []column{{"log_floor", oidInt8}, {"log_epoch", oidInt8}, {"seq", oidInt8}, {"key", oidText}, {"version", oidInt8}, {"deleted", oidBool}},
			[][]byte{[]byte("1"), []byte("1"), nil, nil, nil, nil})
	case strings.Contains(q, "pg_is_in_recovery() AS rec") && strings.Contains(q, "log_head"):
		cols := append([]column{{"rec", oidBool}, {"log_head", oidInt8}, {"log_epoch", oidInt8}}, itemCols...)
		result(be, cols, append([][]byte{rec, []byte("1"), []byte("1")}, noItem...))
	case strings.Contains(q, "pg_is_in_recovery() AS rec"):
		result(be, append([]column{{"rec", oidBool}}, itemCols...), append([][]byte{rec}, noItem...))
	default:
		be.Send(&pgproto3.ErrorResponse{Severity: "ERROR", Code: "0A000", Message: "the fake does not answer this statement"})
		be.Send(&pgproto3.ReadyForQuery{TxStatus: 'I'})
	}
}

// result sends one row of the columns, in text format (nil is NULL), and the end of the statement.
func result(be *pgproto3.Backend, cols []column, row [][]byte) {
	fields := make([]pgproto3.FieldDescription, len(cols))
	for i, c := range cols {
		fields[i] = pgproto3.FieldDescription{Name: []byte(c.name), DataTypeOID: c.oid, DataTypeSize: -1, TypeModifier: -1}
	}
	be.Send(&pgproto3.RowDescription{Fields: fields})
	be.Send(&pgproto3.DataRow{Values: row})
	be.Send(&pgproto3.CommandComplete{CommandTag: []byte("SELECT 1")})
	be.Send(&pgproto3.ReadyForQuery{TxStatus: 'I'})
}

// startRefused holds every way the driver starts on a pool (CheckSchema, EnsureSchema, EnsureSchemaWithin, Run) to the error want, at
// once: a server's setting is not something that waiting changes, and nothing is served.
func startRefused(t *testing.T, pool *pgxpool.Pool, want error) {
	t.Helper()
	ctx := context.Background()
	if err := postgres.CheckSchema(ctx, pool, postgres.DefaultSchema); !errors.Is(err, want) {
		t.Errorf("CheckSchema: %v, want %v", err, want)
	}
	if err := postgres.EnsureSchema(ctx, pool, postgres.DefaultSchema); !errors.Is(err, want) {
		t.Errorf("EnsureSchema: %v, want %v", err, want)
	}
	err := postgres.EnsureSchemaWithin(ctx, pool, postgres.DefaultSchema, 3*time.Second, func(err error) {
		t.Errorf("EnsureSchemaWithin tried again after %v", err)
	})
	if !errors.Is(err, want) {
		t.Errorf("EnsureSchemaWithin: %v, want %v", err, want)
	}
	host := postgres.Host{Serve: func(context.Context, string, http.Handler) error {
		t.Error("Run served on a server it must refuse")
		return nil
	}}
	opts := postgres.Options{Pool: pool, Logger: slog.New(slog.DiscardHandler)}
	if err := postgres.Run(ctx, opts, postgres.SweepOptions{}, host); !errors.Is(err, want) {
		t.Errorf("Run: %v, want %v", err, want)
	}
}

func TestAServerWithFsyncOffIsRefusedAtStart(t *testing.T) {
	startRefused(t, fakePool(t, "off", false), postgres.ErrFsync)
}

func TestAStandbyIsRefusedAtStart(t *testing.T) {
	startRefused(t, fakePool(t, "on", true), postgres.ErrStandby)
}

// The control of the two above: on a primary with fsync on the start goes past the server's settings, to the tables (which the fake does
// not have).
func TestAPrimaryWithFsyncOnPassesTheServerCheck(t *testing.T) {
	if err := postgres.CheckSchema(context.Background(), fakePool(t, "on", false), postgres.DefaultSchema); !errors.Is(err, postgres.ErrNoSchema) {
		t.Fatalf("CheckSchema: %v, want %v (past the settings)", err, postgres.ErrNoSchema)
	}
}

// fakeClient serves the driver over the fake's pool and returns a client of it.
func fakeClient(t *testing.T, pool *pgxpool.Pool) storev1alpha1connect.ItemServiceClient {
	t.Helper()
	svc, err := postgres.New(postgres.Options{Pool: pool, Logger: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	path, h := svc.Handler()
	hc, stop := atoomsocket.InProcess(path, h)
	t.Cleanup(stop)
	return storev1alpha1connect.NewItemServiceClient(hc, "http://store")
}

func codeAndReason(err error) string {
	if err == nil {
		return "success"
	}
	r, _ := refusal.Reason(err)
	return connect.CodeOf(err).String() + "/" + r
}

// A server that became a standby after the start (a failover the pool followed the wrong way) answers reads, but not every acknowledged
// write is in them: a linearizable Get, Query or TailLog is refused (unavailable/engine) and never answered by the weaker read. A read that
// does not ask for linearizable is served. On a primary, the same linearizable reads are served.
func TestALinearizableReadOnAStandbyIsRefused(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name               string
		recovery           bool
		linearizable, weak string
		tail               string
	}{
		{"a standby", true, "unavailable/engine", "", "unavailable/engine"},
		{"a primary", false, "", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := fakeClient(t, fakePool(t, "on", tc.recovery))
			get := func(lin bool) string {
				_, err := c.Get(ctx, connect.NewRequest(&storev1alpha1.ItemGetRequest{Key: []byte("k/1"), Linearizable: lin}))
				if r := codeAndReason(err); r != "not_found/absent" {
					return r
				}
				return "" // no item, which the fake has none of
			}
			query := func(lin bool) string {
				_, err := c.Query(ctx, connect.NewRequest(&storev1alpha1.QueryRequest{Prefix: []byte("k/"), Linearizable: lin}))
				if err == nil {
					return ""
				}
				return codeAndReason(err)
			}
			if got := get(true); got != tc.linearizable {
				t.Errorf("a linearizable Get: %q, want %q", got, tc.linearizable)
			}
			if got := get(false); got != tc.weak {
				t.Errorf("a Get that is not linearizable: %q, want %q", got, tc.weak)
			}
			if got := query(true); got != tc.linearizable {
				t.Errorf("a linearizable Query: %q, want %q", got, tc.linearizable)
			}
			if got := query(false); got != tc.weak {
				t.Errorf("a Query that is not linearizable: %q, want %q", got, tc.weak)
			}
			tctx, cancel := context.WithTimeout(ctx, 2*time.Second)
			defer cancel()
			stream, err := c.TailLog(tctx, connect.NewRequest(&storev1alpha1.TailLogRequest{}))
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = stream.Close() }()
			for stream.Receive() {
				t.Fatal("a tail of the fake has no row to receive")
			}
			got := ""
			if err := stream.Err(); err != nil && !errors.Is(err, context.DeadlineExceeded) && connect.CodeOf(err) != connect.CodeDeadlineExceeded {
				got = codeAndReason(err)
			}
			if got != tc.tail {
				t.Errorf("a TailLog: %q, want %q", got, tc.tail)
			}
		})
	}
}
