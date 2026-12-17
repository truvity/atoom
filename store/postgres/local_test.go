package postgres_test

// The tests of this file run against a real PostgreSQL, in a container that tools/scripts/conformance-store.sh starts; it sets
// ATOOM_POSTGRES_DSN. Without the variable they skip and say so; ATOOM_REQUIRE_POSTGRES=1 turns the skip into a failure (CI sets it on
// Linux). A skip is not a pass: the conformance kit of the item port is what holds the driver to the contract, and these tests hold it to
// what only this driver does (its tables, the log under concurrent writers, the sweeper and the trim, a log made again, an engine that is
// down, a crash).

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/protobuf/types/known/timestamppb"

	commonv1alpha1 "github.com/truvity/atoom/common/gen/atoom/common/v1alpha1"
	"github.com/truvity/atoom/common/refusal"
	atoomsocket "github.com/truvity/atoom/socket"
	storev1alpha1 "github.com/truvity/atoom/store/gen/atoom/store/v1alpha1"
	"github.com/truvity/atoom/store/gen/atoom/store/v1alpha1/storev1alpha1connect"
	"github.com/truvity/atoom/store/postgres"
)

var schemaSeq atomic.Int64

// localPool is a pool of the test server, or a skip.
func localPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	dsn := os.Getenv("ATOOM_POSTGRES_DSN")
	if dsn == "" {
		if os.Getenv("ATOOM_REQUIRE_POSTGRES") != "" {
			t.Fatal("ATOOM_POSTGRES_DSN is not set and the run is required to use PostgreSQL (tools/scripts/conformance-store.sh)")
		}
		t.Skip("SKIP: ATOOM_POSTGRES_DSN is not set (PostgreSQL runs in tools/scripts/conformance-store.sh)")
	}
	pool, err := postgres.Open(context.Background(), postgres.Settings{DSN: dsn})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	return pool
}

// store makes a store in a schema of its own, dropped at the end, and a client of it over an in-process transport.
type store struct {
	pool   *pgxpool.Pool
	schema string
	svc    *postgres.Service
	c      storev1alpha1connect.ItemServiceClient
}

func newStore(t *testing.T, opts ...func(*postgres.Options)) *store {
	t.Helper()
	pool := localPool(t)
	schema := fmt.Sprintf("atoom_test_%d_%d", os.Getpid(), schemaSeq.Add(1))
	ctx := context.Background()
	if err := postgres.EnsureSchema(ctx, pool, schema); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pool.Exec(context.Background(), `DROP SCHEMA IF EXISTS "`+schema+`" CASCADE`) })
	o := postgres.Options{Pool: pool, Schema: schema}
	for _, f := range opts {
		f(&o)
	}
	svc, err := postgres.New(o)
	if err != nil {
		t.Fatal(err)
	}
	path, h := svc.Handler()
	hc, stop := atoomsocket.InProcess(path, h)
	t.Cleanup(stop)
	return &store{pool: pool, schema: schema, svc: svc, c: storev1alpha1connect.NewItemServiceClient(hc, "http://store")}
}

func (s *store) put(t *testing.T, key string, log bool, expires *timestamppb.Timestamp) uint64 {
	t.Helper()
	res, err := s.c.Transact(context.Background(), connect.NewRequest(&storev1alpha1.TransactRequest{
		Puts: []*storev1alpha1.Put{{Key: []byte(key), Value: []byte("v"), Log: log, ExpiresAt: expires}},
	}))
	if err != nil {
		t.Fatal(err)
	}
	return res.Msg.GetItems()[0].GetVersion()
}

func (s *store) position(t *testing.T) (uint64, uint64) {
	t.Helper()
	res, err := s.c.Query(context.Background(), connect.NewRequest(&storev1alpha1.QueryRequest{Prefix: []byte("none/"), Linearizable: true}))
	if err != nil {
		t.Fatal(err)
	}
	return res.Msg.GetLogHead(), res.Msg.GetLogEpoch()
}

func reason(err error) string {
	var ce *connect.Error
	if !errors.As(err, &ce) {
		return "not a connect error: " + fmt.Sprint(err)
	}
	r, _ := refusal.Reason(err)
	return ce.Code().String() + "/" + r
}

// tail reads a TailLog stream from a position into a channel until the test ends.
func (s *store) tail(t *testing.T, from, epoch uint64) (<-chan *storev1alpha1.TailLogResponse, <-chan error) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	stream, err := s.c.TailLog(ctx, connect.NewRequest(&storev1alpha1.TailLogRequest{FromSequence: from, LogEpoch: epoch}))
	if err != nil {
		t.Fatal(err)
	}
	rows := make(chan *storev1alpha1.TailLogResponse, 4096)
	done := make(chan error, 1)
	go func() {
		for stream.Receive() {
			rows <- stream.Msg()
		}
		done <- stream.Err()
	}()
	return rows, done
}

// Many writers that log at once: the tail sees every row, in the order of the sequence, with no gap, though the writers commit in any
// order. This is what the counter in the meta row is for (record 0029).
func TestTheLogHasNoGapUnderConcurrentWriters(t *testing.T) {
	s := newStore(t)
	head, epoch := s.position(t)
	rows, _ := s.tail(t, head, epoch)
	const writers, each = 16, 25
	var wg sync.WaitGroup
	for w := range writers {
		wg.Go(func() {
			for i := range each {
				s.put(t, fmt.Sprintf("w/%02d/%03d", w, i), true, nil)
			}
		})
	}
	wg.Wait()
	want := head
	for range writers * each {
		select {
		case r := <-rows:
			want++
			if r.GetSequence() != want {
				t.Fatalf("the tail gave sequence %d, want %d", r.GetSequence(), want)
			}
		case <-time.After(20 * time.Second):
			t.Fatalf("the tail stopped at %d of %d rows", want-head, writers*each)
		}
	}
}

// A log made again (the tables dropped and made) has another epoch, and a position of the old one is refused.
func TestALogMadeAgainHasAnotherEpoch(t *testing.T) {
	s := newStore(t)
	s.put(t, "a/1", true, nil)
	head, epoch := s.position(t)
	ctx := context.Background()
	if _, err := s.pool.Exec(ctx, `DROP SCHEMA "`+s.schema+`" CASCADE`); err != nil {
		t.Fatal(err)
	}
	if err := postgres.EnsureSchema(ctx, s.pool, s.schema); err != nil {
		t.Fatal(err)
	}
	head2, epoch2 := s.position(t)
	if epoch2 == epoch {
		t.Fatal("the log made again kept its epoch")
	}
	if head2 != 1 {
		t.Fatalf("a new log's head is %d, want 1", head2)
	}
	_, err := s.c.TailLog(ctx, connect.NewRequest(&storev1alpha1.TailLogRequest{FromSequence: head, LogEpoch: epoch}))
	if err == nil {
		// A server stream reports its refusal at the first read.
		stream, _ := s.c.TailLog(ctx, connect.NewRequest(&storev1alpha1.TailLogRequest{FromSequence: head, LogEpoch: epoch}))
		stream.Receive()
		err = stream.Err()
	}
	if got := reason(err); got != "failed_precondition/sequence_expired" {
		t.Fatalf("a position of the old log: %s", got)
	}
}

// The sweeper frees expired items, leaves a delete row for one written with a log row and none for one without, never touches an item
// with no expiry, and trims the log: a tail behind the floor is refused.
func TestTheSweeperFreesExpiredItemsAndTrimsTheLog(t *testing.T) {
	s := newStore(t)
	now := time.Now()
	s.svc.SetClock(func() time.Time { return now })
	past := timestamppb.New(now.Add(-time.Second))
	s.put(t, "s/logged", true, past)
	s.put(t, "s/quiet", false, past)
	s.put(t, "s/forever", true, nil)
	head, epoch := s.position(t)
	rows, _ := s.tail(t, head, epoch)
	ctx := context.Background()
	freed, err := s.svc.SweepOnce(ctx, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if freed != 2 {
		t.Fatalf("freed %d, want 2", freed)
	}
	select {
	case r := <-rows:
		if string(r.GetKey()) != "s/logged" || !r.GetDeleted() || r.GetVersion() != 1 {
			t.Fatalf("the sweep's row: %v", r)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the sweep left no delete row")
	}
	select {
	case r := <-rows:
		t.Fatalf("a second row: %v", r)
	case <-time.After(500 * time.Millisecond):
	}
	var left int
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM "`+s.schema+`".items`).Scan(&left); err != nil || left != 1 {
		t.Fatalf("items left: %d, %v", left, err)
	}
	// A trim with the clock moved past the retention: the floor rises to the newest row, and a tail from before it is refused.
	s.svc.SetClock(func() time.Time { return now.Add(2 * time.Hour) })
	if _, err := s.svc.SweepOnce(ctx, time.Hour); err != nil {
		t.Fatal(err)
	}
	stream, err := s.c.TailLog(ctx, connect.NewRequest(&storev1alpha1.TailLogRequest{FromSequence: head - 1, LogEpoch: epoch}))
	if err == nil {
		stream.Receive()
		err = stream.Err()
	}
	if got := reason(err); got != "failed_precondition/sequence_expired" {
		t.Fatalf("a tail behind the floor: %s", got)
	}
	// The head is the counter and never goes back with a trim.
	if h, _ := s.position(t); h < head+1 {
		t.Fatalf("the head after the trim is %d, want at least %d", h, head+1)
	}
}

// Two stores in two schemas of one database do not see each other.
func TestTwoSchemasAreTwoStores(t *testing.T) {
	a, b := newStore(t), newStore(t)
	a.put(t, "k/1", false, nil)
	_, err := b.c.Get(context.Background(), connect.NewRequest(&storev1alpha1.ItemGetRequest{Key: []byte("k/1")}))
	if got := reason(err); got != "not_found/absent" {
		t.Fatalf("the other store: %s", got)
	}
}

// Tables of another version are refused with the instruction; nothing is migrated.
func TestAnotherSchemaVersionIsRefused(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	if _, err := s.pool.Exec(ctx, `UPDATE "`+s.schema+`".meta SET schema_version = 99`); err != nil {
		t.Fatal(err)
	}
	err := postgres.EnsureSchema(ctx, s.pool, s.schema)
	if !errors.Is(err, postgres.ErrSchemaVersion) {
		t.Fatalf("EnsureSchema: %v", err)
	}
	if !strings.Contains(err.Error(), "recreates the data") {
		t.Fatalf("the refusal does not say what to do: %v", err)
	}
}

// The SQL a host runs with another role makes the same tables, and the driver starts on them without creating anything.
func TestTheSchemaScriptMakesTheTables(t *testing.T) {
	pool := localPool(t)
	ctx := context.Background()
	schema := fmt.Sprintf("atoom_script_%d", os.Getpid())
	t.Cleanup(func() { _, _ = pool.Exec(context.Background(), `DROP SCHEMA IF EXISTS "`+schema+`" CASCADE`) })
	script, err := postgres.SchemaScript(schema, 7)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, script); err != nil {
		t.Fatal(err)
	}
	if err := postgres.CheckSchema(ctx, pool, schema); err != nil {
		t.Fatal(err)
	}
	var epoch int64
	if err := pool.QueryRow(ctx, `SELECT log_epoch FROM "`+schema+`".meta`).Scan(&epoch); err != nil || epoch != 7 {
		t.Fatalf("epoch %d, %v", epoch, err)
	}
}

// An engine that is down is unavailable/engine, and its text is logged, never sent.
func TestAnEngineThatIsDownIsUnavailable(t *testing.T) {
	localPool(t)
	pool, err := postgres.Open(context.Background(), postgres.Settings{DSN: "host=127.0.0.1 port=1 user=atoom dbname=atoom sslmode=disable connect_timeout=2"})
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	rec := &recorder{}
	svc, err := postgres.New(postgres.Options{Pool: pool, Schema: "atoom_down", Logger: slog.New(rec)})
	if err != nil {
		t.Fatal(err)
	}
	path, h := svc.Handler()
	hc, stop := atoomsocket.InProcess(path, h)
	defer stop()
	c := storev1alpha1connect.NewItemServiceClient(hc, "http://store")
	ctx := context.Background()
	_, err = c.Get(ctx, connect.NewRequest(&storev1alpha1.ItemGetRequest{Key: []byte("k")}))
	if got := reason(err); got != "unavailable/engine" {
		t.Fatalf("Get: %s", got)
	}
	var ce *connect.Error
	if errors.As(err, &ce) && strings.Contains(ce.Message(), "connect") {
		t.Fatalf("the refusal carries the engine's text: %q", ce.Message())
	}
	_, err = c.Transact(ctx, connect.NewRequest(&storev1alpha1.TransactRequest{Puts: []*storev1alpha1.Put{{Key: []byte("k")}}}))
	if got := reason(err); got != "unavailable/engine" {
		t.Fatalf("Transact: %s", got)
	}
	if !rec.has("PostgreSQL failed") {
		t.Fatal("the failure was not logged to the host's logger")
	}
}

// What a put wrote is what a get reads: an empty value, an expiry to the millisecond, index entries sorted without repeats.
func TestAPutIsReadBackAsWritten(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	exp := timestamppb.New(time.Now().Add(time.Hour).Truncate(time.Millisecond))
	res, err := s.c.Transact(ctx, connect.NewRequest(&storev1alpha1.TransactRequest{Puts: []*storev1alpha1.Put{{
		Key: []byte("r/1"), ExpiresAt: exp,
		Indexes: []*commonv1alpha1.IndexEntry{{Name: "b", Value: []byte{2}}, {Name: "a", Value: []byte{0}}, {Name: "b", Value: []byte{2}}, {Name: "a", Value: nil}},
	}}}))
	if err != nil {
		t.Fatal(err)
	}
	got, err := s.c.Get(ctx, connect.NewRequest(&storev1alpha1.ItemGetRequest{Key: []byte("r/1"), Linearizable: true}))
	if err != nil {
		t.Fatal(err)
	}
	it := got.Msg.GetItem()
	if len(it.GetValue()) != 0 || !it.GetExpiresAt().AsTime().Equal(exp.AsTime()) {
		t.Fatalf("read back: %v", it)
	}
	var names []string
	for _, e := range it.GetIndexes() {
		names = append(names, fmt.Sprintf("%s=%x", e.GetName(), e.GetValue()))
	}
	want := []string{"a=", "a=00", "b=02"}
	if !slices.Equal(names, want) {
		t.Fatalf("index entries %v, want %v", names, want)
	}
	var wrote []string
	for _, e := range res.Msg.GetItems()[0].GetIndexes() {
		wrote = append(wrote, fmt.Sprintf("%s=%x", e.GetName(), e.GetValue()))
	}
	if !slices.Equal(wrote, want) {
		t.Fatalf("the put answered %v, want %v", wrote, want)
	}
}

// An expiry beyond what milliseconds in 64 bits hold saturates, as rules::ts_to_ms of the Rust engines does: the item is live, the put
// answers the expiry the row holds (and so does a read), and a counter made with it keeps counting. The driver used to wrap: the row was
// stored already expired, the put echoed the request's expiry, and every add started the counter again.
func TestAnExpiryOutOfRangeSaturates(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	far := &timestamppb.Timestamp{Seconds: math.MaxInt64/1000 + 1}
	res, err := s.c.Transact(ctx, connect.NewRequest(&storev1alpha1.TransactRequest{Puts: []*storev1alpha1.Put{{Key: []byte("x/1"), ExpiresAt: far}}}))
	if err != nil {
		t.Fatal(err)
	}
	want := func(what string, ts *timestamppb.Timestamp) {
		t.Helper()
		if ts.GetSeconds() != math.MaxInt64/1000 || ts.GetNanos() != 807_000_000 {
			t.Fatalf("%s: expiry %d s %d ns, want the largest one milliseconds hold", what, ts.GetSeconds(), ts.GetNanos())
		}
	}
	want("the put's answer", res.Msg.GetItems()[0].GetExpiresAt())
	got, err := s.c.Get(ctx, connect.NewRequest(&storev1alpha1.ItemGetRequest{Key: []byte("x/1"), Linearizable: true}))
	if err != nil {
		t.Fatalf("the item is absent: %v", err)
	}
	want("the read", got.Msg.GetItem().GetExpiresAt())
	for i := range 2 {
		add, err := s.c.Add(ctx, connect.NewRequest(&storev1alpha1.AddRequest{Key: []byte("x/c"), Delta: 1, Ceiling: 10, ExpiresAt: far}))
		if err != nil {
			t.Fatal(err)
		}
		if add.Msg.GetCounter() != int64(i+1) {
			t.Fatalf("add %d answered counter %d", i+1, add.Msg.GetCounter())
		}
	}
}

// The driver's lines go to the host's logger (Options.Logger), with no key or value in them.
func TestARefusalIsLoggedToTheHostsLogger(t *testing.T) {
	rec := &recorder{}
	s := newStore(t, func(o *postgres.Options) { o.Logger = slog.New(rec) })
	s.put(t, "l/1", false, nil)
	_, err := s.c.Transact(context.Background(), connect.NewRequest(&storev1alpha1.TransactRequest{
		Conditions: []*storev1alpha1.Condition{{Key: []byte("l/1"), Expect: &storev1alpha1.Condition_Absent{Absent: true}}},
	}))
	if got := reason(err); got != "aborted/version" {
		t.Fatalf("a lost condition: %s", got)
	}
	if !rec.has("refused") || rec.contains("l/1") {
		t.Fatal("the refusal was not logged to the host's logger, or the line holds the key")
	}
}

// The thin main's handler is served on a socket as well: the guard admits this process's uid.
func TestTheHandlerServesOnASocket(t *testing.T) {
	s := newStore(t)
	dir, err := os.MkdirTemp("", "pg")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := dir + "/s"
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- postgres.Run(ctx, postgres.Options{Pool: s.pool, Schema: s.schema}, postgres.SweepOptions{}, postgres.Host{
			Serve: func(ctx context.Context, path string, h http.Handler) error {
				return atoomsocket.Serve(ctx, atoomsocket.Config{Socket: sock}, path, h)
			},
		})
	}()
	c := storev1alpha1connect.NewItemServiceClient(atoomsocket.Client(sock), "http://store")
	deadline := time.Now().Add(10 * time.Second)
	for {
		res, err := c.Capabilities(ctx, connect.NewRequest(&storev1alpha1.CapabilitiesRequest{}))
		if err == nil {
			if res.Msg.GetStore() != "postgres" || !res.Msg.GetTailLog() || res.Msg.GetDurability() != storev1alpha1.Durability_DURABILITY_STRICT {
				t.Fatalf("capabilities: %v", res.Msg)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the socket did not answer: %v", err)
		}
		time.Sleep(20 * time.Millisecond)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("Run: %v", err)
	}
}

// A crash of the server keeps every acknowledged write (strict, record 0012). The container that tools/scripts/conformance-store.sh
// names in ATOOM_POSTGRES_CONTAINER is killed with SIGKILL and started again on its data; every write acknowledged before is there at its
// version. It runs only when the script names the container, as the last test of the run.
func TestACrashKeepsEveryAcknowledgedWrite(t *testing.T) {
	name := os.Getenv("ATOOM_POSTGRES_CONTAINER")
	if name == "" {
		t.Skip("SKIP: ATOOM_POSTGRES_CONTAINER is not set (tools/scripts/conformance-store.sh runs this test on its container)")
	}
	s := newStore(t)
	const n = 200
	versions := map[string]uint64{}
	for i := range n {
		key := fmt.Sprintf("c/%03d", i)
		versions[key] = s.put(t, key, true, nil)
		if i%3 == 0 {
			versions[key] = s.put(t, key, true, nil)
		}
	}
	// A counter: every acknowledged add survives too.
	var added *storev1alpha1.AddResponse
	for range 7 {
		res, err := s.c.Add(context.Background(), connect.NewRequest(&storev1alpha1.AddRequest{Key: []byte("c/counter"), Delta: 3, Ceiling: math.MaxInt64}))
		if err != nil {
			t.Fatalf("an add before the crash: %v", err)
		}
		added = res.Msg
	}
	if added.GetCounter() != 21 || added.GetVersion() != 7 {
		t.Fatalf("the adds before the crash answered counter %d at version %d, want 21 at 7", added.GetCounter(), added.GetVersion())
	}
	versions["c/counter"] = added.GetVersion()
	head, epoch := s.position(t)
	for _, args := range [][]string{{"kill", "--signal", "KILL", name}, {"start", name}} {
		if out, err := exec.Command("docker", args...).CombinedOutput(); err != nil { //nolint:gosec // the test's own container
			t.Fatalf("docker %v: %v: %s", args, err, out)
		}
	}
	deadline := time.Now().Add(60 * time.Second)
	for {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		err := s.pool.Ping(ctx)
		cancel()
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the server did not come back: %v", err)
		}
		time.Sleep(200 * time.Millisecond)
	}
	ctx := context.Background()
	for key, v := range versions {
		var got *storev1alpha1.ItemGetResponse
		for {
			res, err := s.c.Get(ctx, connect.NewRequest(&storev1alpha1.ItemGetRequest{Key: []byte(key), Linearizable: true}))
			if err == nil {
				got = res.Msg
				break
			}
			if reason(err) != "unavailable/engine" || time.Now().After(deadline) {
				t.Fatalf("%s after the crash: %v", key, err)
			}
			time.Sleep(200 * time.Millisecond)
		}
		if got.GetItem().GetVersion() != v {
			t.Fatalf("%s is at version %d after the crash, want %d", key, got.GetItem().GetVersion(), v)
		}
		if key == "c/counter" && got.GetItem().GetCounter() != added.GetCounter() {
			t.Fatalf("the counter is %d after the crash, want %d", got.GetItem().GetCounter(), added.GetCounter())
		}
	}
	h2, e2 := s.position(t)
	if e2 != epoch || h2 != head {
		t.Fatalf("the log after the crash: head %d epoch %d, want %d %d", h2, e2, head, epoch)
	}
}

// recorder is an in-memory slog.Handler.
type recorder struct {
	mu    sync.Mutex
	lines []string
}

func (r *recorder) Enabled(context.Context, slog.Level) bool { return true }
func (r *recorder) Handle(_ context.Context, rec slog.Record) error {
	var b strings.Builder
	b.WriteString(rec.Message)
	rec.Attrs(func(a slog.Attr) bool {
		b.WriteString(" " + a.Key + "=" + a.Value.String())
		return true
	})
	r.mu.Lock()
	r.lines = append(r.lines, b.String())
	r.mu.Unlock()
	return nil
}
func (r *recorder) WithAttrs([]slog.Attr) slog.Handler { return r }
func (r *recorder) WithGroup(string) slog.Handler      { return r }

func (r *recorder) has(msg string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.ContainsFunc(r.lines, func(l string) bool { return strings.HasPrefix(l, msg) })
}

func (r *recorder) contains(s string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.ContainsFunc(r.lines, func(l string) bool { return strings.Contains(l, s) })
}

// The idempotency keys of an item (record 0044) live in a table of their own, and live and die with the item: a put, an item made again
// after its expiry, a delete and the sweeper each leave none of its keys, and a key that the item no longer holds counts again.
func TestIdempotencyKeysGoWithTheirItem(t *testing.T) {
	s := newStore(t)
	now := time.Now()
	s.svc.SetClock(func() time.Time { return now })
	ctx := context.Background()
	add := func(key, idem string, expires *timestamppb.Timestamp) *storev1alpha1.AddResponse {
		t.Helper()
		res, err := s.c.Add(ctx, connect.NewRequest(&storev1alpha1.AddRequest{Key: []byte(key), Delta: 1, Ceiling: 100, IdempotencyKey: idem, ExpiresAt: expires}))
		if err != nil {
			t.Fatal(err)
		}
		return res.Msg
	}
	keys := func() int {
		t.Helper()
		var n int
		if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM "`+s.schema+`".keys`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	// The item is made by a keyed add, and a repeat answers it.
	if got := add("k/put", "op", nil); got.GetReplayed() || got.GetCounter() != 1 {
		t.Fatalf("the first add: %v", got)
	}
	if got := add("k/put", "op", nil); !got.GetReplayed() || got.GetCounter() != 1 || got.GetVersion() != 1 {
		t.Fatalf("the repeat: %v", got)
	}
	if n := keys(); n != 1 {
		t.Fatalf("%d key rows, want 1", n)
	}
	// A put starts the counter at 0 and forgets the key.
	s.put(t, "k/put", false, nil)
	if n := keys(); n != 0 {
		t.Fatalf("%d key rows after a put, want 0", n)
	}
	if got := add("k/put", "op", nil); got.GetReplayed() || got.GetCounter() != 1 {
		t.Fatalf("the add after the put: %v", got)
	}
	// An item past its expiry that an add makes again forgets its keys.
	soon := timestamppb.New(now.Add(time.Minute))
	add("k/ttl", "op", soon)
	s.svc.SetClock(func() time.Time { return now.Add(2 * time.Minute) })
	if got := add("k/ttl", "op", nil); got.GetReplayed() || got.GetCounter() != 1 {
		t.Fatalf("the add over the expired item: %v", got)
	}
	// The sweeper frees an item and its keys; a delete does too.
	s.svc.SetClock(func() time.Time { return now.Add(3 * time.Minute) })
	add("k/swept", "op", timestamppb.New(now.Add(5*time.Minute)))
	s.svc.SetClock(func() time.Time { return now.Add(10 * time.Minute) })
	if _, err := s.svc.SweepOnce(ctx, time.Hour); err != nil {
		t.Fatal(err)
	}
	if _, err := s.c.Transact(ctx, connect.NewRequest(&storev1alpha1.TransactRequest{Deletes: []*storev1alpha1.Delete{{Key: []byte("k/put")}}})); err != nil {
		t.Fatal(err)
	}
	var left int
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM "`+s.schema+`".keys WHERE key <> 'k/ttl'`).Scan(&left); err != nil || left != 0 {
		t.Fatalf("%d key rows of a swept or deleted item, %v", left, err)
	}
	// A key refused at the ceiling is not recorded.
	if _, err := s.c.Add(ctx, connect.NewRequest(&storev1alpha1.AddRequest{Key: []byte("k/full"), Delta: 1, Ceiling: 0, IdempotencyKey: "op"})); reason(err) != "resource_exhausted/ceiling" {
		t.Fatalf("an add past the ceiling: %v", err)
	}
}

// A store made before the idempotency keys has every other table right, and gains the table of the keys when the driver starts.
func TestAStoreMadeBeforeTheKeysGainsTheirTable(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	if _, err := s.pool.Exec(ctx, `DROP TABLE "`+s.schema+`".keys`); err != nil {
		t.Fatal(err)
	}
	if err := postgres.CheckSchema(ctx, s.pool, s.schema); !errors.Is(err, postgres.ErrNoSchema) {
		t.Fatalf("CheckSchema without the table of the keys: %v", err)
	}
	if err := postgres.EnsureSchema(ctx, s.pool, s.schema); err != nil {
		t.Fatal(err)
	}
	res, err := s.c.Add(ctx, connect.NewRequest(&storev1alpha1.AddRequest{Key: []byte("k/1"), Delta: 1, Ceiling: 10, IdempotencyKey: "op"}))
	if err != nil || res.Msg.GetCounter() != 1 {
		t.Fatalf("an add with a key: %v, %v", res, err)
	}
}

// An item keeps its newest N idempotency keys (record 0044): the add that records a key past N deletes the oldest of the item in the same
// statement, never refuses for it, and touches no other item; a repeat of a key that was deleted adds again.
func TestAnItemKeepsItsNewestIdempotencyKeysAndNeverRefusesForThem(t *testing.T) {
	const n = 3
	s := newStore(t, func(o *postgres.Options) { o.IdempotencyKeys = n })
	ctx := context.Background()
	add := func(key, idem string) *storev1alpha1.AddResponse {
		t.Helper()
		res, err := s.c.Add(ctx, connect.NewRequest(&storev1alpha1.AddRequest{Key: []byte(key), Delta: 1, Ceiling: 1000, IdempotencyKey: idem}))
		if err != nil {
			t.Fatalf("add %q: %v", idem, err)
		}
		return res.Msg
	}
	rows := func(key string) int {
		t.Helper()
		var c int
		if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM "`+s.schema+`".keys WHERE key = $1`, key).Scan(&c); err != nil {
			t.Fatal(err)
		}
		return c
	}
	if caps, err := s.c.Capabilities(ctx, connect.NewRequest(&storev1alpha1.CapabilitiesRequest{})); err != nil || caps.Msg.GetCounterIdempotentKeys() != n {
		t.Fatalf("capabilities %v, %v: want counter_idempotent_keys %d", caps, err, n)
	}
	add("k/other", "op-1") // another item's key stays
	for i := 1; i <= 3*n; i++ {
		if got := add("k/full", fmt.Sprintf("op-%d", i)); got.GetReplayed() || got.GetCounter() != int64(i) {
			t.Fatalf("add %d: %v", i, got)
		}
		if c := rows("k/full"); c != min(i, n) {
			t.Fatalf("after %d adds the item holds %d keys, want %d", i, c, min(i, n))
		}
	}
	// The newest N answer as repeats; the older one, whose key was deleted, adds again.
	for i := 2*n + 1; i <= 3*n; i++ {
		if got := add("k/full", fmt.Sprintf("op-%d", i)); !got.GetReplayed() || got.GetCounter() != int64(i) || got.GetVersion() != uint64(i) {
			t.Fatalf("the repeat of %d: %v", i, got)
		}
	}
	if got := add("k/full", "op-1"); got.GetReplayed() || got.GetCounter() != 3*n+1 {
		t.Fatalf("the repeat of a forgotten key: %v, want an add to %d", got, 3*n+1)
	}
	if c := rows("k/other"); c != 1 {
		t.Fatalf("another item holds %d keys, want 1", c)
	}
	for _, bad := range []int{-1, postgres.MaxIdempotencyKeys + 1} {
		if _, err := postgres.New(postgres.Options{Pool: s.pool, IdempotencyKeys: bad}); err == nil {
			t.Fatalf("IdempotencyKeys %d was accepted", bad)
		}
	}
}
