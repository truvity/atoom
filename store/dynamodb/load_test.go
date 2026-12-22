package dynamodb_test

// The load test of the single-partition layout (docs/research/dynamodb-load-2026-12-22.md, issue #144), run by tools/scripts/load-store-dynamodb.sh and by nothing
// else: it skips unless ATOOM_LOAD_SECONDS is set. It drives the driver through the store port with the calls that a login component
// makes (a check, an idle refresh, a sign-in, a back-channel logout), and counts the capacity units of every call the driver makes, by
// DynamoDB's published rules. Against DynamoDB Local it proves the calls and the units, not throughput or throttling.

import (
	"context"
	"crypto/rand"
	"fmt"
	mrand "math/rand/v2"
	"os"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/aws/aws-sdk-go-v2/aws"
	awsdynamodb "github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb/types"
	"google.golang.org/protobuf/types/known/timestamppb"

	commonv1alpha1 "github.com/truvity/atoom/common/gen/atoom/common/v1alpha1"
	"github.com/truvity/atoom/store/dynamodb"
	storev1alpha1 "github.com/truvity/atoom/store/gen/atoom/store/v1alpha1"
	"github.com/truvity/atoom/store/gen/atoom/store/v1alpha1/storev1alpha1connect"
)

// meter counts the calls that reach DynamoDB and the capacity units they cost by the published rules: a read is one unit for each 4 KB
// (half when eventually consistent), a write one for each 1 KB, a transaction twice that. A read of nothing costs the least unit. It
// keeps the size of every item it saw written, for the cost of a delete and of a condition check.
type meter struct {
	dynamodb.API

	mu    sync.Mutex
	sizes map[string]int
	calls map[string]int
	read  float64
	write float64
}

func newMeter(api dynamodb.API) *meter {
	return &meter{API: api, sizes: map[string]int{}, calls: map[string]int{}}
}

func (m *meter) reset() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.calls, m.read, m.write = map[string]int{}, 0, 0
}

func (m *meter) totals() (read, write float64, calls map[string]int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := map[string]int{}
	for k, v := range m.calls {
		out[k] = v
	}
	return m.read, m.write, out
}

// attrSize is the size of an attribute value as DynamoDB counts an item.
func attrSize(v types.AttributeValue) int {
	switch a := v.(type) {
	case *types.AttributeValueMemberB:
		return len(a.Value)
	case *types.AttributeValueMemberS:
		return len(a.Value)
	case *types.AttributeValueMemberN:
		return len(a.Value)/2 + 2
	case *types.AttributeValueMemberL:
		n := 3
		for _, e := range a.Value {
			n += 1 + attrSize(e)
		}
		return n
	case *types.AttributeValueMemberM:
		n := 3
		for k, e := range a.Value {
			n += 1 + len(k) + attrSize(e)
		}
		return n
	}
	return 1
}

func itemSize(item map[string]types.AttributeValue) int {
	n := 0
	for k, v := range item {
		n += len(k) + attrSize(v)
	}
	return n
}

func keyOf(item map[string]types.AttributeValue) string {
	pk, _ := item["pk"].(*types.AttributeValueMemberB)
	sk, _ := item["sk"].(*types.AttributeValueMemberB)
	if pk == nil || sk == nil {
		return ""
	}
	return string(pk.Value) + "\x00" + string(sk.Value)
}

func units(size, per int) float64 { return float64(max(1, (size+per-1)/per)) }

func readUnits(size int, consistent bool) float64 {
	u := units(size, 4096)
	if !consistent {
		u /= 2
	}
	return u
}

func (m *meter) count(call string, read, write float64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.calls[call]++
	m.read += read
	m.write += write
}

// written keeps the size of an item that was written and answers the units of the write: the larger of the item before and after.
func (m *meter) written(item map[string]types.AttributeValue) float64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	k, n := keyOf(item), itemSize(item)
	before := m.sizes[k]
	m.sizes[k] = n
	return units(max(before, n), 1024)
}

func (m *meter) removed(key map[string]types.AttributeValue) float64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := keyOf(key)
	n := m.sizes[k]
	delete(m.sizes, k)
	return units(n, 1024)
}

func (m *meter) GetItem(ctx context.Context, in *awsdynamodb.GetItemInput, o ...func(*awsdynamodb.Options)) (*awsdynamodb.GetItemOutput, error) {
	out, err := m.API.GetItem(ctx, in, o...)
	if err == nil {
		m.count("GetItem", readUnits(itemSize(out.Item), aws.ToBool(in.ConsistentRead)), 0)
	}
	return out, err
}

func (m *meter) BatchGetItem(ctx context.Context, in *awsdynamodb.BatchGetItemInput, o ...func(*awsdynamodb.Options)) (*awsdynamodb.BatchGetItemOutput, error) {
	out, err := m.API.BatchGetItem(ctx, in, o...)
	if err != nil {
		return out, err
	}
	var read float64
	for table, req := range in.RequestItems {
		for _, item := range out.Responses[table] { // each item is rounded up on its own
			read += readUnits(itemSize(item), aws.ToBool(req.ConsistentRead))
		}
		for range len(req.Keys) - len(out.Responses[table]) { // a key with no item
			read += readUnits(0, aws.ToBool(req.ConsistentRead))
		}
	}
	m.count("BatchGetItem", read, 0)
	return out, nil
}

func (m *meter) Query(ctx context.Context, in *awsdynamodb.QueryInput, o ...func(*awsdynamodb.Options)) (*awsdynamodb.QueryOutput, error) {
	out, err := m.API.Query(ctx, in, o...)
	if err == nil {
		n := 0
		for _, item := range out.Items { // the items of a Query are summed, then rounded up once
			n += itemSize(item)
		}
		m.count("Query", readUnits(n, aws.ToBool(in.ConsistentRead)), 0)
	}
	return out, err
}

func (m *meter) PutItem(ctx context.Context, in *awsdynamodb.PutItemInput, o ...func(*awsdynamodb.Options)) (*awsdynamodb.PutItemOutput, error) {
	out, err := m.API.PutItem(ctx, in, o...)
	if err == nil {
		m.count("PutItem", 0, m.written(in.Item))
	}
	return out, err
}

func (m *meter) DeleteItem(ctx context.Context, in *awsdynamodb.DeleteItemInput, o ...func(*awsdynamodb.Options)) (*awsdynamodb.DeleteItemOutput, error) {
	out, err := m.API.DeleteItem(ctx, in, o...)
	if err == nil {
		m.count("DeleteItem", 0, m.removed(in.Key))
	}
	return out, err
}

func (m *meter) TransactWriteItems(ctx context.Context, in *awsdynamodb.TransactWriteItemsInput, o ...func(*awsdynamodb.Options)) (*awsdynamodb.TransactWriteItemsOutput, error) {
	out, err := m.API.TransactWriteItems(ctx, in, o...)
	if err != nil {
		return out, err
	}
	var write float64
	for _, a := range in.TransactItems {
		switch {
		case a.Put != nil:
			write += 2 * m.written(a.Put.Item)
		case a.Delete != nil:
			write += 2 * m.removed(a.Delete.Key)
		case a.ConditionCheck != nil:
			m.mu.Lock()
			n := m.sizes[keyOf(a.ConditionCheck.Key)]
			m.mu.Unlock()
			write += 2 * units(n, 1024)
		}
	}
	m.count("TransactWriteItems", 0, write)
	return out, nil
}

// login is a login component over the store port: the calls of one, with items of the shape of one.
type login struct {
	items storev1alpha1connect.ItemServiceClient
	value []byte // a sealed session record
}

type session struct {
	site     string
	key      []byte
	sid, sub []byte
	version  uint64
	expires  time.Time
}

func id() string { return rand.Text() + rand.Text()[:17] } // 43 characters, as a keyed hash in base64url

func (l login) get(ctx context.Context, key []byte) (*storev1alpha1.DriverItem, error) {
	res, err := l.items.Get(ctx, connect.NewRequest(&storev1alpha1.ItemGetRequest{Key: key, Linearizable: true}))
	if err != nil {
		return nil, err
	}
	return res.Msg.GetItem(), nil
}

// absent is a Get that is to find nothing (a tombstone, a claimed name).
func (l login) absent(ctx context.Context, key []byte) error {
	if _, err := l.get(ctx, key); connect.CodeOf(err) != connect.CodeNotFound {
		return fmt.Errorf("a read of an absent key: %v", err) //nolint:errorlint // err may be nil here, which %w does not print
	}
	return nil
}

func (l login) transact(ctx context.Context, req *storev1alpha1.TransactRequest) (*storev1alpha1.TransactResponse, error) {
	res, err := l.items.Transact(ctx, connect.NewRequest(req))
	if err != nil {
		return nil, err
	}
	return res.Msg, nil
}

func ifAbsent(key []byte) []*storev1alpha1.Condition {
	return []*storev1alpha1.Condition{{Key: key, Expect: &storev1alpha1.Condition_Absent{Absent: true}}}
}

func ifVersion(key []byte, v uint64) []*storev1alpha1.Condition {
	return []*storev1alpha1.Condition{{Key: key, Expect: &storev1alpha1.Condition_Version{Version: v}}}
}

func (l login) sessionPut(s *session) *storev1alpha1.Put {
	return &storev1alpha1.Put{Key: s.key, Value: l.value, ExpiresAt: timestamppb.New(s.expires),
		Indexes: []*commonv1alpha1.IndexEntry{{Name: "sub", Value: s.sub}, {Name: "sid", Value: s.sid}}}
}

// signIn is the store work of one sign-in: the transaction of the login is written, taken once (read, then deleted), the session is
// made with its two index entries, and the two tombstones are read.
func (l login) signIn(ctx context.Context, site string) (*session, error) {
	tx := []byte(site + "/x/" + id())
	in10 := timestamppb.New(time.Now().Add(10 * time.Minute))
	if _, err := l.transact(ctx, &storev1alpha1.TransactRequest{Conditions: ifAbsent(tx), Puts: []*storev1alpha1.Put{{Key: tx, Value: make([]byte, 400), ExpiresAt: in10}}}); err != nil {
		return nil, err
	}
	it, err := l.get(ctx, tx)
	if err != nil {
		return nil, err
	}
	if _, err := l.transact(ctx, &storev1alpha1.TransactRequest{Conditions: ifVersion(tx, it.GetVersion()), Deletes: []*storev1alpha1.Delete{{Key: tx}}}); err != nil {
		return nil, err
	}
	s := &session{site: site, key: []byte(site + "/s/" + id()), sid: []byte(id()), sub: []byte(id()), expires: time.Now().Add(8 * time.Hour)}
	res, err := l.transact(ctx, &storev1alpha1.TransactRequest{Conditions: ifAbsent(s.key), Puts: []*storev1alpha1.Put{l.sessionPut(s)}})
	if err != nil {
		return nil, err
	}
	s.version = res.GetItems()[0].GetVersion()
	for _, k := range []string{"/t/sid/", "/t/sub/"} {
		if err := l.absent(ctx, []byte(site+k+id())); err != nil {
			return nil, err
		}
	}
	return s, nil
}

// check is what every request costs: one linearizable Get of the session.
func (l login) check(ctx context.Context, s *session) error {
	_, err := l.get(ctx, s.key)
	return err
}

// touch is the idle refresh: the session written again at the version that was read, its index entries unchanged.
func (l login) touch(ctx context.Context, s *session) error {
	res, err := l.transact(ctx, &storev1alpha1.TransactRequest{Conditions: ifVersion(s.key, s.version), Puts: []*storev1alpha1.Put{l.sessionPut(s)}})
	if err == nil {
		s.version = res.GetItems()[0].GetVersion()
	}
	return err
}

// logout is a back-channel logout by sid: the claimed name of the logout token is read, the tombstone read and written, the session
// found by its index entry and deleted with its entries, and the name claimed.
func (l login) logout(ctx context.Context, s *session) error {
	claim, tomb := []byte(s.site+"/o/"+id()), []byte(s.site+"/t/sid/"+id())
	until := timestamppb.New(s.expires)
	if err := l.absent(ctx, claim); err != nil {
		return err
	}
	if err := l.absent(ctx, tomb); err != nil {
		return err
	}
	if _, err := l.transact(ctx, &storev1alpha1.TransactRequest{Conditions: ifAbsent(tomb), Puts: []*storev1alpha1.Put{{Key: tomb, Value: make([]byte, 8), ExpiresAt: until}}}); err != nil {
		return err
	}
	res, err := l.items.Query(ctx, connect.NewRequest(&storev1alpha1.QueryRequest{Prefix: []byte(s.site + "/s/"), Index: "sid", IndexValue: s.sid, PageSize: 100, Linearizable: true}))
	if err != nil {
		return err
	}
	if len(res.Msg.GetItems()) != 1 {
		return fmt.Errorf("the index found %d sessions, want 1", len(res.Msg.GetItems()))
	}
	if _, err := l.transact(ctx, &storev1alpha1.TransactRequest{Deletes: []*storev1alpha1.Delete{{Key: s.key}}}); err != nil {
		return err
	}
	_, err = l.transact(ctx, &storev1alpha1.TransactRequest{Conditions: ifAbsent(claim), Puts: []*storev1alpha1.Put{{Key: claim, Value: []byte{1}, ExpiresAt: until}}})
	return err
}

// envInt is the number of a variable, at least least, or def when it is unset.
func envInt(t *testing.T, name string, def, least int) int {
	t.Helper()
	v := os.Getenv(name)
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < least {
		t.Fatalf("%s is %q, want a number of at least %d", name, v, least)
	}
	return n
}

type latencies struct {
	mu     sync.Mutex
	m      map[string][]time.Duration
	failed map[string]int
	first  error
}

func (l *latencies) add(op string, d time.Duration, err error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if err != nil {
		l.failed[op]++
		if l.first == nil {
			l.first = fmt.Errorf("%s: %w", op, err)
		}
		return
	}
	l.m[op] = append(l.m[op], d)
}

func startLoad(t *testing.T, valueBytes int) (login, *meter) {
	t.Helper()
	raw := localClient(t)
	table := fmt.Sprintf("atoom-load-%d-%d", os.Getpid(), tableSeq.Add(1))
	ctx := context.Background()
	if err := dynamodb.EnsureTable(ctx, raw, table); err != nil {
		t.Fatalf("EnsureTable: %v", err)
	}
	t.Cleanup(func() { _, _ = raw.DeleteTable(ctx, &awsdynamodb.DeleteTableInput{TableName: aws.String(table)}) })
	m := newMeter(raw)
	svc, err := dynamodb.New(dynamodb.Options{DynamoDB: m, Table: table})
	if err != nil {
		t.Fatal(err)
	}
	return login{items: serve(t, svc), value: make([]byte, valueBytes)}, m
}

// TestLoadUnits prints the capacity units of each operation, from the calls the driver made, for some sizes of a session record.
func TestLoadUnits(t *testing.T) {
	if os.Getenv("ATOOM_LOAD_SECONDS") == "" {
		t.Skip("SKIP: a load test (tools/scripts/load-store-dynamodb.sh)")
	}
	ctx := context.Background()
	for _, bytes := range []int{2000, 3500, 6000, 12000} {
		l, m := startLoad(t, bytes)
		var s *session
		measure := func(name string, f func() error) {
			m.reset()
			if err := f(); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			r, w, calls := m.totals()
			t.Logf("units: record %5d B  %-8s read %4.1f  write %4.1f  calls %v", bytes, name, r, w, calls)
		}
		measure("sign-in", func() (err error) { s, err = l.signIn(ctx, "site-00"); return err })
		measure("check", func() error { return l.check(ctx, s) })
		measure("touch", func() error { return l.touch(ctx, s) })
		measure("logout", func() error { return l.logout(ctx, s) })
	}
}

// TestLoad runs a steady rate of operations over one table, for one site and for 20 with the first at ten times each of the rest.
func TestLoad(t *testing.T) {
	if os.Getenv("ATOOM_LOAD_SECONDS") == "" {
		t.Skip("SKIP: a load test (tools/scripts/load-store-dynamodb.sh)")
	}
	seconds := envInt(t, "ATOOM_LOAD_SECONDS", 15, 1)
	rate := envInt(t, "ATOOM_LOAD_RATE", 300, 1)
	workers := envInt(t, "ATOOM_LOAD_WORKERS", 16, 1)
	bytes := envInt(t, "ATOOM_LOAD_RECORD_BYTES", 3500, 1)
	perSite := envInt(t, "ATOOM_LOAD_SESSIONS", 20, 1)
	// The mix, per thousand operations; the rest are checks.
	touch := envInt(t, "ATOOM_LOAD_TOUCH_PERMILLE", 50, 0)
	signIn := envInt(t, "ATOOM_LOAD_SIGNIN_PERMILLE", 10, 0)
	logout := envInt(t, "ATOOM_LOAD_LOGOUT_PERMILLE", 3, 0)

	for _, sites := range []int{1, 20} {
		t.Run(fmt.Sprintf("sites=%d", sites), func(t *testing.T) {
			ctx := context.Background()
			l, m := startLoad(t, bytes)
			var names []string
			var weights []int
			total := 0
			for i := range sites {
				names = append(names, fmt.Sprintf("site-%02d", i))
				w := 1
				if i == 0 && sites > 1 {
					w = 10
				}
				weights = append(weights, w)
				total += w
			}
			pick := func() int {
				n := mrand.IntN(total) //nolint:gosec // G404: the choice of a load, not a secret
				for i, w := range weights {
					if n -= w; n < 0 {
						return i
					}
				}
				return 0
			}
			// Each worker has sessions of its own, so that no two write one item: the races of a shared item are not measured here.
			pools := make([]map[string][]*session, workers)
			for w := range pools {
				pools[w] = map[string][]*session{}
			}
			for _, site := range names {
				for i := range max(perSite, workers) {
					s, err := l.signIn(ctx, site)
					if err != nil {
						t.Fatal(err)
					}
					pools[i%workers][site] = append(pools[i%workers][site], s)
				}
			}
			m.reset()
			lat := &latencies{m: map[string][]time.Duration{}, failed: map[string]int{}}
			ticks := make(chan struct{}, workers)
			var late atomic.Int64
			var wg sync.WaitGroup
			for w := range workers {
				wg.Go(func() {
					pool := pools[w]
					for range ticks {
						site := names[pick()]
						i := mrand.IntN(len(pool[site])) //nolint:gosec // G404: as above
						s := pool[site][i]
						n, start := mrand.IntN(1000), time.Now() //nolint:gosec // G404: as above
						var op string
						var err error
						switch {
						case n < logout:
							op = "logout"
							if err = l.logout(ctx, s); err == nil {
								lat.add(op, time.Since(start), nil)
								op, start = "sign-in", time.Now() // the pool keeps its size
								var next *session
								if next, err = l.signIn(ctx, site); err == nil {
									pool[site][i] = next
								}
							}
						case n < logout+signIn:
							op = "sign-in"
							var next *session
							if next, err = l.signIn(ctx, site); err == nil {
								pool[site][i] = next
							}
						case n < logout+signIn+touch:
							op, err = "touch", l.touch(ctx, s)
						default:
							op, err = "check", l.check(ctx, s)
						}
						lat.add(op, time.Since(start), err)
					}
				})
			}
			began := time.Now()
			every := time.NewTicker(time.Second / time.Duration(rate))
			for time.Since(began) < time.Duration(seconds)*time.Second {
				<-every.C
				select {
				case ticks <- struct{}{}:
				default:
					late.Add(1) // every worker is busy: the rate was not held
				}
			}
			every.Stop()
			close(ticks)
			wg.Wait()
			elapsed := time.Since(began).Seconds()

			r, w, calls := m.totals()
			ops := 0
			for _, op := range []string{"check", "touch", "sign-in", "logout"} {
				d := lat.m[op]
				ops += len(d)
				if len(d) == 0 {
					continue
				}
				slices.Sort(d)
				t.Logf("latency: %-8s n %6d  p50 %8s  p99 %8s  failed %d", op, len(d), d[len(d)/2].Round(10*time.Microsecond), d[len(d)*99/100].Round(10*time.Microsecond), lat.failed[op])
			}
			t.Logf("rate: %.0f operations/s of %d asked, %d ticks missed", float64(ops)/elapsed, rate, late.Load())
			t.Logf("units: %.0f read/s, %.0f write/s; %.3f read and %.3f write per operation", r/elapsed, w/elapsed, r/float64(ops), w/float64(ops))
			t.Logf("calls: %v", calls)
			if lat.first != nil {
				t.Errorf("failed operations %v, the first: %v", lat.failed, lat.first)
			}
		})
	}
}
