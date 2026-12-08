package scoped_test

// The tests of this file run on every machine: the kit of scopedtest over a small store of the port that lives in this file. The kit runs
// against the real engines in the tests of the drivers (store/dynamodb and store/postgres, against DynamoDB Local and PostgreSQL), which
// is what proves the handler over an engine; this store proves the handler's own rules where no container runs.

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sort"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	commonv1alpha1 "github.com/truvity/atoom/common/gen/atoom/common/v1alpha1"
	"github.com/truvity/atoom/common/refusal"
	storev1alpha1 "github.com/truvity/atoom/store/gen/atoom/store/v1alpha1"
	"github.com/truvity/atoom/store/gen/atoom/store/v1alpha1/storev1alpha1connect"
	"github.com/truvity/atoom/store/scoped"
	"github.com/truvity/atoom/store/scoped/scopedtest"
)

func TestTheKitOverASmallStore(t *testing.T) {
	scopedtest.Run(t, func(t *testing.T) storev1alpha1connect.ItemServiceClient {
		mux := http.NewServeMux()
		mux.Handle(storev1alpha1connect.NewItemServiceHandler(newMem()))
		srv := httptest.NewServer(mux)
		t.Cleanup(srv.Close)
		return storev1alpha1connect.NewItemServiceClient(srv.Client(), srv.URL)
	})
}

// A driver that answers a key outside the scope is a fault, and nothing of the answer is passed on.
func TestAnAnswerOutsideTheScopeIsRefused(t *testing.T) {
	leaky := &leaky{}
	svc, err := scoped.New(direct{leaky}, "t/")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := svc.Get(ctx, connect.NewRequest(&storev1alpha1.ItemGetRequest{Key: []byte("k")})); reason(err) != "internal/scope" {
		t.Fatalf("get: %s", reason(err))
	}
	if _, err := svc.Query(ctx, connect.NewRequest(&storev1alpha1.QueryRequest{})); reason(err) != "internal/scope" {
		t.Fatalf("query: %s", reason(err))
	}
	leaky.token = true
	if _, err := svc.Query(ctx, connect.NewRequest(&storev1alpha1.QueryRequest{})); reason(err) != "internal/scope" {
		t.Fatalf("query with a token: %s", reason(err))
	}
	if _, err := svc.Transact(ctx, connect.NewRequest(&storev1alpha1.TransactRequest{Puts: []*storev1alpha1.Put{{Key: []byte("k")}}})); reason(err) != "internal/scope" {
		t.Fatalf("transact: %s", reason(err))
	}
}

// The request of the caller is not changed by the call.
func TestTheRequestIsLeftAlone(t *testing.T) {
	m := newMem()
	svc, err := scoped.New(direct{m}, "t/")
	if err != nil {
		t.Fatal(err)
	}
	req := &storev1alpha1.TransactRequest{
		Conditions: []*storev1alpha1.Condition{{Key: []byte("k"), Expect: &storev1alpha1.Condition_Absent{Absent: true}}},
		Puts:       []*storev1alpha1.Put{{Key: []byte("k"), Value: []byte("v")}},
	}
	q := &storev1alpha1.QueryRequest{Prefix: []byte("k"), PageToken: []byte("k")}
	before, beforeQ := proto.Clone(req), proto.Clone(q)
	if _, err := svc.Transact(context.Background(), connect.NewRequest(req)); err != nil {
		t.Fatal(err)
	}
	_, _ = svc.Query(context.Background(), connect.NewRequest(q))
	if !proto.Equal(req, before) || !proto.Equal(q, beforeQ) {
		t.Fatal("a call changed the request of its caller")
	}
}

func reason(err error) string {
	var ce *connect.Error
	if !errors.As(err, &ce) {
		return "not a connect error"
	}
	r, _ := refusal.Reason(err)
	return ce.Code().String() + "/" + r
}

// leaky answers keys with no scope.
type leaky struct {
	storev1alpha1connect.UnimplementedItemServiceHandler
	token bool
}

func (*leaky) Get(context.Context, *connect.Request[storev1alpha1.ItemGetRequest]) (*connect.Response[storev1alpha1.ItemGetResponse], error) {
	return connect.NewResponse(&storev1alpha1.ItemGetResponse{Item: &storev1alpha1.DriverItem{Key: []byte("other/k"), Version: 1}}), nil
}

func (l *leaky) Query(context.Context, *connect.Request[storev1alpha1.QueryRequest]) (*connect.Response[storev1alpha1.QueryResponse], error) {
	if l.token {
		return connect.NewResponse(&storev1alpha1.QueryResponse{NextPageToken: []byte("other/k")}), nil
	}
	return connect.NewResponse(&storev1alpha1.QueryResponse{Items: []*storev1alpha1.DriverItem{{Key: []byte("t/ok")}, {Key: []byte("other/k")}}}), nil
}

func (*leaky) Transact(context.Context, *connect.Request[storev1alpha1.TransactRequest]) (*connect.Response[storev1alpha1.TransactResponse], error) {
	return connect.NewResponse(&storev1alpha1.TransactResponse{Items: []*storev1alpha1.DriverItem{{Key: []byte("other/k")}}}), nil
}

// direct makes a handler a client: the unary methods have one signature, and the tests here call no stream.
type direct struct{ h unary }

// unary is the handler's calls that a client has with the same signature.
type unary interface {
	Capabilities(context.Context, *connect.Request[storev1alpha1.CapabilitiesRequest]) (*connect.Response[storev1alpha1.CapabilitiesResponse], error)
	Get(context.Context, *connect.Request[storev1alpha1.ItemGetRequest]) (*connect.Response[storev1alpha1.ItemGetResponse], error)
	Query(context.Context, *connect.Request[storev1alpha1.QueryRequest]) (*connect.Response[storev1alpha1.QueryResponse], error)
	Transact(context.Context, *connect.Request[storev1alpha1.TransactRequest]) (*connect.Response[storev1alpha1.TransactResponse], error)
	Add(context.Context, *connect.Request[storev1alpha1.AddRequest]) (*connect.Response[storev1alpha1.AddResponse], error)
}

func (d direct) Capabilities(ctx context.Context, r *connect.Request[storev1alpha1.CapabilitiesRequest]) (*connect.Response[storev1alpha1.CapabilitiesResponse], error) {
	return d.h.Capabilities(ctx, r)
}

func (d direct) Get(ctx context.Context, r *connect.Request[storev1alpha1.ItemGetRequest]) (*connect.Response[storev1alpha1.ItemGetResponse], error) {
	return d.h.Get(ctx, r)
}

func (d direct) Query(ctx context.Context, r *connect.Request[storev1alpha1.QueryRequest]) (*connect.Response[storev1alpha1.QueryResponse], error) {
	return d.h.Query(ctx, r)
}

func (d direct) Transact(ctx context.Context, r *connect.Request[storev1alpha1.TransactRequest]) (*connect.Response[storev1alpha1.TransactResponse], error) {
	return d.h.Transact(ctx, r)
}

func (d direct) Add(ctx context.Context, r *connect.Request[storev1alpha1.AddRequest]) (*connect.Response[storev1alpha1.AddResponse], error) {
	return d.h.Add(ctx, r)
}

func (direct) TailLog(context.Context, *connect.Request[storev1alpha1.TailLogRequest]) (*connect.ServerStreamForClient[storev1alpha1.TailLogResponse], error) {
	return nil, connect.NewError(connect.CodeUnimplemented, nil)
}

// mem is a store of the port in memory, with the rules the kit leans on: keys, versions, conditions, expiry, indexes, paging, a counter
// and a change log. It is a test double and a small one; the drivers are the real thing.
type mem struct {
	storev1alpha1connect.UnimplementedItemServiceHandler
	mu    sync.Mutex
	items map[string]*entry
	log   []*storev1alpha1.TailLogResponse
}

type entry struct {
	value   []byte
	version uint64
	expires time.Time
	indexes []*commonv1alpha1.IndexEntry
	counter int64
}

func newMem() *mem {
	return &mem{items: map[string]*entry{}, log: []*storev1alpha1.TailLogResponse{{Sequence: 1}}}
}

func (e *entry) live() bool { return e.expires.IsZero() || e.expires.After(time.Now()) }

func (m *mem) liveItem(key string) *entry {
	if e, ok := m.items[key]; ok && e.live() {
		return e
	}
	return nil
}

func validKey(k []byte) bool {
	if len(k) == 0 || len(k) > 512 {
		return false
	}
	for _, b := range k {
		if b < 0x21 || b > 0x7e {
			return false
		}
	}
	return true
}

func bad(path string) error { return refusal.New(connect.CodeInvalidArgument, "address", path) }

func (*mem) Capabilities(context.Context, *connect.Request[storev1alpha1.CapabilitiesRequest]) (*connect.Response[storev1alpha1.CapabilitiesResponse], error) {
	return connect.NewResponse(&storev1alpha1.CapabilitiesResponse{Store: "test", TailLog: true, Counter: true, Durability: storev1alpha1.Durability_DURABILITY_LOSSY}), nil
}

func (e *entry) item(key string) *storev1alpha1.DriverItem {
	it := &storev1alpha1.DriverItem{Key: []byte(key), Version: e.version, Value: e.value, Indexes: e.indexes, Counter: e.counter}
	if !e.expires.IsZero() {
		it.ExpiresAt = timestamppb.New(e.expires)
	}
	return it
}

func (m *mem) Get(_ context.Context, req *connect.Request[storev1alpha1.ItemGetRequest]) (*connect.Response[storev1alpha1.ItemGetResponse], error) {
	if !validKey(req.Msg.GetKey()) {
		return nil, bad("key")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	e := m.liveItem(string(req.Msg.GetKey()))
	if e == nil {
		return nil, refusal.New(connect.CodeNotFound, "absent", "")
	}
	return connect.NewResponse(&storev1alpha1.ItemGetResponse{Item: e.item(string(req.Msg.GetKey()))}), nil
}

func (m *mem) Query(_ context.Context, req *connect.Request[storev1alpha1.QueryRequest]) (*connect.Response[storev1alpha1.QueryResponse], error) {
	prefix, token := string(req.Msg.GetPrefix()), string(req.Msg.GetPageToken())
	if token != "" && (!validKey([]byte(token)) || len(token) < len(prefix) || token[:len(prefix)] != prefix) {
		return nil, bad("page_token")
	}
	size := int(req.Msg.GetPageSize())
	if size <= 0 {
		size = 100
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	var keys []string
	for k, e := range m.items {
		if !e.live() || len(k) < len(prefix) || k[:len(prefix)] != prefix || k <= token {
			continue
		}
		if req.Msg.GetIndex() != "" {
			found := false
			for _, ix := range e.indexes {
				found = found || (ix.GetName() == req.Msg.GetIndex() && string(ix.GetValue()) == string(req.Msg.GetIndexValue()))
			}
			if !found {
				continue
			}
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)
	res := &storev1alpha1.QueryResponse{LogHead: uint64(len(m.log)), LogEpoch: 7}
	if len(keys) > size {
		keys = keys[:size]
		res.NextPageToken = []byte(keys[size-1])
	}
	for _, k := range keys {
		res.Items = append(res.Items, m.items[k].item(k))
	}
	return connect.NewResponse(res), nil
}

func (m *mem) Transact(_ context.Context, req *connect.Request[storev1alpha1.TransactRequest]) (*connect.Response[storev1alpha1.TransactResponse], error) {
	r := req.Msg
	m.mu.Lock()
	defer m.mu.Unlock()
	for i, c := range r.GetConditions() {
		if !validKey(c.GetKey()) {
			return nil, bad(fmt.Sprintf("conditions[%d].key", i))
		}
		e := m.liveItem(string(c.GetKey()))
		ok := (c.GetAbsent() && e == nil) || (c.GetVersion() != 0 && e != nil && e.version == c.GetVersion())
		if !ok {
			return nil, refusal.New(connect.CodeAborted, "version", fmt.Sprintf("conditions[%d]", i))
		}
	}
	for i, p := range r.GetPuts() {
		if !validKey(p.GetKey()) {
			return nil, bad(fmt.Sprintf("puts[%d].key", i))
		}
	}
	for i, d := range r.GetDeletes() {
		if !validKey(d.GetKey()) {
			return nil, bad(fmt.Sprintf("deletes[%d].key", i))
		}
	}
	for _, d := range r.GetDeletes() {
		if e := m.liveItem(string(d.GetKey())); e != nil {
			delete(m.items, string(d.GetKey()))
			if d.GetLog() {
				m.log = append(m.log, &storev1alpha1.TailLogResponse{Sequence: uint64(len(m.log)) + 1, Key: d.GetKey(), Version: e.version, Deleted: true})
			}
		}
	}
	res := &storev1alpha1.TransactResponse{}
	for _, p := range r.GetPuts() {
		k := string(p.GetKey())
		v := uint64(1)
		if old, ok := m.items[k]; ok {
			v = old.version + 1
		}
		e := &entry{value: p.GetValue(), version: v, indexes: p.GetIndexes()}
		if p.GetExpiresAt() != nil {
			e.expires = p.GetExpiresAt().AsTime()
		}
		m.items[k] = e
		res.Items = append(res.Items, e.item(k))
		if p.GetLog() {
			m.log = append(m.log, &storev1alpha1.TailLogResponse{Sequence: uint64(len(m.log)) + 1, Key: p.GetKey(), Version: v})
		}
	}
	return connect.NewResponse(res), nil
}

func (m *mem) Add(_ context.Context, req *connect.Request[storev1alpha1.AddRequest]) (*connect.Response[storev1alpha1.AddResponse], error) {
	r := req.Msg
	if !validKey(r.GetKey()) {
		return nil, bad("key")
	}
	if r.GetDelta() < 1 || r.GetCeiling() < 0 {
		return nil, refusal.New(connect.CodeInvalidArgument, "counter", "delta")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	k := string(r.GetKey())
	e := m.liveItem(k)
	if e == nil {
		v := uint64(0)
		if old, ok := m.items[k]; ok {
			v = old.version
		}
		e = &entry{version: v}
		if r.GetExpiresAt() != nil {
			e.expires = r.GetExpiresAt().AsTime()
		}
		m.items[k] = e
	}
	if e.counter+r.GetDelta() > r.GetCeiling() {
		return nil, refusal.New(connect.CodeResourceExhausted, "ceiling", "ceiling")
	}
	e.counter += r.GetDelta()
	e.version++
	return connect.NewResponse(&storev1alpha1.AddResponse{Counter: e.counter, Version: e.version}), nil
}

func (m *mem) TailLog(ctx context.Context, req *connect.Request[storev1alpha1.TailLogRequest], stream *connect.ServerStream[storev1alpha1.TailLogResponse]) error {
	next := req.Msg.GetFromSequence() + 1
	if req.Msg.GetFromSequence() == 0 {
		m.mu.Lock()
		next = uint64(len(m.log)) + 1
		m.mu.Unlock()
	}
	for {
		m.mu.Lock()
		var rows []*storev1alpha1.TailLogResponse
		for next <= uint64(len(m.log)) {
			rows = append(rows, proto.CloneOf(m.log[next-1]))
			next++
		}
		m.mu.Unlock()
		for _, row := range rows {
			if err := stream.Send(row); err != nil {
				return err
			}
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(5 * time.Millisecond):
		}
	}
}
