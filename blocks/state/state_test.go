package state_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/truvity/atoom/blocks/state"
	statev1alpha1 "github.com/truvity/atoom/blocks/state/gen/atoom/state/v1alpha1"
	"github.com/truvity/atoom/blocks/state/gen/atoom/state/v1alpha1/statev1alpha1connect"
	commonv1alpha1 "github.com/truvity/atoom/common/gen/atoom/common/v1alpha1"
	"github.com/truvity/atoom/common/refusal"
)

// The vectors of the address encoding, as the Rust block tests them.
func TestTheVectorsOfTheAddressEncoding(t *testing.T) {
	ok := [][4]string{
		{"prod", "acme", "session-chain", "q7x2m5nt4kz3c6vdp9ba8hwrfe"},
		{"prod", "acme", "data-key-wrap", "data/1/board-a"},
		{"prod", state.NoTenant, "lease", "adapter-github/sync"},
		{"prod", state.NoTenant, "client", "aws:reports:admin"},
		{"prod", state.NoTenant, "window", "address/cluster:main/1"},
		{"prod", "acme", "person", strings.Repeat("a", 63) + ":" + strings.Repeat("a", 64)},
	}
	for _, a := range ok {
		if err := state.ValidateAddress(a[0], a[1], a[2], a[3]); err != nil {
			t.Errorf("%v: %v", a, err)
		}
	}
	id := fmt.Sprintf("%0128d/%0128d", 0, 0)
	bad := []struct {
		a    [4]string
		path string
	}{
		{[4]string{"prod", "Acme", "person", "x"}, "tenant"},
		{[4]string{"Prod", "acme", "person", "x"}, "scope"},
		{[4]string{"prod", "acme", "Person", "x"}, "kind"},
		{[4]string{"prod", "acme", "person", "../x"}, "id[0]"},
		{[4]string{"prod", "acme", "person", "a//x"}, "id[1]"},
		{[4]string{"prod", "acme", "person", "x/"}, "id[1]"},
		{[4]string{"prod", "acme", "person", "a b"}, "id[0]"},
		{[4]string{"prod", "a:b", "person", "x"}, "tenant"},
		{[4]string{"a:b", "acme", "person", "x"}, "scope"},
		{[4]string{"prod", "acme", "a:b", "x"}, "kind"},
		{[4]string{"prod", "acme", "person", ":a"}, "id[0]"},
		{[4]string{"prod", "acme", "person", "a:"}, "id[0]"},
		{[4]string{"prod", "acme", "person", "x/a::b"}, "id[1]"},
		{[4]string{"prod", "acme", "person", "a:.."}, "id[0]"},
		{[4]string{"prod", "acme", "person", strings.Repeat("a", 64) + ":" + strings.Repeat("a", 64)}, "id[0]"},
		{[4]string{"prod", "acme", "person", ""}, "id[0]"},
		{[4]string{"prod", "acme", "person", id + "/" + fmt.Sprintf("%040d", 0)}, "address"},
	}
	for _, c := range bad {
		err := state.ValidateAddress(c.a[0], c.a[1], c.a[2], c.a[3])
		if p, _ := refusal.FieldPath(err); p != c.path {
			t.Errorf("%v: path %q, want %q (%v)", c.a, p, c.path, err)
		}
	}
	if err := state.ValidateAddress("prod", "acme", "person", id); err != nil {
		t.Errorf("an address of 274 bytes: %v", err)
	}
}

// fake is a block over a map, with the refusals of the real one for the cases the client meets.
type fake struct {
	statev1alpha1connect.UnimplementedStateServiceHandler
	mu     sync.Mutex
	items  map[string]*statev1alpha1.Item
	last   *statev1alpha1.WriteRequest
	lists  []*statev1alpha1.ListRequest
	counts []*statev1alpha1.CountRequest
	keyed  map[string]*statev1alpha1.CountResponse // the first answer of each idempotency key, by item and key
}

func key(a *statev1alpha1.Address) string { return a.GetTenant() + "/" + a.GetKind() + "/" + a.GetId() }

func (f *fake) Get(_ context.Context, r *connect.Request[statev1alpha1.GetRequest]) (*connect.Response[statev1alpha1.GetResponse], error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	it, ok := f.items[key(r.Msg.GetAddress())]
	if !ok {
		return nil, refusal.New(connect.CodeNotFound, "absent", "address")
	}
	if r.Msg.GetIfNoneMatch() == it.GetVersion() {
		return connect.NewResponse(&statev1alpha1.GetResponse{Unchanged: true}), nil
	}
	return connect.NewResponse(&statev1alpha1.GetResponse{Item: it}), nil
}

func (f *fake) Write(_ context.Context, r *connect.Request[statev1alpha1.WriteRequest]) (*connect.Response[statev1alpha1.WriteResponse], error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.last = r.Msg
	next := map[string]*statev1alpha1.Item{}
	for k, v := range f.items {
		next[k] = v
	}
	var out []*statev1alpha1.Item
	for i, op := range r.Msg.GetOperations() {
		k := key(op.GetAddress())
		cur, exists := next[k]
		switch op.GetVerb() {
		case statev1alpha1.Verb_CREATE:
			if exists {
				return nil, refusal.New(connect.CodeAlreadyExists, "taken", fmt.Sprintf("operations[%d].address", i))
			}
		case statev1alpha1.Verb_UPDATE, statev1alpha1.Verb_DELETE:
			if op.GetIfVersion() != 0 && (!exists || cur.GetVersion() != op.GetIfVersion()) {
				return nil, refusal.New(connect.CodeAborted, "version", fmt.Sprintf("operations[%d].if_version", i))
			}
		}
		if op.GetVerb() == statev1alpha1.Verb_DELETE {
			delete(next, k)
			continue
		}
		it := &statev1alpha1.Item{Address: op.GetAddress(), Version: cur.GetVersion() + 1, Value: op.GetValue(), Indexes: op.GetIndexes()}
		if op.GetTtl() != nil {
			it.ExpiresAt = timestamppb.New(time.Unix(1_700_000_000, 0).Add(op.GetTtl().AsDuration()))
		}
		next[k] = it
		out = append(out, it)
	}
	f.items = next
	return connect.NewResponse(&statev1alpha1.WriteResponse{Items: out}), nil
}

func (f *fake) Count(_ context.Context, r *connect.Request[statev1alpha1.CountRequest]) (*connect.Response[statev1alpha1.CountResponse], error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.counts = append(f.counts, r.Msg)
	k := key(r.Msg.GetAddress())
	cur := f.items[k]
	idem := r.Msg.GetIdempotencyKey()
	if first, ok := f.keyed[k+"|"+idem]; ok && idem != "" {
		return connect.NewResponse(&statev1alpha1.CountResponse{Counter: first.GetCounter(), Version: first.GetVersion(), Replayed: true}), nil
	}
	if cur.GetCounter()+r.Msg.GetDelta() > r.Msg.GetCeiling() {
		return nil, refusal.New(connect.CodeResourceExhausted, "ceiling", "ceiling")
	}
	it := &statev1alpha1.Item{Address: r.Msg.GetAddress(), Version: cur.GetVersion() + 1, Counter: cur.GetCounter() + r.Msg.GetDelta()}
	f.items[k] = it
	res := &statev1alpha1.CountResponse{Counter: it.GetCounter(), Version: it.GetVersion()}
	if idem != "" {
		if f.keyed == nil {
			f.keyed = map[string]*statev1alpha1.CountResponse{}
		}
		f.keyed[k+"|"+idem] = res
	}
	return connect.NewResponse(res), nil
}

func (f *fake) List(_ context.Context, r *connect.Request[statev1alpha1.ListRequest]) (*connect.Response[statev1alpha1.ListResponse], error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lists = append(f.lists, r.Msg)
	var all []*statev1alpha1.Item
	for _, it := range f.items {
		a := it.GetAddress()
		if a.GetKind() == r.Msg.GetKind() && a.GetTenant() == r.Msg.GetTenant() {
			all = append(all, it)
		}
	}
	// Ordered by id: a stable listing to page through.
	sort.Slice(all, func(i, j int) bool { return all[i].GetAddress().GetId() < all[j].GetAddress().GetId() })
	start := 0
	if t := r.Msg.GetPageToken(); t != "" {
		n, err := strconv.Atoi(t)
		if err != nil {
			return nil, refusal.New(connect.CodeInvalidArgument, "schema", "page_token")
		}
		start = n
	}
	size := int(r.Msg.GetPageSize())
	if size == 0 {
		size = 100
	}
	end := min(start+size, len(all))
	res := &statev1alpha1.ListResponse{Items: all[start:end]}
	if end < len(all) {
		res.NextPageToken = strconv.Itoa(end)
	}
	return connect.NewResponse(res), nil
}

// direct is an http.Client transport that calls the handler in process, with no network.
type direct struct{ h http.Handler }

func (d direct) RoundTrip(r *http.Request) (*http.Response, error) {
	rec := httptest.NewRecorder()
	d.h.ServeHTTP(rec, r)
	return rec.Result(), nil
}

func newClient(t *testing.T) (*state.Client[*commonv1alpha1.IndexEntry], *fake) {
	t.Helper()
	f := &fake{items: map[string]*statev1alpha1.Item{}}
	mux := http.NewServeMux()
	mux.Handle(statev1alpha1connect.NewStateServiceHandler(f))
	rpc := statev1alpha1connect.NewStateServiceClient(&http.Client{Transport: direct{mux}}, "http://block")
	c, err := state.New(rpc, "setting", func() *commonv1alpha1.IndexEntry { return &commonv1alpha1.IndexEntry{} })
	if err != nil {
		t.Fatal(err)
	}
	return c, f
}

func TestTheClientWritesAndReadsOneKind(t *testing.T) {
	ctx := context.Background()
	c, f := newClient(t)
	v := &commonv1alpha1.IndexEntry{Name: "n", Value: []byte("one")}
	made, err := c.Create(ctx, "acme", "a/b", v, state.WithAuthorization([]byte("auth")), state.WithIndex("by-owner", []byte("o")), state.WithTTL(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if made.Version != 1 || made.Tenant != "acme" || made.ID != "a/b" || !proto.Equal(made.Value, v) || made.ExpiresAt.IsZero() {
		t.Fatalf("created %+v", made)
	}
	if got := string(f.last.GetAuthorization()); got != "auth" {
		t.Errorf("the authorization sent is %q", got)
	}
	op := f.last.GetOperations()[0]
	if op.GetAddress().GetKind() != "setting" || op.GetTtl().AsDuration() != time.Minute || op.GetIndexes()[0].GetName() != "by-owner" {
		t.Errorf("the operation sent: %v", op)
	}
	if _, err := c.Create(ctx, "acme", "a/b", v); !errors.Is(err, state.ErrExists) {
		t.Errorf("a second create: %v", err)
	}
	got, err := c.Get(ctx, "acme", "a/b")
	if err != nil || !proto.Equal(got.Value, v) {
		t.Fatalf("get: %+v %v", got, err)
	}
	if _, err := c.Get(ctx, "acme", "a/b", state.IfNoneMatch(1)); !errors.Is(err, state.ErrUnchanged) {
		t.Errorf("unchanged: %v", err)
	}
	if _, err := c.Update(ctx, "acme", "a/b", v, 7); !errors.Is(err, state.ErrVersion) {
		t.Errorf("a stale update: %v", err)
	}
	up, err := c.Apply(ctx, "acme", "a/b", v)
	if err != nil || up.Version != 2 {
		t.Fatalf("apply: %+v %v", up, err)
	}
	if err := c.Delete(ctx, "acme", "a/b", 2); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Get(ctx, "acme", "a/b"); !errors.Is(err, state.ErrNotFound) {
		t.Errorf("after delete: %v", err)
	}
	all, err := c.CreateAll(ctx, []state.NewItem[*commonv1alpha1.IndexEntry]{{ID: "x", Value: v}, {ID: "y", Value: v, Indexes: []state.Index{{Name: "i", Value: []byte("1")}}}})
	if err != nil || len(all) != 2 {
		t.Fatalf("create all: %v %v", all, err)
	}
	if _, err := c.CreateAll(ctx, nil); err == nil {
		t.Error("an empty batch")
	}
}

func TestTheClientRefusesABadAddressBeforeTheCall(t *testing.T) {
	ctx := context.Background()
	c, f := newClient(t)
	v := &commonv1alpha1.IndexEntry{}
	for _, a := range [][2]string{{"-", "x"}, {"Acme", "x"}, {"", "a//b"}, {"", ""}} {
		_, err := c.Create(ctx, a[0], a[1], v)
		if r, _ := refusal.Reason(err); r != "address" {
			t.Errorf("%v: %v", a, err)
		}
	}
	if f.last != nil {
		t.Error("a call was made")
	}
	if _, err := c.Create(ctx, "", "x", v, state.WithTTL(-time.Second)); err == nil {
		t.Error("a negative TTL")
	}
	if _, err := state.New[*commonv1alpha1.IndexEntry](nil, "setting", nil); err == nil {
		t.Error("a nil client")
	}
}

// A listing pages through the tenant's items, and the request carries the kind, the tenant, the index and the consistency asked for.
func TestTheClientListsPages(t *testing.T) {
	ctx := context.Background()
	c, f := newClient(t)
	v := &commonv1alpha1.IndexEntry{Name: "n"}
	for _, id := range []string{"a", "b", "c", "d", "e"} {
		if _, err := c.Create(ctx, "acme", id, v); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := c.Create(ctx, "globex", "other", v); err != nil {
		t.Fatal(err)
	}
	var ids []string
	token := ""
	pages := 0
	for {
		items, next, err := c.List(ctx, "acme", state.PageSize(2), state.PageToken(token))
		if err != nil {
			t.Fatal(err)
		}
		pages++
		for _, it := range items {
			ids = append(ids, it.ID)
		}
		if next == "" {
			break
		}
		token = next
	}
	if pages != 3 || strings.Join(ids, ",") != "a,b,c,d,e" {
		t.Fatalf("pages %d ids %v", pages, ids)
	}
	if _, _, err := c.List(ctx, "acme", state.ByIndex("by-x", []byte("v")), state.Linearizable()); err != nil {
		t.Fatal(err)
	}
	last := f.lists[len(f.lists)-1]
	if last.GetKind() != "setting" || last.GetTenant() != "acme" || last.GetIndex() != "by-x" || string(last.GetIndexValue()) != "v" ||
		last.GetConsistency() != statev1alpha1.Consistency_LINEARIZABLE {
		t.Fatalf("list request = %v", last)
	}
	if f.lists[0].GetConsistency() != statev1alpha1.Consistency_CONSISTENCY_UNSPECIFIED {
		t.Fatalf("a listing that does not ask: %v", f.lists[0].GetConsistency())
	}
}

// A kind with no tenant is listed with the tenant "", which is empty on the wire (only the text address carries "-").
func TestTheTenantOfAListingIsEmptyOnTheWire(t *testing.T) {
	ctx := context.Background()
	c, f := newClient(t)
	if _, err := c.Create(ctx, "", "x", &commonv1alpha1.IndexEntry{}); err != nil {
		t.Fatal(err)
	}
	items, _, err := c.List(ctx, "")
	if err != nil || len(items) != 1 || items[0].Tenant != "" {
		t.Fatalf("list = %+v, %v", items, err)
	}
	if got := f.lists[0].GetTenant(); got != "" {
		t.Fatalf("the wire tenant of a List = %q, want empty", got)
	}
}

// A listing with a tenant that is not a part is refused before the call, and a refusal of the block keeps its reason.
func TestTheClientRefusesABadListingBeforeTheCall(t *testing.T) {
	ctx := context.Background()
	c, f := newClient(t)
	for _, tenant := range []string{"-", "Acme", "a/b"} {
		_, _, err := c.List(ctx, tenant)
		if connect.CodeOf(err) != connect.CodeInvalidArgument {
			t.Errorf("%q: %v, want invalid_argument", tenant, err)
		}
		if r, _ := refusal.Reason(err); r != "address" {
			t.Errorf("%q: reason %q, want address", tenant, r)
		}
	}
	if len(f.lists) != 0 {
		t.Fatal("a listing with a bad tenant reached the block")
	}
	_, _, err := c.List(ctx, "acme", state.PageToken("not-a-token"))
	if r, _ := refusal.Reason(err); r != "schema" {
		t.Fatalf("a bad token: %v", err)
	}
}

// One client of an either kind (SCOPE_EITHER) writes, reads and lists with no tenant and with one: the wire carries each as given, and
// the items are apart. Whether the kind takes a tenant is the block's check, so the client sends both.
func TestAnEitherKindIsUsedWithAndWithoutATenant(t *testing.T) {
	if n := statev1alpha1.Scope_SCOPE_EITHER.Number(); n != 3 {
		t.Fatalf("SCOPE_EITHER is %d on the wire, want 3", n)
	}
	ctx := context.Background()
	c, f := newClient(t)
	for _, tenant := range []string{"", "acme"} {
		if _, err := c.Create(ctx, tenant, "k", &commonv1alpha1.IndexEntry{Name: "in " + tenant}); err != nil {
			t.Fatalf("%q: %v", tenant, err)
		}
		if got := f.last.GetOperations()[0].GetAddress().GetTenant(); got != tenant {
			t.Fatalf("the wire tenant of a write = %q, want %q", got, tenant)
		}
	}
	for _, tenant := range []string{"", "acme"} {
		it, err := c.Get(ctx, tenant, "k")
		if err != nil || it.Tenant != tenant || it.Value.GetName() != "in "+tenant {
			t.Fatalf("get in %q = %+v, %v", tenant, it, err)
		}
		items, _, err := c.List(ctx, tenant)
		if err != nil || len(items) != 1 || items[0].Tenant != tenant {
			t.Fatalf("list in %q = %+v, %v", tenant, items, err)
		}
		if got := f.lists[len(f.lists)-1].GetTenant(); got != tenant {
			t.Fatalf("the wire tenant of a List = %q, want %q", got, tenant)
		}
	}
}

// Count adds to a counter, sends the authorization and the TTL, reads the counter back on Get and List, and maps the refusal at the
// ceiling to ErrCeiling (record 0041).
func TestTheClientCountsAndReadsTheCounter(t *testing.T) {
	ctx := context.Background()
	c, f := newClient(t)
	got, err := c.Count(ctx, "acme", "hits/a", 3, 5, state.WithAuthorization([]byte("auth")), state.WithTTL(time.Minute))
	if err != nil || got != (state.Counted{Counter: 3, Version: 1}) {
		t.Fatalf("count: %+v %v", got, err)
	}
	sent := f.counts[0]
	if string(sent.GetAuthorization()) != "auth" || sent.GetTtl().AsDuration() != time.Minute || sent.GetAddress().GetKind() != "setting" || sent.GetDelta() != 3 || sent.GetCeiling() != 5 {
		t.Errorf("the count sent: %v", sent)
	}
	if got, err = c.Count(ctx, "acme", "hits/a", 2, 5); err != nil || got.Counter != 5 {
		t.Fatalf("count to the ceiling: %+v %v", got, err)
	}
	if _, err := c.Count(ctx, "acme", "hits/a", 1, 5); !errors.Is(err, state.ErrCeiling) {
		t.Errorf("a count past the ceiling: %v", err)
	}
	item, err := c.Get(ctx, "acme", "hits/a")
	if err != nil || item.Counter != 5 || item.Version != 2 {
		t.Fatalf("get: %+v %v", item, err)
	}
	items, _, err := c.List(ctx, "acme")
	if err != nil || len(items) != 1 || items[0].Counter != 5 {
		t.Fatalf("list: %+v %v", items, err)
	}
	n := len(f.counts)
	for _, bad := range []func() error{
		func() error { _, err := c.Count(ctx, "Acme", "x", 1, 5); return err },
		func() error { _, err := c.Count(ctx, "acme", "a//b", 1, 5); return err },
		func() error { _, err := c.Count(ctx, "acme", "x", 1, 5, state.WithIndex("i", nil)); return err },
		func() error { _, err := c.Count(ctx, "acme", "x", 1, 5, state.WithTTL(-time.Second)); return err },
	} {
		if bad() == nil {
			t.Error("a bad count was sent")
		}
	}
	if len(f.counts) != n {
		t.Error("a bad count reached the block")
	}
}

// WithIdempotencyKey sends the key of a Count, and a repeat is answered as one (Counted.Replayed, record 0044).
func TestTheClientSendsTheIdempotencyKeyOfACount(t *testing.T) {
	ctx := context.Background()
	c, f := newClient(t)
	first, err := c.Count(ctx, "acme", "hits/k", 2, 10, state.WithIdempotencyKey("op-1"))
	if err != nil || first != (state.Counted{Counter: 2, Version: 1}) {
		t.Fatalf("the first count: %+v %v", first, err)
	}
	if sent := f.counts[0]; sent.GetIdempotencyKey() != "op-1" {
		t.Errorf("the count sent the key %q", sent.GetIdempotencyKey())
	}
	again, err := c.Count(ctx, "acme", "hits/k", 2, 10, state.WithIdempotencyKey("op-1"))
	if err != nil || again != (state.Counted{Counter: 2, Version: 1, Replayed: true}) {
		t.Fatalf("the repeat: %+v %v", again, err)
	}
	if got, err := c.Count(ctx, "acme", "hits/k", 1, 10); err != nil || got.Replayed || got.Counter != 3 {
		t.Fatalf("a count with no key: %+v %v", got, err)
	}
}
