// Package scopedtest is the test set of the scoped handler of the item port (record 0043): that two scopes of one store never see each
// other, through every call of the port. A driver's own tests run it over a store of their own, so that the handler is proved against
// each engine that a consumer can put under it, and not against a double.
//
//	func TestScoped(t *testing.T) {
//	    scopedtest.Run(t, func(t *testing.T) storev1alpha1connect.ItemServiceClient { return clientOfANewStore(t) })
//	}
//
// This is test support: only _test.go files may import it (docs/architecture.md, "no program imports test support").
package scopedtest

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sort"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/timestamppb"

	commonv1alpha1 "github.com/truvity/atoom/common/gen/atoom/common/v1alpha1"
	"github.com/truvity/atoom/common/refusal"
	storev1alpha1 "github.com/truvity/atoom/store/gen/atoom/store/v1alpha1"
	"github.com/truvity/atoom/store/gen/atoom/store/v1alpha1/storev1alpha1connect"
	"github.com/truvity/atoom/store/scoped"
)

var runs atomic.Int64

// Run makes one store with newStore and runs every case over it, each case with scopes of its own, so that a case never meets what
// another left. The store is the driver's client as a consumer would hold it; the cases that need the change log or the counter run when
// the store's Capabilities say it has one.
func Run(t *testing.T, newStore func(t *testing.T) storev1alpha1connect.ItemServiceClient) {
	t.Helper()
	raw := newStore(t)
	caps, err := raw.Capabilities(context.Background(), connect.NewRequest(&storev1alpha1.CapabilitiesRequest{}))
	if err != nil {
		t.Fatalf("Capabilities: %v", err)
	}
	run := fmt.Sprintf("kit%d-%d", time.Now().UnixNano()%1_000_000_000, runs.Add(1))
	var n atomic.Int64
	for _, c := range []struct {
		name string
		f    func(*testing.T, *env)
		need func(*storev1alpha1.CapabilitiesResponse) bool
	}{
		{"get_put_delete_are_apart", getPutDelete, nil},
		{"a_key_cannot_name_another_scope", escape, nil},
		{"a_scope_that_starts_like_another_is_apart", lookalike, nil},
		{"an_empty_key_is_refused", emptyKey, nil},
		{"query_lists_only_the_scope", queryPrefix, nil},
		{"query_pages_and_tokens_stay_in_the_scope", queryPages, nil},
		{"query_by_index_entry_stays_in_the_scope", queryIndex, nil},
		{"conditions_cannot_reach_another_scope", conditions, nil},
		{"a_transaction_is_all_or_none_in_a_scope", allOrNone, nil},
		{"expiry_is_the_drivers_and_is_per_item", expiry, nil},
		{"a_counter_is_per_scope", counter, func(c *storev1alpha1.CapabilitiesResponse) bool { return c.GetCounter() }},
		{"an_idempotency_key_is_per_scope", idempotencyKey, func(c *storev1alpha1.CapabilitiesResponse) bool { return c.GetCounterIdempotent() }},
		{"the_change_log_is_filtered_to_the_scope", changeLog, func(c *storev1alpha1.CapabilitiesResponse) bool { return c.GetTailLog() }},
		{"a_prefix_that_is_not_a_scope_is_refused", badPrefix, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			if c.need != nil && !c.need(caps.Msg) {
				t.Skip("SKIP: the driver does not declare the call in Capabilities")
			}
			id := n.Add(1)
			c.f(t, newEnv(t, raw, fmt.Sprintf("%s-%d", run, id)))
		})
	}
}

// env is two scopes of one store, a client of each and the raw client of the driver.
type env struct {
	raw          storev1alpha1connect.ItemServiceClient
	a, b         storev1alpha1connect.ItemServiceClient
	pa, pb       string // the prefixes
	nameA, nameB string // the prefixes without their slash
}

func newEnv(t *testing.T, raw storev1alpha1connect.ItemServiceClient, id string) *env {
	t.Helper()
	e := &env{raw: raw, nameA: id + "-a", nameB: id + "-b"}
	e.pa, e.pb = e.nameA+"/", e.nameB+"/"
	e.a = mount(t, raw, e.pa)
	e.b = mount(t, raw, e.pb)
	return e
}

// mount serves the scoped handler of a prefix on a local server and returns a client of it.
func mount(t *testing.T, raw storev1alpha1connect.ItemServiceClient, prefix string) storev1alpha1connect.ItemServiceClient {
	t.Helper()
	svc, err := scoped.New(raw, prefix)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.Handle(svc.Handler())
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return storev1alpha1connect.NewItemServiceClient(srv.Client(), srv.URL)
}

func put(key, value string, indexes ...[2]string) *storev1alpha1.Put {
	p := &storev1alpha1.Put{Key: []byte(key), Value: []byte(value)}
	for _, ix := range indexes {
		p.Indexes = append(p.Indexes, &commonv1alpha1.IndexEntry{Name: ix[0], Value: []byte(ix[1])})
	}
	return p
}

func transact(t *testing.T, c storev1alpha1connect.ItemServiceClient, req *storev1alpha1.TransactRequest) (*storev1alpha1.TransactResponse, error) {
	t.Helper()
	res, err := c.Transact(context.Background(), connect.NewRequest(req))
	if err != nil {
		return nil, err
	}
	return res.Msg, nil
}

func mustPut(t *testing.T, c storev1alpha1connect.ItemServiceClient, puts ...*storev1alpha1.Put) *storev1alpha1.TransactResponse {
	t.Helper()
	res, err := transact(t, c, &storev1alpha1.TransactRequest{Puts: puts})
	if err != nil {
		t.Fatalf("put: %v", err)
	}
	return res
}

func get(c storev1alpha1connect.ItemServiceClient, key string) (*storev1alpha1.DriverItem, error) {
	res, err := c.Get(context.Background(), connect.NewRequest(&storev1alpha1.ItemGetRequest{Key: []byte(key), Linearizable: true}))
	if err != nil {
		return nil, err
	}
	return res.Msg.GetItem(), nil
}

func mustGet(t *testing.T, c storev1alpha1connect.ItemServiceClient, key string) *storev1alpha1.DriverItem {
	t.Helper()
	it, err := get(c, key)
	if err != nil {
		t.Fatalf("get %q: %v", key, err)
	}
	return it
}

func absent(t *testing.T, c storev1alpha1connect.ItemServiceClient, key, what string) {
	t.Helper()
	_, err := get(c, key)
	if want := "not_found/absent"; reason(err) != want {
		t.Fatalf("%s: get %q = %q, want %q", what, key, reason(err), want)
	}
}

// reason is code/reason of an error, or what it is when it is no refusal.
func reason(err error) string {
	if err == nil {
		return "no error"
	}
	var ce *connect.Error
	if !errors.As(err, &ce) {
		return "not a connect error: " + err.Error()
	}
	r, _ := refusal.Reason(err)
	return ce.Code().String() + "/" + r
}

func query(t *testing.T, c storev1alpha1connect.ItemServiceClient, req *storev1alpha1.QueryRequest) *storev1alpha1.QueryResponse {
	t.Helper()
	req.Linearizable = true
	res, err := c.Query(context.Background(), connect.NewRequest(req))
	if err != nil {
		t.Fatalf("query %q: %v", req.GetPrefix(), err)
	}
	return res.Msg
}

// all lists every key of a prefix, page by page, and follows the tokens.
func all(t *testing.T, c storev1alpha1connect.ItemServiceClient, prefix string, size int32) []string {
	t.Helper()
	var keys []string
	var token []byte
	for range 100 {
		res := query(t, c, &storev1alpha1.QueryRequest{Prefix: []byte(prefix), PageSize: size, PageToken: token})
		for _, it := range res.GetItems() {
			keys = append(keys, string(it.GetKey()))
		}
		token = res.GetNextPageToken()
		if len(token) == 0 {
			return keys
		}
	}
	t.Fatal("a listing does not end")
	return nil
}

func equal(t *testing.T, what string, got, want []string) {
	t.Helper()
	g, w := append([]string(nil), got...), append([]string(nil), want...)
	sort.Strings(g)
	sort.Strings(w)
	if fmt.Sprint(g) != fmt.Sprint(w) {
		t.Fatalf("%s: got %q, want %q", what, got, want)
	}
}

// getPutDelete: one key name in two scopes is two items; each scope's write, read and delete touch its own, and the driver holds the
// scope before the key.
func getPutDelete(t *testing.T, e *env) {
	a := mustPut(t, e.a, put("k", "from-a")).GetItems()
	b := mustPut(t, e.b, put("k", "from-b")).GetItems()
	if string(a[0].GetKey()) != "k" || a[0].GetVersion() != 1 || string(b[0].GetKey()) != "k" || b[0].GetVersion() != 1 {
		t.Fatalf("the answer of a put has the driver's key or version: %v %v", a[0], b[0])
	}
	if it := mustGet(t, e.a, "k"); string(it.GetValue()) != "from-a" || string(it.GetKey()) != "k" {
		t.Fatalf("a reads %v", it)
	}
	if it := mustGet(t, e.b, "k"); string(it.GetValue()) != "from-b" || string(it.GetKey()) != "k" {
		t.Fatalf("b reads %v", it)
	}
	if it := mustGet(t, e.raw, e.pa+"k"); string(it.GetValue()) != "from-a" {
		t.Fatalf("the driver holds %v under a's prefix", it)
	}
	if _, err := get(e.raw, "k"); reason(err) != "not_found/absent" {
		t.Fatalf("the driver holds a key with no scope: %v", reason(err))
	}
	// An update in one scope moves its version only.
	if r := mustPut(t, e.a, put("k", "again")).GetItems()[0]; r.GetVersion() != 2 {
		t.Fatalf("a's second write is version %d", r.GetVersion())
	}
	if mustGet(t, e.b, "k").GetVersion() != 1 {
		t.Fatal("a write of a changed b's version")
	}
	// A delete in one scope removes its item only.
	if _, err := transact(t, e.a, &storev1alpha1.TransactRequest{Deletes: []*storev1alpha1.Delete{{Key: []byte("k")}}}); err != nil {
		t.Fatal(err)
	}
	absent(t, e.a, "k", "after a's delete")
	if string(mustGet(t, e.b, "k").GetValue()) != "from-b" {
		t.Fatal("a's delete removed b's item")
	}
}

// escape: nothing a tenant writes as a key reaches another scope; it is only bytes of its own key.
func escape(t *testing.T, e *env) {
	mustPut(t, e.b, put("secret", "b"), put("x/y", "b"))
	hostile := []string{
		e.pb + "secret",              // b's prefix, spelt out
		"../" + e.pb + "secret",      // a way out, in a file system's terms
		"/" + e.pb + "secret",        // a rooted one
		"x/../../" + e.pb + "secret", // deep
		e.nameB + "/./secret",        // b's name with a dot segment
		"secret",                     // b's own key name
		"x/y",                        // b's second key
		string([]byte{'a', '/', '.', '/'}) + "secret",
	}
	for _, k := range hostile {
		mustPut(t, e.a, put(k, "a"))
	}
	for _, k := range hostile {
		if string(mustGet(t, e.raw, e.pa+k).GetValue()) != "a" {
			t.Fatalf("a's key %q is not under a's prefix in the driver", k)
		}
	}
	for k, want := range map[string]string{"secret": "b", "x/y": "b"} {
		if got := string(mustGet(t, e.b, k).GetValue()); got != want {
			t.Fatalf("b's %q is %q after a wrote hostile keys", k, got)
		}
	}
	for _, k := range hostile[:5] {
		absent(t, e.b, k, "b reads a hostile name of a")
	}
	// Each scope lists its own keys, and only them.
	equal(t, "b's keys", all(t, e.b, "", 0), []string{"secret", "x/y"})
	if got := all(t, e.a, "", 0); len(got) != len(hostile) {
		t.Fatalf("a lists %d keys, wrote %d: %q", len(got), len(hostile), got)
	}
	// A delete of a hostile name removes a's item and nobody else's.
	if _, err := transact(t, e.a, &storev1alpha1.TransactRequest{Deletes: []*storev1alpha1.Delete{{Key: []byte(e.pb + "secret")}, {Key: []byte("secret")}}}); err != nil {
		t.Fatal(err)
	}
	for k, want := range map[string]string{"secret": "b", "x/y": "b"} {
		if got := string(mustGet(t, e.b, k).GetValue()); got != want {
			t.Fatalf("a's delete of a hostile name changed b's %q", k)
		}
	}
}

// lookalike: a scope whose name starts with the name of another is not under it, because every scope ends in a slash.
func lookalike(t *testing.T, e *env) {
	short := mount(t, e.raw, e.nameA+"-x/")
	long := mount(t, e.raw, e.nameA+"-xy/")
	mustPut(t, short, put("k", "short"))
	mustPut(t, long, put("k", "long"), put("k2", "long"))
	equal(t, "the short scope's keys", all(t, short, "", 0), []string{"k"})
	equal(t, "the long scope's keys", all(t, long, "", 0), []string{"k", "k2"})
	equal(t, "a's keys (a name that is a prefix of both)", all(t, e.a, "", 0), nil)
	if string(mustGet(t, short, "k").GetValue()) != "short" || string(mustGet(t, long, "k").GetValue()) != "long" {
		t.Fatal("a scope read the item of the other")
	}
}

// emptyKey: the empty key would be the scope itself, a key no tenant holds; it is refused as a driver refuses it.
func emptyKey(t *testing.T, e *env) {
	ctx := context.Background()
	want := "invalid_argument/address"
	if _, err := e.a.Get(ctx, connect.NewRequest(&storev1alpha1.ItemGetRequest{})); reason(err) != want {
		t.Fatalf("get of the empty key: %s", reason(err))
	}
	if _, err := transact(t, e.a, &storev1alpha1.TransactRequest{Puts: []*storev1alpha1.Put{put("", "x")}}); reason(err) != want {
		t.Fatalf("put of the empty key: %s", reason(err))
	} else if p, _ := refusal.FieldPath(err); p != "puts[0].key" {
		t.Fatalf("the field path is %q", p)
	}
	if _, err := transact(t, e.a, &storev1alpha1.TransactRequest{Deletes: []*storev1alpha1.Delete{{}}}); reason(err) != want {
		t.Fatalf("delete of the empty key: %s", reason(err))
	}
	if _, err := transact(t, e.a, &storev1alpha1.TransactRequest{Conditions: []*storev1alpha1.Condition{{Expect: &storev1alpha1.Condition_Absent{Absent: true}}}}); reason(err) != want {
		t.Fatalf("condition on the empty key: %s", reason(err))
	}
	if _, err := e.a.Add(ctx, connect.NewRequest(&storev1alpha1.AddRequest{Delta: 1, Ceiling: 1})); err == nil {
		t.Fatal("an add to the empty key is accepted")
	}
	if _, err := get(e.raw, e.pa); reason(err) != "not_found/absent" {
		t.Fatalf("the driver holds an item at the scope itself: %s", reason(err))
	}
}

// queryPrefix: a listing, with a prefix or with none, shows the scope's keys, stripped, and a listing by a prefix narrows inside it.
func queryPrefix(t *testing.T, e *env) {
	mustPut(t, e.a, put("a/1", "a"), put("a/2", "a"), put("b/1", "a"))
	mustPut(t, e.b, put("a/1", "b"), put("a/3", "b"), put("c/1", "b"))
	equal(t, "a, no prefix", all(t, e.a, "", 0), []string{"a/1", "a/2", "b/1"})
	equal(t, "b, no prefix", all(t, e.b, "", 0), []string{"a/1", "a/3", "c/1"})
	equal(t, "a, prefix a/", all(t, e.a, "a/", 0), []string{"a/1", "a/2"})
	equal(t, "b, prefix a/", all(t, e.b, "a/", 0), []string{"a/1", "a/3"})
	equal(t, "a, a prefix that only b has", all(t, e.a, "c/", 0), nil)
	// The prefix of a request names the other scope: it is a name in this one.
	equal(t, "a, b's prefix as a prefix", all(t, e.a, e.pb, 0), nil)
	for _, it := range query(t, e.a, &storev1alpha1.QueryRequest{Prefix: []byte("a/")}).GetItems() {
		if !bytes.HasPrefix(it.GetKey(), []byte("a/")) || bytes.HasPrefix(it.GetKey(), []byte(e.pa)) {
			t.Fatalf("an item of the listing has the key %q", it.GetKey())
		}
	}
}

// queryPages: the page tokens are in the tenant's keys, round trip, and a token cannot take a listing out of the scope.
func queryPages(t *testing.T, e *env) {
	var want []string
	for i := range 7 {
		k := fmt.Sprintf("k%02d", i)
		want = append(want, k)
		mustPut(t, e.a, put(k, "a"))
		mustPut(t, e.b, put(k, "b"), put(fmt.Sprintf("k%02d-b", i), "b"))
	}
	first := query(t, e.a, &storev1alpha1.QueryRequest{PageSize: 3})
	if len(first.GetItems()) != 3 || string(first.GetNextPageToken()) != "k02" {
		t.Fatalf("the first page has %d items and the token %q, want 3 and the last key of the page, k02", len(first.GetItems()), first.GetNextPageToken())
	}
	equal(t, "a, pages of 3", all(t, e.a, "", 3), want)
	equal(t, "a, pages of 1", all(t, e.a, "", 1), want)
	// A token that is not under the request's prefix is refused by the driver's rule, in the tenant's words.
	_, err := e.a.Query(context.Background(), connect.NewRequest(&storev1alpha1.QueryRequest{Prefix: []byte("k0"), PageToken: []byte("z"), Linearizable: true}))
	if reason(err) != "invalid_argument/address" {
		t.Fatalf("a token outside the request's prefix: %s", reason(err))
	}
	// A token that names the other scope, or a way out, is a key of this one: the listing goes on after it, and holds a's keys only.
	for _, tok := range []string{e.pb + "k00", "../" + e.pb + "k00", "/", "~"} {
		res, err := e.a.Query(context.Background(), connect.NewRequest(&storev1alpha1.QueryRequest{PageToken: []byte(tok), Linearizable: true}))
		if err != nil {
			if reason(err) != "invalid_argument/address" {
				t.Fatalf("token %q: %s", tok, reason(err))
			}
			continue
		}
		for _, it := range res.Msg.GetItems() {
			found := false
			for _, w := range want {
				found = found || string(it.GetKey()) == w
			}
			if !found {
				t.Fatalf("token %q: the listing of a holds %q", tok, it.GetKey())
			}
		}
	}
}

// queryIndex: the same index name and value in two scopes list only the scope's own items, and the entries stay what the writer made.
func queryIndex(t *testing.T, e *env) {
	mustPut(t, e.a, put("s1", "a", [2]string{"sub", "u1"}), put("s2", "a", [2]string{"sub", "u2"}))
	mustPut(t, e.b, put("s1", "b", [2]string{"sub", "u1"}), put("s9", "b", [2]string{"sub", "u1"}))
	list := func(c storev1alpha1connect.ItemServiceClient, value string) []string {
		var keys []string
		for _, it := range query(t, c, &storev1alpha1.QueryRequest{Index: "sub", IndexValue: []byte(value)}).GetItems() {
			keys = append(keys, string(it.GetKey()))
		}
		return keys
	}
	equal(t, "a, sub=u1", list(e.a, "u1"), []string{"s1"})
	equal(t, "b, sub=u1", list(e.b, "u1"), []string{"s1", "s9"})
	equal(t, "a, sub=u2", list(e.a, "u2"), []string{"s2"})
	equal(t, "b, sub=u2", list(e.b, "u2"), nil)
	// Under a prefix too, and the entries of an item come back as written.
	res := query(t, e.a, &storev1alpha1.QueryRequest{Prefix: []byte("s"), Index: "sub", IndexValue: []byte("u1")})
	if len(res.GetItems()) != 1 || len(res.GetItems()[0].GetIndexes()) != 1 || res.GetItems()[0].GetIndexes()[0].GetName() != "sub" || string(res.GetItems()[0].GetIndexes()[0].GetValue()) != "u1" {
		t.Fatalf("an item listed by its index entry: %v", res.GetItems())
	}
	equal(t, "b by the prefix of a's key that b also has", func() []string {
		var keys []string
		for _, it := range query(t, e.b, &storev1alpha1.QueryRequest{Prefix: []byte("s9"), Index: "sub", IndexValue: []byte("u1")}).GetItems() {
			keys = append(keys, string(it.GetKey()))
		}
		return keys
	}(), []string{"s9"})
}

// conditions: a condition names a key of its own scope, so another scope's item neither satisfies it nor fails it.
func conditions(t *testing.T, e *env) {
	mustPut(t, e.b, put("k", "b"))
	// A creates the key that b holds: absent holds in a.
	if _, err := transact(t, e.a, &storev1alpha1.TransactRequest{
		Conditions: []*storev1alpha1.Condition{{Key: []byte("k"), Expect: &storev1alpha1.Condition_Absent{Absent: true}}},
		Puts:       []*storev1alpha1.Put{put("k", "a")},
	}); err != nil {
		t.Fatalf("a create of a key that only b holds: %v", err)
	}
	// B's version is 1, a's is 1 too; move a's to 2 and b's condition on version 2 must still fail.
	mustPut(t, e.a, put("k", "a2"))
	_, err := transact(t, e.b, &storev1alpha1.TransactRequest{
		Conditions: []*storev1alpha1.Condition{{Key: []byte("k"), Expect: &storev1alpha1.Condition_Version{Version: 2}}},
		Puts:       []*storev1alpha1.Put{put("k", "b-changed")},
	})
	if reason(err) != "aborted/version" {
		t.Fatalf("b's condition on a's version: %s", reason(err))
	}
	if p, _ := refusal.FieldPath(err); p != "conditions[0]" {
		t.Fatalf("the field path of the failed condition is %q", p)
	}
	if string(mustGet(t, e.b, "k").GetValue()) != "b" {
		t.Fatal("b's item changed under a condition that failed")
	}
	// A condition on a key a scope does not have fails, though the other has it: the version of the other's item does not count.
	_, err = transact(t, e.a, &storev1alpha1.TransactRequest{
		Conditions: []*storev1alpha1.Condition{{Key: []byte("only-b"), Expect: &storev1alpha1.Condition_Version{Version: 1}}},
		Puts:       []*storev1alpha1.Put{put("only-b", "a")},
	})
	mustPut(t, e.b, put("only-b", "b"))
	_, err2 := transact(t, e.a, &storev1alpha1.TransactRequest{
		Conditions: []*storev1alpha1.Condition{{Key: []byte("only-b"), Expect: &storev1alpha1.Condition_Version{Version: 1}}},
		Puts:       []*storev1alpha1.Put{put("only-b", "a")},
	})
	if reason(err) != "aborted/version" || reason(err2) != "aborted/version" {
		t.Fatalf("a's condition on a key that only b has: %s, then %s", reason(err), reason(err2))
	}
	absent(t, e.a, "only-b", "after a's refused conditional puts")
	// A conditional update that is right in its own scope applies there only.
	if _, err := transact(t, e.b, &storev1alpha1.TransactRequest{
		Conditions: []*storev1alpha1.Condition{{Key: []byte("k"), Expect: &storev1alpha1.Condition_Version{Version: 1}}},
		Puts:       []*storev1alpha1.Put{put("k", "b2")},
	}); err != nil {
		t.Fatalf("b's own conditional update: %v", err)
	}
	if string(mustGet(t, e.a, "k").GetValue()) != "a2" || mustGet(t, e.a, "k").GetVersion() != 2 {
		t.Fatal("b's conditional update changed a's item")
	}
}

// allOrNone: a Transact with a failed condition applies nothing, in either scope.
func allOrNone(t *testing.T, e *env) {
	mustPut(t, e.a, put("keep", "a"))
	mustPut(t, e.b, put("keep", "b"), put("other", "b"))
	_, err := transact(t, e.a, &storev1alpha1.TransactRequest{
		Conditions: []*storev1alpha1.Condition{{Key: []byte("missing"), Expect: &storev1alpha1.Condition_Version{Version: 1}}},
		Puts:       []*storev1alpha1.Put{put("new", "a")},
		Deletes:    []*storev1alpha1.Delete{{Key: []byte("keep")}},
	})
	if reason(err) != "aborted/version" {
		t.Fatalf("the failed transaction: %s", reason(err))
	}
	absent(t, e.a, "new", "after a failed transaction")
	if string(mustGet(t, e.a, "keep").GetValue()) != "a" {
		t.Fatal("a failed transaction deleted an item")
	}
	// The same names in b are b's and are untouched by a transaction that succeeds in a.
	if _, err := transact(t, e.a, &storev1alpha1.TransactRequest{
		Puts:    []*storev1alpha1.Put{put("new", "a")},
		Deletes: []*storev1alpha1.Delete{{Key: []byte("keep")}},
	}); err != nil {
		t.Fatal(err)
	}
	absent(t, e.a, "keep", "after a's delete")
	equal(t, "b's keys", all(t, e.b, "", 0), []string{"keep", "other"})
}

// expiry: the expiry is the item's, the driver's rule on it holds in each scope, and an item that has expired in one scope does not
// hide or end the same key in another.
func expiry(t *testing.T, e *env) {
	past := timestamppb.New(time.Now().Add(-time.Minute))
	future := timestamppb.New(time.Unix(time.Now().Unix()+3600, 0))
	a := put("gone", "a")
	a.ExpiresAt = past
	b := put("gone", "b")
	l := put("live", "a")
	l.ExpiresAt = future
	mustPut(t, e.a, a, l)
	mustPut(t, e.b, b)
	absent(t, e.a, "gone", "an item past its expiry")
	if string(mustGet(t, e.b, "gone").GetValue()) != "b" {
		t.Fatal("an item that expired in a hid b's item of the same key")
	}
	got := mustGet(t, e.a, "live")
	if got.GetExpiresAt().GetSeconds() != future.GetSeconds() {
		t.Fatalf("the expiry of an item comes back as %v, want %v", got.GetExpiresAt(), future)
	}
	equal(t, "a's keys, the expired one skipped", all(t, e.a, "", 0), []string{"live"})
	equal(t, "b's keys", all(t, e.b, "", 0), []string{"gone"})
	// A condition on an item past its expiry does not see it.
	if _, err := transact(t, e.a, &storev1alpha1.TransactRequest{
		Conditions: []*storev1alpha1.Condition{{Key: []byte("gone"), Expect: &storev1alpha1.Condition_Version{Version: 1}}},
		Puts:       []*storev1alpha1.Put{put("gone", "x")},
	}); reason(err) != "aborted/version" {
		t.Fatalf("a condition on an expired item: %s", reason(err))
	}
}

// counter: a counter is per scope, and a ceiling is a scope's own.
func counter(t *testing.T, e *env) {
	ctx := context.Background()
	add := func(c storev1alpha1connect.ItemServiceClient, delta, ceiling int64) (*storev1alpha1.AddResponse, error) {
		res, err := c.Add(ctx, connect.NewRequest(&storev1alpha1.AddRequest{Key: []byte("hits"), Delta: delta, Ceiling: ceiling}))
		if err != nil {
			return nil, err
		}
		return res.Msg, nil
	}
	for i := int64(1); i <= 3; i++ {
		if r, err := add(e.a, 1, 3); err != nil || r.GetCounter() != i {
			t.Fatalf("a's add %d: %v %v", i, r, err)
		}
	}
	if _, err := add(e.a, 1, 3); reason(err) != "resource_exhausted/ceiling" {
		t.Fatalf("a's add over the ceiling: %s", reason(err))
	}
	if r, err := add(e.b, 2, 3); err != nil || r.GetCounter() != 2 {
		t.Fatalf("b's add after a reached its ceiling: %v %v", r, err)
	}
	if it := mustGet(t, e.a, "hits"); it.GetCounter() != 3 || string(it.GetKey()) != "hits" {
		t.Fatalf("a's counter reads %v", it)
	}
	if it := mustGet(t, e.raw, e.pb+"hits"); it.GetCounter() != 2 {
		t.Fatalf("the driver's counter under b's prefix reads %v", it)
	}
}

// idempotencyKey: the key of an add names an add of the scope's own item (record 0044): the same key in another scope is another add, and a
// repeat in a scope is answered from that scope's item.
func idempotencyKey(t *testing.T, e *env) {
	ctx := context.Background()
	add := func(c storev1alpha1connect.ItemServiceClient, delta int64) *storev1alpha1.AddResponse {
		t.Helper()
		res, err := c.Add(ctx, connect.NewRequest(&storev1alpha1.AddRequest{Key: []byte("keyed"), Delta: delta, Ceiling: 10, IdempotencyKey: "op"}))
		if err != nil {
			t.Fatalf("an add with a key: %v", err)
		}
		return res.Msg
	}
	if r := add(e.a, 2); r.GetCounter() != 2 || r.GetReplayed() {
		t.Fatalf("a's first add: %v", r)
	}
	if r := add(e.b, 3); r.GetCounter() != 3 || r.GetReplayed() {
		t.Fatalf("b's add with the key a used: %v", r)
	}
	if r := add(e.a, 2); r.GetCounter() != 2 || !r.GetReplayed() {
		t.Fatalf("a's repeat: %v", r)
	}
	if it := mustGet(t, e.raw, e.pb+"keyed"); it.GetCounter() != 3 {
		t.Fatalf("the driver's counter under b's prefix reads %v", it)
	}
}

// changeLog: a scope's tail has the rows of its keys, with the key as the tenant wrote it, and none of another scope's.
func changeLog(t *testing.T, e *env) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	type row struct {
		key     string
		deleted bool
	}
	pos := query(t, e.raw, &storev1alpha1.QueryRequest{Prefix: []byte(e.pa + "none/")})
	rows := make(chan row, 16)
	failed := make(chan error, 1)
	// The call returns when the first row is on the wire, so it runs on its own, from a position that the writes below come after.
	go func() {
		stream, err := e.a.TailLog(ctx, connect.NewRequest(&storev1alpha1.TailLogRequest{FromSequence: pos.GetLogHead(), LogEpoch: pos.GetLogEpoch()}))
		if err != nil {
			failed <- err
			return
		}
		defer func() { _ = stream.Close() }()
		for stream.Receive() {
			m := stream.Msg()
			rows <- row{string(m.GetKey()), m.GetDeleted()}
		}
		failed <- stream.Err()
	}()
	logged := func(key string) *storev1alpha1.Put { p := put(key, "v"); p.Log = true; return p }
	mustPut(t, e.b, logged("b1"))
	mustPut(t, e.a, logged("a1"))
	mustPut(t, e.b, logged("b2"))
	mustPut(t, e.a, logged("a2"))
	if _, err := transact(t, e.b, &storev1alpha1.TransactRequest{Deletes: []*storev1alpha1.Delete{{Key: []byte("b1"), Log: true}}}); err != nil {
		t.Fatal(err)
	}
	if _, err := transact(t, e.a, &storev1alpha1.TransactRequest{Deletes: []*storev1alpha1.Delete{{Key: []byte("a1"), Log: true}}}); err != nil {
		t.Fatal(err)
	}
	var got []row
	for len(got) < 3 {
		select {
		case r := <-rows:
			got = append(got, r)
		case err := <-failed:
			t.Fatalf("the stream ended after %v: %v", got, err)
		case <-ctx.Done():
			t.Fatalf("the tail gave %v in 30 seconds", got)
		}
	}
	want := []row{{"a1", false}, {"a2", false}, {"a1", true}}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("a's tail is %v, want %v", got, want)
	}
}

// badPrefix: a scope is a name and a slash.
func badPrefix(t *testing.T, e *env) {
	for _, p := range []string{"", "/", "a", "a b/", "a\x00/", "café/", string(bytes.Repeat([]byte{'a'}, 256)) + "/"} {
		if _, err := scoped.New(e.raw, p); err == nil {
			t.Fatalf("the prefix %q is accepted", p)
		}
	}
	if _, err := scoped.New(nil, "a/"); err == nil {
		t.Fatal("no client is accepted")
	}
	if _, err := scoped.New(e.raw, "a/"); err != nil {
		t.Fatal(err)
	}
}
