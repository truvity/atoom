package postgres

import (
	"errors"
	"math"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/timestamppb"

	commonv1alpha1 "github.com/truvity/atoom/common/gen/atoom/common/v1alpha1"
	"github.com/truvity/atoom/common/refusal"
	storev1alpha1 "github.com/truvity/atoom/store/gen/atoom/store/v1alpha1"
)

func refusedAs(t *testing.T, err error, code connect.Code, reason, field string) {
	t.Helper()
	var ce *connect.Error
	if !errors.As(err, &ce) || ce.Code() != code {
		t.Fatalf("got %v, want %v", err, code)
	}
	if r, _ := refusal.Reason(err); r != reason {
		t.Fatalf("reason %q, want %q", r, reason)
	}
	if f, _ := refusal.FieldPath(err); f != field {
		t.Fatalf("field %q, want %q", f, field)
	}
}

func TestAKeyIsPrintableASCIIWithoutASpace(t *testing.T) {
	for _, k := range []string{"a", "a/b:c", strings.Repeat("x", maxKey)} {
		if err := checkKey([]byte(k), "key"); err != nil {
			t.Errorf("%q: %v", k, err)
		}
	}
	for _, k := range []string{"", "a b", "a\x00", "é", strings.Repeat("x", maxKey+1)} {
		refusedAs(t, checkKey([]byte(k), "key"), connect.CodeInvalidArgument, "address", "key")
	}
}

func TestThePageSize(t *testing.T) {
	for in, want := range map[int32]int{0: 100, 1: 1, 500: 500, 501: 500} {
		if got, err := pageSize(in); err != nil || got != want {
			t.Errorf("%d: %d, %v", in, got, err)
		}
	}
	_, err := pageSize(-1)
	refusedAs(t, err, connect.CodeInvalidArgument, "batch", "page_size")
}

func TestAPrefixIsARange(t *testing.T) {
	if got := string(prefixSuccessor([]byte("a/b/"))); got != "a/b0" {
		t.Fatalf("successor %q", got)
	}
	if prefixSuccessor(nil) != nil {
		t.Fatal("an empty prefix has no end")
	}
	if got := prefixSuccessor([]byte("~")); len(got) != 1 || got[0] != 0x7f {
		t.Fatalf("successor of the last printable byte: %q", got)
	}
}

func TestABadTransactIsRefusedBeforeAnythingIsRead(t *testing.T) {
	k := []byte("k")
	cases := []struct {
		name   string
		req    *storev1alpha1.TransactRequest
		code   connect.Code
		reason string
		field  string
	}{
		{"a condition that expects nothing", &storev1alpha1.TransactRequest{Conditions: []*storev1alpha1.Condition{{Key: k}}},
			connect.CodeInvalidArgument, "batch", "conditions[0].expect"},
		{"absent: false", &storev1alpha1.TransactRequest{Conditions: []*storev1alpha1.Condition{{Key: k, Expect: &storev1alpha1.Condition_Absent{}}}},
			connect.CodeInvalidArgument, "batch", "conditions[0].expect"},
		{"a key put twice", &storev1alpha1.TransactRequest{Puts: []*storev1alpha1.Put{{Key: k}, {Key: k}}},
			connect.CodeInvalidArgument, "batch", "puts[1].key"},
		{"a key put and deleted", &storev1alpha1.TransactRequest{Puts: []*storev1alpha1.Put{{Key: k}}, Deletes: []*storev1alpha1.Delete{{Key: k}}},
			connect.CodeInvalidArgument, "batch", "deletes[0].key"},
		{"an entry with no name", &storev1alpha1.TransactRequest{Puts: []*storev1alpha1.Put{{Key: k, Indexes: []*commonv1alpha1.IndexEntry{{Value: k}}}}},
			connect.CodeInvalidArgument, "index", "puts[0].indexes[0].name"},
		{"an entry name with a NUL", &storev1alpha1.TransactRequest{Puts: []*storev1alpha1.Put{{Key: k, Indexes: []*commonv1alpha1.IndexEntry{{Name: "a\x00"}}}}},
			connect.CodeInvalidArgument, "index", "puts[0].indexes[0].name"},
		{"an entry value too long", &storev1alpha1.TransactRequest{Puts: []*storev1alpha1.Put{{Key: k, Indexes: []*commonv1alpha1.IndexEntry{{Name: "a", Value: make([]byte, maxIndexValue+1)}}}}},
			connect.CodeInvalidArgument, "index", "puts[0].indexes[0].value"},
		{"a bad key", &storev1alpha1.TransactRequest{Deletes: []*storev1alpha1.Delete{{Key: []byte("a b")}}},
			connect.CodeInvalidArgument, "address", "deletes[0].key"},
	}
	for _, c := range cases {
		_, err := checkTransact(c.req)
		if err == nil {
			t.Errorf("%s: accepted", c.name)
			continue
		}
		refusedAs(t, err, c.code, c.reason, c.field)
	}
	many := &storev1alpha1.TransactRequest{}
	for range maxOps + 1 {
		many.Deletes = append(many.Deletes, &storev1alpha1.Delete{Key: k})
	}
	_, err := checkTransact(many)
	refusedAs(t, err, connect.CodeInvalidArgument, "batch", "conditions")
	// A put and a delete that ask for a log row are accepted: this driver keeps the log.
	if _, err := checkTransact(&storev1alpha1.TransactRequest{Puts: []*storev1alpha1.Put{{Key: k, Log: true}}, Deletes: []*storev1alpha1.Delete{{Key: []byte("j"), Log: true}}}); err != nil {
		t.Fatal(err)
	}
}

func TestASchemaNameIsCheckedAndQuoted(t *testing.T) {
	for _, ok := range []string{"atoom_store", "s", "_x9", strings.Repeat("a", 63)} {
		if err := CheckSchemaName(ok); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "Store", "9a", "a-b", `a"b`, "a b", "pg_catalog", strings.Repeat("a", 64)} {
		if err := CheckSchemaName(bad); err == nil {
			t.Errorf("%q: accepted", bad)
		}
	}
	stmts, err := SchemaSQL("store_x")
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range stmts {
		if !strings.Contains(s, `"store_x"`) {
			t.Errorf("a statement without the quoted schema: %s", s)
		}
	}
	script, err := SchemaScript("store_x", 42)
	if err != nil || !strings.Contains(script, "VALUES (1, 1, 42, 1, 0)") || strings.Contains(script, "$1") {
		t.Fatalf("the script: %v\n%s", err, script)
	}
}

func TestALockIsOfTheStoreAndTheKey(t *testing.T) {
	if lockID("a", "k") == lockID("b", "k") || lockID("a", "k") == lockID("a", "j") {
		t.Fatal("two stores or two keys share a lock")
	}
	if a, b := lockID("a", "k"), lockID("a", string([]byte{'k'})); a != b {
		t.Fatal("a lock is not stable")
	}
	s := &Service{t: tablesOf("a")}
	ids := s.lockIDs([][]byte{[]byte("z"), []byte("a"), []byte("z")})
	if len(ids) != 2 || ids[0] > ids[1] {
		t.Fatalf("the locks are not sorted without repeats: %v", ids)
	}
}

func TestTheSweepOptions(t *testing.T) {
	o := SweepOptions{}
	if err := o.check(); err != nil || o.Interval != DefaultSweepInterval || o.Retention != DefaultRetention {
		t.Fatalf("defaults: %+v, %v", o, err)
	}
	for _, bad := range []SweepOptions{{Retention: MaxRetention + 1}, {Interval: -1}, {Retention: -1}} {
		if err := bad.check(); err == nil {
			t.Errorf("%+v: accepted", bad)
		}
	}
}

func TestAnAddIsBoundedBeforeTheDataIsTouched(t *testing.T) {
	add := func(key string, delta, ceiling int64) *storev1alpha1.AddRequest {
		return &storev1alpha1.AddRequest{Key: []byte(key), Delta: delta, Ceiling: ceiling}
	}
	for _, c := range []struct {
		req  *storev1alpha1.AddRequest
		most int64
	}{
		{add("k", 1, 10), 9},
		{add("k", 3, 0), -3},
		{add("k", math.MaxInt64, 0), -math.MaxInt64},
		{add("k", 1, math.MaxInt64), math.MaxInt64 - 1},
	} {
		most, err := checkAdd(c.req)
		if err != nil || most != c.most {
			t.Fatalf("checkAdd(%v) = %d, %v; want %d", c.req, most, err, c.most)
		}
	}
	for _, c := range []struct {
		req    *storev1alpha1.AddRequest
		reason string
		field  string
	}{
		{add("a b", 1, 1), "address", "key"},
		{add("k", 0, 1), "counter", "delta"},
		{add("k", -1, 1), "counter", "delta"},
		{add("k", 1, -1), "counter", "ceiling"},
	} {
		_, err := checkAdd(c.req)
		if connect.CodeOf(err) != connect.CodeInvalidArgument {
			t.Fatalf("checkAdd(%v): %v, want invalid_argument", c.req, err)
		}
		if r, _ := refusal.Reason(err); r != c.reason {
			t.Fatalf("checkAdd(%v): reason %q, want %q", c.req, r, c.reason)
		}
		if p, _ := refusal.FieldPath(err); p != c.field {
			t.Fatalf("checkAdd(%v): field %q, want %q", c.req, p, c.field)
		}
	}
	if r, _ := refusal.Reason(ceilingRefused()); r != "ceiling" || connect.CodeOf(ceilingRefused()) != connect.CodeResourceExhausted {
		t.Fatal("the ceiling refusal is not resource_exhausted/ceiling")
	}
}

// tsToMs is rules::ts_to_ms of the Rust engines: saturating, and the nanoseconds rounded down. The wrapping form stored a far-future expiry
// in the past (an item absent at once, a counter that started again at every add) and rounded a negative fraction of a millisecond
// towards zero.
func TestTimestampsSaturateAndRoundDownAsTheRustEnginesDo(t *testing.T) {
	for _, tc := range []struct {
		seconds int64
		nanos   int32
		want    int64
	}{
		{math.MaxInt64 / 1000, 807_000_000, math.MaxInt64},
		{math.MaxInt64 / 1000, 807_999_999, math.MaxInt64},
		{math.MaxInt64 / 1000, 808_000_000, math.MaxInt64},
		{math.MaxInt64/1000 + 1, 0, math.MaxInt64},
		{math.MaxInt64, math.MaxInt32, math.MaxInt64},
		{math.MinInt64 / 1000, -808_000_000, math.MinInt64},
		{math.MinInt64 / 1000, -809_000_000, math.MinInt64},
		{math.MinInt64/1000 - 1, 0, math.MinInt64},
		{math.MinInt64, math.MinInt32, math.MinInt64},
		{0, -1, -1},
		{0, -1_000_000, -1},
		{0, -1_000_001, -2},
		{-1, 500_000_000, -500},
		{0, 1_999_999, 1},
		{1_700_000_000, 123_456_789, 1_700_000_000_123},
	} {
		if got := tsToMs(&timestamppb.Timestamp{Seconds: tc.seconds, Nanos: tc.nanos}); got != tc.want {
			t.Errorf("(%d s, %d ns) is %d ms, want %d", tc.seconds, tc.nanos, got, tc.want)
		}
	}
	// The stored value comes back as rules::ms_to_ts gives it.
	if got := msToTs(math.MaxInt64); got.GetSeconds() != math.MaxInt64/1000 || got.GetNanos() != 807_000_000 {
		t.Errorf("msToTs(MaxInt64) = %d s %d ns", got.GetSeconds(), got.GetNanos())
	}
	if got := msToTs(math.MinInt64); got.GetSeconds() != math.MinInt64/1000-1 || got.GetNanos() != 192_000_000 {
		t.Errorf("msToTs(MinInt64) = %d s %d ns", got.GetSeconds(), got.GetNanos())
	}
}
