package postgres

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"google.golang.org/protobuf/types/known/timestamppb"

	commonv1alpha1 "github.com/truvity/atoom/common/gen/atoom/common/v1alpha1"
	storev1alpha1 "github.com/truvity/atoom/store/gen/atoom/store/v1alpha1"
)

// msToTs is the timestamp of a number of milliseconds since the epoch; tsToMs is the other way (the engines keep expiry in milliseconds).
func msToTs(ms int64) *timestamppb.Timestamp { return timestamppb.New(time.UnixMilli(ms).UTC()) }

// tsToMs is rules::ts_to_ms of the Rust engines, to the bit: the seconds times 1000 plus the nanoseconds divided by 1,000,000 rounded
// down (towards minus infinity), each step saturating at the bounds of int64 instead of wrapping. A timestamp beyond what milliseconds in
// 64 bits hold is the bound, never a value on the other side of zero.
func tsToMs(t *timestamppb.Timestamp) int64 {
	s := t.GetSeconds()
	var ms int64
	switch {
	case s > math.MaxInt64/1000:
		ms = math.MaxInt64
	case s < math.MinInt64/1000:
		ms = math.MinInt64
	default:
		ms = s * 1000
	}
	n := int64(t.GetNanos())
	sub := n / 1_000_000
	if n%1_000_000 < 0 {
		sub-- // floor, as div_euclid by a positive divisor
	}
	switch {
	case sub > 0 && ms > math.MaxInt64-sub:
		return math.MaxInt64
	case sub < 0 && ms < math.MinInt64-sub:
		return math.MinInt64
	}
	return ms + sub
}

func (s *Service) nowMs() int64 { return s.now().UnixMilli() }

// Capabilities says what the driver offers: every call, the change log and the counter included. Its durability is strict (record 0012): every session
// commits with synchronous_commit on, the server is refused at start when it runs with fsync off, and a failover keeps an acknowledged
// write when the cluster has a synchronous standby, which is the host's part (record 0029, docs/design.md).
func (s *Service) Capabilities(context.Context, *connect.Request[storev1alpha1.CapabilitiesRequest]) (*connect.Response[storev1alpha1.CapabilitiesResponse], error) {
	return connect.NewResponse(&storev1alpha1.CapabilitiesResponse{
		Store: "postgres", TailLog: true, Durability: storev1alpha1.Durability_DURABILITY_STRICT, Counter: true, CounterIdempotent: true,
		CounterIdempotentKeys: uint32(s.idemKeys), //nolint:gosec // 1 to MaxIdempotencyKeys
	}), nil
}

// itemColumns are the columns of an item as Get and Query read it, the index entries as two arrays in the order of name, then value.
func (s *Service) itemColumns(alias string) string {
	return fmt.Sprintf(`%[1]s.key, %[1]s.version, %[1]s.value, %[1]s.expires_at, %[1]s.counter,
	ARRAY(SELECT e.name FROM %[2]s e WHERE e.key = %[1]s.key ORDER BY e.name, e.value),
	ARRAY(SELECT e.value FROM %[2]s e WHERE e.key = %[1]s.key ORDER BY e.name, e.value)`, alias, s.t.entries)
}

// row is an item as a read returns it; key is nil when the read found none.
type row struct {
	key     *string
	version *int64
	value   []byte
	expires *int64
	counter *int64
	names   []string
	values  [][]byte
}

func (r *row) dest() []any {
	return []any{&r.key, &r.version, &r.value, &r.expires, &r.counter, &r.names, &r.values}
}

func (r *row) driverItem() *storev1alpha1.DriverItem {
	it := &storev1alpha1.DriverItem{Key: []byte(*r.key), Version: uint64(*r.version), Value: r.value} //nolint:gosec // a version is never negative
	if it.Value == nil {
		it.Value = []byte{}
	}
	if r.expires != nil {
		it.ExpiresAt = msToTs(*r.expires)
	}
	if r.counter != nil {
		it.Counter = *r.counter
	}
	for i, n := range r.names {
		it.Indexes = append(it.Indexes, &commonv1alpha1.IndexEntry{Name: n, Value: r.values[i]})
	}
	return it
}

// Get reads one item. Every read is on the server the pool reaches, which is the primary; a linearizable read on a standby is refused.
func (s *Service) Get(ctx context.Context, req *connect.Request[storev1alpha1.ItemGetRequest]) (*connect.Response[storev1alpha1.ItemGetResponse], error) {
	key := req.Msg.GetKey()
	if err := checkKey(key, "key"); err != nil {
		return nil, s.refused(ctx, "Get", err)
	}
	q := fmt.Sprintf(`SELECT r.rec, %s
FROM (SELECT pg_is_in_recovery() AS rec) r
LEFT JOIN %s i ON i.key = $1 AND (i.expires_at IS NULL OR i.expires_at > $2)`, s.itemColumns("i"), s.t.items)
	var rec bool
	var r row
	if err := s.pool.QueryRow(ctx, q, string(key), s.nowMs()).Scan(append([]any{&rec}, r.dest()...)...); err != nil {
		return nil, s.failed(ctx, "Get", err)
	}
	if rec && req.Msg.GetLinearizable() {
		return nil, s.standby(ctx, "Get")
	}
	if r.key == nil {
		return nil, refuse(connect.CodeNotFound, "absent", "")
	}
	return connect.NewResponse(&storev1alpha1.ItemGetResponse{Item: r.driverItem()}), nil
}

// Query lists items by key prefix, or by index entry, in key order, one page at a time. The page, the log head and the epoch are read in
// one statement, so in one snapshot: the page shows every change up to the head, and a tail from the head misses nothing it shows.
func (s *Service) Query(ctx context.Context, req *connect.Request[storev1alpha1.QueryRequest]) (*connect.Response[storev1alpha1.QueryResponse], error) {
	m := req.Msg
	if len(m.GetPrefix()) > 0 {
		if err := checkKey(m.GetPrefix(), "prefix"); err != nil {
			return nil, s.refused(ctx, "Query", err)
		}
	}
	size, err := pageSize(m.GetPageSize())
	if err != nil {
		return nil, s.refused(ctx, "Query", err)
	}
	if err := checkToken(m.GetPageToken(), m.GetPrefix()); err != nil {
		return nil, s.refused(ctx, "Query", err)
	}
	if m.GetIndex() == "" && len(m.GetIndexValue()) > 0 {
		return nil, s.refused(ctx, "Query", refuse(connect.CodeInvalidArgument, "index", "index"))
	}
	conds := []string{"(expires_at IS NULL OR expires_at > $1)"}
	args := []any{s.nowMs()}
	arg := func(v any) string {
		args = append(args, v)
		return fmt.Sprintf("$%d", len(args))
	}
	if len(m.GetPageToken()) > 0 {
		conds = append(conds, "key > "+arg(string(m.GetPageToken())))
	} else if len(m.GetPrefix()) > 0 {
		conds = append(conds, "key >= "+arg(string(m.GetPrefix())))
	}
	if end := prefixSuccessor(m.GetPrefix()); end != nil {
		conds = append(conds, "key < "+arg(string(end)))
	}
	if m.GetIndex() != "" {
		if len(m.GetIndex()) > maxIndexName || len(m.GetIndexValue()) > maxIndexValue || strings.ContainsRune(m.GetIndex(), 0) {
			// No item can carry such an entry (a put with one is refused): the page is empty, with the log head all the same.
			conds = append(conds, "false")
		} else {
			conds = append(conds, fmt.Sprintf("key IN (SELECT key FROM %s WHERE name = %s AND value = %s)",
				s.t.entries, arg(m.GetIndex()), arg(nonNil(m.GetIndexValue()))))
		}
	}
	// One item more than the page says whether there is a next page.
	limit := arg(size + 1)
	q := fmt.Sprintf(`SELECT r.rec, m.log_head, m.log_epoch, %s
FROM (SELECT pg_is_in_recovery() AS rec) r
CROSS JOIN %s m
LEFT JOIN LATERAL (SELECT key, version, value, expires_at, counter FROM %s WHERE %s ORDER BY key LIMIT %s) p ON true
WHERE m.id = 1
ORDER BY p.key`, s.itemColumns("p"), s.t.meta, s.t.items, strings.Join(conds, " AND "), limit)
	rows, err := s.pool.Query(ctx, q, args...)
	if err != nil {
		return nil, s.failed(ctx, "Query", err)
	}
	defer rows.Close()
	res := &storev1alpha1.QueryResponse{}
	var rec, seen bool
	var head, epoch int64
	var found []*storev1alpha1.DriverItem
	for rows.Next() {
		var r row
		if err := rows.Scan(append([]any{&rec, &head, &epoch}, r.dest()...)...); err != nil {
			return nil, s.failed(ctx, "Query", err)
		}
		seen = true
		if r.key != nil {
			found = append(found, r.driverItem())
		}
	}
	if err := rows.Err(); err != nil {
		return nil, s.failed(ctx, "Query", err)
	}
	if !seen || head <= 0 || epoch <= 0 {
		return nil, s.failed(ctx, "Query", errors.New("the meta row of the store is not there"))
	}
	if rec && m.GetLinearizable() {
		return nil, s.standby(ctx, "Query")
	}
	if len(found) > size {
		found = found[:size]
		res.NextPageToken = bytes.Clone(found[len(found)-1].GetKey())
	}
	res.Items = found
	res.LogHead = uint64(head)
	res.LogEpoch = uint64(epoch)
	return connect.NewResponse(res), nil
}

func nonNil(b []byte) []byte {
	if b == nil {
		return []byte{}
	}
	return b
}

// lockIDs are the advisory locks of the keys, sorted and without repeats: every transaction takes its locks in this one order, so two
// transactions never wait for each other in a circle.
func (s *Service) lockIDs(keys [][]byte) []int64 {
	ids := make([]int64, 0, len(keys))
	for _, k := range keys {
		ids = append(ids, lockID(s.t.schema, string(k)))
	}
	slices.Sort(ids)
	return slices.Compact(ids)
}

// Transact applies conditions, then deletes, then puts, all or none, in one transaction. It takes the advisory lock of every key it names
// first (record 0029: an absent key is locked as well as a present one), reads what the conditions name, checks them, and writes.
func (s *Service) Transact(ctx context.Context, req *connect.Request[storev1alpha1.TransactRequest]) (*connect.Response[storev1alpha1.TransactResponse], error) {
	m := req.Msg
	expected, err := checkTransact(m)
	if err != nil {
		return nil, s.refused(ctx, "Transact", err)
	}
	if len(m.GetConditions())+len(m.GetPuts())+len(m.GetDeletes()) == 0 {
		return connect.NewResponse(&storev1alpha1.TransactResponse{}), nil
	}
	var keys [][]byte
	condKeys := make([]string, 0, len(m.GetConditions()))
	for _, c := range m.GetConditions() {
		keys = append(keys, c.GetKey())
		condKeys = append(condKeys, string(c.GetKey()))
	}
	for _, d := range m.GetDeletes() {
		keys = append(keys, d.GetKey())
	}
	for _, p := range m.GetPuts() {
		keys = append(keys, p.GetKey())
	}
	now := s.nowMs()
	var written []*storev1alpha1.DriverItem
	var lost *connect.Error
	err = pgx.BeginTxFunc(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
		// The locks, then the read of what the conditions name, in one round trip. Each statement of READ COMMITTED reads a snapshot taken
		// when it starts, so the read sees every transaction that held one of these locks before.
		b := &pgx.Batch{}
		b.Queue(`SELECT pg_advisory_xact_lock(id) FROM unnest($1::bigint[]) AS id`, s.lockIDs(keys))
		type current struct {
			version int64
			expires *int64
		}
		have := map[string]current{}
		if len(condKeys) > 0 {
			b.Queue(fmt.Sprintf(`SELECT key, version, expires_at FROM %s WHERE key = ANY($1)`, s.t.items), condKeys).Query(func(rows pgx.Rows) error {
				for rows.Next() {
					var k string
					var c current
					if err := rows.Scan(&k, &c.version, &c.expires); err != nil {
						return err
					}
					have[k] = c
				}
				return rows.Err()
			})
		}
		if err := tx.SendBatch(ctx, b).Close(); err != nil {
			return err
		}
		for i, want := range expected {
			c, ok := have[condKeys[i]]
			live := ok && (c.expires == nil || *c.expires > now)
			held := false
			switch {
			case want.absent:
				held = !live
			case want.version <= math.MaxInt64:
				held = live && uint64(c.version) == want.version //nolint:gosec // a version is never negative
			}
			if !held {
				lost = refuse(connect.CodeAborted, "version", fmt.Sprintf("conditions[%d]", i))
				return lost
			}
		}
		// The writes, in one round trip: deletes, then puts.
		w := &pgx.Batch{}
		for _, d := range m.GetDeletes() {
			// An item that was written with a log row is logged when it is removed, whatever the request asks; a delete of an absent key
			// logs nothing. The row holds the version the item had.
			w.Queue(fmt.Sprintf(`WITH d AS (DELETE FROM %[1]s WHERE key = $1 RETURNING key, version, logged),
h AS (UPDATE %[2]s SET log_head = log_head + 1 WHERE id = 1 AND EXISTS (SELECT 1 FROM d WHERE d.logged OR $2::boolean) RETURNING log_head)
INSERT INTO %[3]s (seq, key, version, deleted, logged_at) SELECT h.log_head, d.key, d.version, true, $3 FROM d, h`,
				s.t.items, s.t.meta, s.t.log), string(d.GetKey()), d.GetLog(), now)
		}
		versions := make([]int64, len(m.GetPuts()))
		stored := make([]*int64, len(m.GetPuts())) // the expiry each put writes, in milliseconds, which the answer gives back
		for i, p := range m.GetPuts() {
			key := string(p.GetKey())
			var expires *int64
			if p.GetExpiresAt() != nil {
				ms := tsToMs(p.GetExpiresAt())
				expires = &ms
			}
			stored[i] = expires
			w.Queue(fmt.Sprintf(`DELETE FROM %s WHERE key = $1`, s.t.entries), key)
			w.Queue(fmt.Sprintf(`DELETE FROM %s WHERE key = $1`, s.t.keys), key) // a put starts the counter again at 0, and the keys with it
			// A put over an item that is past its expiry but not freed yet continues from its version, so a version never goes back while
			// the row is there; only a delete, or the sweeper freeing the row, starts the key again at 1.
			w.Queue(fmt.Sprintf(`WITH u AS (
	INSERT INTO %[1]s AS it (key, version, value, expires_at, logged) VALUES ($1, 1, $2, $3, $4)
	ON CONFLICT (key) DO UPDATE SET version = it.version + 1, value = EXCLUDED.value, expires_at = EXCLUDED.expires_at, logged = EXCLUDED.logged,
		counter = 0
	RETURNING version),
h AS (UPDATE %[2]s SET log_head = log_head + 1 WHERE id = 1 AND $4::boolean RETURNING log_head),
l AS (INSERT INTO %[3]s (seq, key, version, deleted, logged_at) SELECT h.log_head, $1, u.version, false, $5 FROM u, h)
SELECT version FROM u`, s.t.items, s.t.meta, s.t.log), key, nonNil(p.GetValue()), expires, p.GetLog(), now).QueryRow(func(r pgx.Row) error {
				return r.Scan(&versions[i])
			})
			if names, values := entries(p.GetIndexes()); len(names) > 0 {
				w.Queue(fmt.Sprintf(`INSERT INTO %s (name, value, key) SELECT n, v, $3 FROM unnest($1::text[], $2::bytea[]) AS e(n, v) ON CONFLICT DO NOTHING`,
					s.t.entries), names, values, key)
			}
		}
		if err := tx.SendBatch(ctx, w).Close(); err != nil {
			return err
		}
		for i, p := range m.GetPuts() {
			it := &storev1alpha1.DriverItem{
				Key:     p.GetKey(),
				Version: uint64(versions[i]), //nolint:gosec // a version is never negative
				Value:   nonNil(p.GetValue()),
				Indexes: sortedEntries(p.GetIndexes()),
			}
			if stored[i] != nil {
				// The expiry the row holds, not the request's: they differ below a millisecond and beyond what milliseconds hold.
				it.ExpiresAt = msToTs(*stored[i])
			}
			written = append(written, it)
		}
		return nil
	})
	if lost != nil {
		return nil, s.refused(ctx, "Transact", lost)
	}
	if err != nil {
		return nil, s.failed(ctx, "Transact", err)
	}
	return connect.NewResponse(&storev1alpha1.TransactResponse{Items: written}), nil
}

// Add adds to the counter of a key in one conditional write (store/docs/store-port.md "Counters"), in one transaction: the advisory lock of
// the key, which a Transact takes too, so that no Transact judges a condition on a version an add then changes; the removal of the index
// entries and the idempotency keys of an item that is past its expiry; and one statement that, unless the item already holds the add's
// idempotency key (a repeat, which answers what the key recorded), adds delta to a live item whose counter is at most ceiling - delta, makes
// an absent item, or makes an expired one again (its version continuing), records the key with the counter and the version, and returns
// them. No row returned is a live item that the add would take past its ceiling. Never a read and then a compare-and-set.
func (s *Service) Add(ctx context.Context, req *connect.Request[storev1alpha1.AddRequest]) (*connect.Response[storev1alpha1.AddResponse], error) {
	m := req.Msg
	most, err := checkAdd(m)
	if err != nil {
		return nil, s.refused(ctx, "Add", err)
	}
	if most < 0 {
		// Even an absent item starts from 0: no add fits under a bound below 0, and a delta above the ceiling is refused, a repeat's included.
		return nil, s.refused(ctx, "Add", ceilingRefused())
	}
	key := string(m.GetKey())
	var expires *int64
	if m.GetExpiresAt() != nil {
		ms := tsToMs(m.GetExpiresAt())
		expires = &ms
	}
	now := s.nowMs()
	var counter, version int64
	var replayed, found bool
	err = pgx.BeginTxFunc(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
		b := &pgx.Batch{}
		b.Queue(`SELECT pg_advisory_xact_lock($1)`, lockID(s.t.schema, key))
		notLive := `NOT EXISTS (SELECT 1 FROM %s WHERE key = $1 AND (expires_at IS NULL OR expires_at > $2))`
		b.Queue(fmt.Sprintf(`DELETE FROM %s WHERE key = $1 AND `+notLive, s.t.entries, s.t.items), key, now)
		b.Queue(fmt.Sprintf(`DELETE FROM %s WHERE key = $1 AND `+notLive, s.t.keys, s.t.items), key, now)
		// Every expression reads the row as it was before the statement, so live is the old row's. The CTE prior is the answer a repeat
		// gets; it is empty for a call with no key. The upsert does not apply to a repeat, and the key is recorded from what the upsert
		// returned, in the same statement, and the oldest keys of the item beyond the newest N-1 (the new one is the Nth) are deleted by it too.
		live := "(it.expires_at IS NULL OR it.expires_at > $4)"
		b.Queue(fmt.Sprintf(`WITH prior AS (SELECT counter, version FROM %[3]s WHERE key = $1 AND idem = $6::text),
u AS (INSERT INTO %[1]s AS it (key, version, value, expires_at, logged, counter) VALUES ($1, 1, ''::bytea, $3, false, $2)
ON CONFLICT (key) DO UPDATE SET
	version = it.version + 1,
	counter = CASE WHEN %[2]s THEN it.counter + $2 ELSE $2 END,
	value = CASE WHEN %[2]s THEN it.value ELSE ''::bytea END,
	expires_at = CASE WHEN %[2]s THEN it.expires_at ELSE $3 END,
	logged = CASE WHEN %[2]s THEN it.logged ELSE false END
WHERE (NOT %[2]s OR it.counter <= $5) AND NOT EXISTS (SELECT 1 FROM prior)
RETURNING counter, version),
r AS (INSERT INTO %[3]s (key, idem, counter, version) SELECT $1, $6::text, u.counter, u.version FROM u WHERE $6::text <> ''),
d AS (DELETE FROM %[3]s WHERE key = $1 AND $6::text <> '' AND EXISTS (SELECT 1 FROM u)
	AND n <= (SELECT n FROM %[3]s WHERE key = $1 ORDER BY n DESC OFFSET $7::bigint - 1 LIMIT 1))
SELECT counter, version, false FROM u UNION ALL SELECT counter, version, true FROM prior`, s.t.items, live, s.t.keys),
			key, m.GetDelta(), expires, now, most, m.GetIdempotencyKey(), s.idemKeys).Query(func(rows pgx.Rows) error {
			for rows.Next() {
				if err := rows.Scan(&counter, &version, &replayed); err != nil {
					return err
				}
				found = true
			}
			return rows.Err()
		})
		return tx.SendBatch(ctx, b).Close()
	})
	if err != nil {
		return nil, s.failed(ctx, "Add", err)
	}
	if !found {
		return nil, s.refused(ctx, "Add", ceilingRefused())
	}
	return connect.NewResponse(&storev1alpha1.AddResponse{Counter: counter, Version: uint64(version), Replayed: replayed}), nil //nolint:gosec // a version is never negative
}

// sortedEntries are the index entries of a put as a read shows them: by name, then value, without repeats.
func sortedEntries(in []*commonv1alpha1.IndexEntry) []*commonv1alpha1.IndexEntry {
	names, values := entries(in)
	out := make([]*commonv1alpha1.IndexEntry, 0, len(names))
	for i := range names {
		out = append(out, &commonv1alpha1.IndexEntry{Name: names[i], Value: values[i]})
	}
	return out
}

// entries are the index entries of a put, sorted by name and then value (byte order, as the collation "C" and bytea order them), without
// repeats, as two arrays.
func entries(in []*commonv1alpha1.IndexEntry) ([]string, [][]byte) {
	type e struct {
		name  string
		value []byte
	}
	all := make([]e, 0, len(in))
	for _, x := range in {
		all = append(all, e{x.GetName(), nonNil(x.GetValue())})
	}
	slices.SortFunc(all, func(a, b e) int {
		if c := strings.Compare(a.name, b.name); c != 0 {
			return c
		}
		return bytes.Compare(a.value, b.value)
	})
	all = slices.CompactFunc(all, func(a, b e) bool { return a.name == b.name && bytes.Equal(a.value, b.value) })
	names := make([]string, 0, len(all))
	values := make([][]byte, 0, len(all))
	for _, x := range all {
		names = append(names, x.name)
		values = append(values, x.value)
	}
	return names, values
}

// TailLog streams the change log from a sequence. The head is read on the primary: a resume point ahead of a lagging answer must not look
// like a sequence the log never reached. The stream polls the log every 200 ms and ends when the caller goes away; it ends with
// sequence_expired when the floor passes its position or the log's epoch changes under it.
func (s *Service) TailLog(ctx context.Context, req *connect.Request[storev1alpha1.TailLogRequest], stream *connect.ServerStream[storev1alpha1.TailLogResponse]) error {
	var head, floor, epoch int64
	var rec bool
	err := s.pool.QueryRow(ctx, fmt.Sprintf(`SELECT log_head, log_floor, log_epoch, pg_is_in_recovery() FROM %s WHERE id = 1`, s.t.meta)).
		Scan(&head, &floor, &epoch, &rec)
	if err != nil {
		return s.failed(ctx, "TailLog", err)
	}
	if rec {
		return s.standby(ctx, "TailLog")
	}
	from := req.Msg.GetFromSequence()
	last := head
	if from != 0 {
		// A sequence below the floor was trimmed; one above the head was never reached (the log was made again, or the watcher made it
		// up); one under another epoch belongs to another log, where the same number names another position. Either way a change could be
		// missed.
		if from > math.MaxInt64 || int64(from) < floor || int64(from) > head || req.Msg.GetLogEpoch() != uint64(epoch) { //nolint:gosec // checked
			return expired()
		}
		last = int64(from)
	}
	// The response headers go now, with no row: a client waits for them before it reads the stream, and a tail from the head may have no
	// row for a long time.
	if err := stream.Send(nil); err != nil {
		return nil //nolint:nilerr // the caller went away
	}
	q := fmt.Sprintf(`SELECT m.log_floor, m.log_epoch, l.seq, l.key, l.version, l.deleted
FROM %s m
LEFT JOIN LATERAL (SELECT seq, key, version, deleted FROM %s WHERE seq > $1 ORDER BY seq LIMIT %d) l ON true
WHERE m.id = 1
ORDER BY l.seq`, s.t.meta, s.t.log, tailBatch)
	for {
		got, err := s.poll(ctx, q, last, epoch)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		for _, r := range got {
			if err := stream.Send(r); err != nil {
				return nil //nolint:nilerr // the caller went away
			}
			last = int64(r.GetSequence()) //nolint:gosec // read from a bigint
		}
		if len(got) == tailBatch {
			continue
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(tailPoll):
		}
	}
}

// poll reads the rows after last, and the floor and the epoch with them in one snapshot. The floor only grows: if it is not above last,
// nothing after last was trimmed and the rows are complete; if it is, the rows the tail missed are gone, which is sequence_expired, never
// a silent skip. So is an epoch that is not the tail's.
func (s *Service) poll(ctx context.Context, q string, last, epoch int64) ([]*storev1alpha1.TailLogResponse, error) {
	rows, err := s.pool.Query(ctx, q, last)
	if err != nil {
		return nil, s.failed(ctx, "TailLog", err)
	}
	defer rows.Close()
	var out []*storev1alpha1.TailLogResponse
	seen := false
	for rows.Next() {
		var floor, nowEpoch int64
		var seq, version *int64
		var key *string
		var deleted *bool
		if err := rows.Scan(&floor, &nowEpoch, &seq, &key, &version, &deleted); err != nil {
			return nil, s.failed(ctx, "TailLog", err)
		}
		seen = true
		if floor > last || nowEpoch != epoch {
			return nil, expired()
		}
		if seq != nil {
			out = append(out, &storev1alpha1.TailLogResponse{
				Sequence: uint64(*seq),     //nolint:gosec // a sequence is above 0
				Key:      []byte(*key),     //
				Version:  uint64(*version), //nolint:gosec // a version is never negative
				Deleted:  *deleted,
			})
		}
	}
	if err := rows.Err(); err != nil {
		return nil, s.failed(ctx, "TailLog", err)
	}
	if !seen {
		// The meta row is gone: the store was removed under the tail.
		return nil, expired()
	}
	return out, nil
}

func expired() error {
	return refuse(connect.CodeFailedPrecondition, "sequence_expired", "from_sequence")
}

// standby refuses a read that must see every acknowledged write, on a server that is a standby.
func (s *Service) standby(ctx context.Context, method string) error {
	s.log().Error("a linearizable read reached a standby: the driver must reach the primary", "method", method, "caller", s.callerOf(ctx))
	return refuse(connect.CodeUnavailable, "engine", "")
}

// refused logs a refusal that the driver made itself (the method, the code and the reason, never a value) and returns it.
func (s *Service) refused(ctx context.Context, method string, err error) error {
	var ce *connect.Error
	if errors.As(err, &ce) {
		s.log().Warn("refused", "method", method, "code", ce.Code().String(), "message", ce.Message(), "caller", s.callerOf(ctx))
	}
	return err
}

// failed maps an error of the engine to its refusal. What PostgreSQL said goes to the journal and not to the caller: the refusal names a
// code and the reason engine, never a value.
func (s *Service) failed(ctx context.Context, method string, err error) error {
	var ce *connect.Error
	switch {
	case errors.As(err, &ce):
		return err
	case errors.Is(err, context.Canceled):
		return refuse(connect.CodeCanceled, "engine", "")
	case errors.Is(err, context.DeadlineExceeded):
		return refuse(connect.CodeDeadlineExceeded, "engine", "")
	}
	attrs := []any{"method", method, "error", err.Error(), "caller", s.callerOf(ctx)}
	var pe *pgconn.PgError
	if errors.As(err, &pe) {
		attrs = append(attrs, "sqlstate", pe.Code)
	}
	s.log().Error("PostgreSQL failed", attrs...)
	return refuse(connect.CodeUnavailable, "engine", "")
}

// callerOf names the caller for the journal, or "" when the host names none.
func (s *Service) callerOf(ctx context.Context) string {
	if s.caller == nil {
		return ""
	}
	return s.caller(ctx)
}
