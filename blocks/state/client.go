package state

import (
	"context"
	"errors"
	"fmt"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/durationpb"

	statev1alpha1 "github.com/truvity/atoom/blocks/state/gen/atoom/state/v1alpha1"
	"github.com/truvity/atoom/blocks/state/gen/atoom/state/v1alpha1/statev1alpha1connect"
	commonv1alpha1 "github.com/truvity/atoom/common/gen/atoom/common/v1alpha1"
	"github.com/truvity/atoom/common/refusal"
)

// The errors of a call, set by the Connect code of the block's refusal. The error a call returns also wraps the Connect error, so
// refusal.Reason finds the reason.
var (
	ErrNotFound  = errors.New("state: not found")                   // not_found: no such item, or an expired one
	ErrExists    = errors.New("state: already exists")              // already_exists: a Create found the address taken
	ErrVersion   = errors.New("state: version has moved")           // aborted: an Update or Delete named an old version
	ErrUnchanged = errors.New("state: unchanged since the version") // a Get with IfNoneMatch found the same version
	// resource_exhausted with the reason ceiling: a Count would pass its ceiling, and nothing was added. The refusal carries no value
	// of the counter.
	ErrCeiling = errors.New("state: the count would pass its ceiling")
	// resource_exhausted with the reason idempotency_keys: the item holds as many idempotency keys as its store lets it hold (a store that
	// bounds them, record 0044), and a Count with a new key was refused. A Count with no key, or with a key the item holds, is not.
	ErrKeysFull = errors.New("state: the item holds as many idempotency keys as its store allows")
)

// MaxBatch is the most operations a write carries.
const MaxBatch = 64

// Item is an item of kind T as the block returns it.
type Item[T proto.Message] struct {
	Tenant, ID string // Tenant is "" for a kind that has none, and for an item of an either kind written with none
	Version    uint64
	Value      T
	ExpiresAt  time.Time // zero when the kind has no TTL
	Counter    int64     // the counter of an item of a counter kind (record 0041); 0 for any other kind
}

// Client is the client of one kind.
type Client[T proto.Message] struct {
	c       statev1alpha1connect.StateServiceClient
	segment string
	newT    func() T
}

// New binds a client to one kind by its segment ("session-chain"), as the kind's declaration gives it. newT returns an empty message
// to decode into.
func New[T proto.Message](c statev1alpha1connect.StateServiceClient, segment string, newT func() T) (*Client[T], error) {
	if c == nil {
		return nil, errors.New("state: the client is nil")
	}
	if !ValidPart(segment) {
		return nil, fmt.Errorf("state: %q is not a segment", segment)
	}
	if newT == nil {
		return nil, errors.New("state: newT is nil")
	}
	return &Client[T]{c: c, segment: segment, newT: newT}, nil
}

// address validates the call's address and builds it.
func (c *Client[T]) address(tenant, id string) (*statev1alpha1.Address, error) {
	wt, err := wireTenant(tenant)
	if err != nil {
		return nil, err
	}
	if err := ValidateID(id); err != nil {
		return nil, err
	}
	return &statev1alpha1.Address{Tenant: wt, Kind: c.segment, Id: id}, nil
}

func (c *Client[T]) decode(it *statev1alpha1.Item) (Item[T], error) {
	v := c.newT()
	if err := proto.Unmarshal(it.GetValue(), v); err != nil {
		return Item[T]{}, describe("decode", refusal.New(connect.CodeInternal, "schema", "value"))
	}
	out := Item[T]{
		Tenant:  it.GetAddress().GetTenant(),
		ID:      it.GetAddress().GetId(),
		Version: it.GetVersion(),
		Value:   v,
		Counter: it.GetCounter(),
	}
	if it.GetExpiresAt() != nil {
		out.ExpiresAt = it.GetExpiresAt().AsTime()
	}
	return out, nil
}

// mapErr wraps a Connect error with the sentinel its code names.
func mapErr(op string, err error) error {
	if err == nil {
		return nil
	}
	var sentinel error
	switch connect.CodeOf(err) {
	case connect.CodeNotFound:
		sentinel = ErrNotFound
	case connect.CodeAlreadyExists:
		sentinel = ErrExists
	case connect.CodeAborted:
		sentinel = ErrVersion
	case connect.CodeResourceExhausted:
		switch r, _ := refusal.Reason(err); r {
		case "ceiling":
			sentinel = ErrCeiling
		case "idempotency_keys":
			sentinel = ErrKeysFull
		}
	}
	if sentinel != nil {
		return fmt.Errorf("state %s: %w: %w", op, sentinel, err)
	}
	return describe(op, err)
}

func describe(op string, err error) error {
	return fmt.Errorf("state %s: %w", op, err)
}

// GetOption modifies a Get.
type GetOption func(*getOpts)

type getOpts struct {
	follower    bool
	ifNoneMatch uint64
}

// Follower asks for a read that tolerates lag; the default is linearizable.
func Follower() GetOption { return func(o *getOpts) { o.follower = true } }

// IfNoneMatch tells the block the version the caller holds. If the item is still at that version, Get returns ErrUnchanged.
func IfNoneMatch(version uint64) GetOption { return func(o *getOpts) { o.ifNoneMatch = version } }

// Get reads one item. A missing or expired item is ErrNotFound.
func (c *Client[T]) Get(ctx context.Context, tenant, id string, opts ...GetOption) (Item[T], error) {
	addr, err := c.address(tenant, id)
	if err != nil {
		return Item[T]{}, describe("get", err)
	}
	var o getOpts
	for _, f := range opts {
		f(&o)
	}
	req := &statev1alpha1.GetRequest{Address: addr, IfNoneMatch: o.ifNoneMatch}
	if o.follower {
		req.Consistency = statev1alpha1.Consistency_FOLLOWER
	}
	res, err := c.c.Get(ctx, connect.NewRequest(req))
	if err != nil {
		return Item[T]{}, mapErr("get", err)
	}
	if res.Msg.GetUnchanged() {
		return Item[T]{}, fmt.Errorf("state get: %w", ErrUnchanged)
	}
	if res.Msg.GetItem() == nil {
		return Item[T]{}, describe("get", refusal.New(connect.CodeInternal, "schema", "item"))
	}
	return c.decode(res.Msg.GetItem())
}

// ListOption modifies a List.
type ListOption func(*listOpts)

type listOpts struct {
	index       string
	indexValue  []byte
	pageSize    int32
	pageToken   string
	consistency statev1alpha1.Consistency
}

// ByIndex lists the items that a declared index of the kind maps to value, in place of the tenant's items.
func ByIndex(name string, value []byte) ListOption {
	return func(o *listOpts) { o.index, o.indexValue = name, value }
}

// Linearizable asks for a listing that sees every write acknowledged before it. A List that does not ask is not linearizable (the
// leader answers without confirming that it still leads), unlike a Get, which is. A reader that decides on what it lists, such as a
// revocation check, asks. A store that cannot provide it refuses the call, and the error is returned, never a weaker answer.
func Linearizable() ListOption {
	return func(o *listOpts) { o.consistency = statev1alpha1.Consistency_LINEARIZABLE }
}

// PageSize sets the size of a page; the block cuts one above the maximum its contract declares.
func PageSize(n int32) ListOption { return func(o *listOpts) { o.pageSize = n } }

// PageToken continues a listing from the token of the previous page.
func PageToken(t string) ListOption { return func(o *listOpts) { o.pageToken = t } }

// List returns one page of the items of the kind in the tenant ("" for a kind with none, or the items of an either kind written with
// none), and the token of the next page, empty on the last. Whether the kind takes a tenant is the block's check.
func (c *Client[T]) List(ctx context.Context, tenant string, opts ...ListOption) ([]Item[T], string, error) {
	wt, err := wireTenant(tenant)
	if err != nil {
		return nil, "", describe("list", err)
	}
	var o listOpts
	for _, f := range opts {
		f(&o)
	}
	res, err := c.c.List(ctx, connect.NewRequest(&statev1alpha1.ListRequest{
		Kind: c.segment, Tenant: wt,
		Index: o.index, IndexValue: o.indexValue,
		PageSize: o.pageSize, PageToken: o.pageToken, Consistency: o.consistency,
	}))
	if err != nil {
		return nil, "", mapErr("list", err)
	}
	items := make([]Item[T], 0, len(res.Msg.GetItems()))
	for _, it := range res.Msg.GetItems() {
		d, err := c.decode(it)
		if err != nil {
			return nil, "", err
		}
		items = append(items, d)
	}
	return items, res.Msg.GetNextPageToken(), nil
}

// WriteOption modifies a write.
type WriteOption func(*writeOpts)

type writeOpts struct {
	authorization  []byte
	ttl            time.Duration
	indexes        []*commonv1alpha1.IndexEntry
	idempotencyKey string
}

// WithAuthorization attaches the host's authorization to a write (WriteRequest.authorization: sluis's sealed grant, say). The client
// and the block pass the bytes as they are; the host's rules hook reads them.
func WithAuthorization(b []byte) WriteOption { return func(o *writeOpts) { o.authorization = b } }

// WithTTL sets a lifetime within the kind's maximum; without it the kind's default applies.
func WithTTL(d time.Duration) WriteOption { return func(o *writeOpts) { o.ttl = d } }

// WithIdempotencyKey names a Count (record 0044), so that a repeat of it, from a caller that did not see the answer, adds nothing and gets
// the first answer, with Counted.Replayed set. 1 to 64 bytes of printable ASCII without a space. The scope of a key is the item. A Count
// with a store that does not serve the key is refused unimplemented (reason idempotency_key). Only Count takes it.
func WithIdempotencyKey(key string) WriteOption { return func(o *writeOpts) { o.idempotencyKey = key } }

// WithIndex adds an entry of a declared index of the kind; the writer computes its value.
func WithIndex(name string, value []byte) WriteOption {
	return func(o *writeOpts) {
		o.indexes = append(o.indexes, &commonv1alpha1.IndexEntry{Name: name, Value: value})
	}
}

func applyWriteOptions(opts []WriteOption) *writeOpts {
	var o writeOpts
	for _, f := range opts {
		f(&o)
	}
	return &o
}

// operation builds one operation of a write.
func (c *Client[T]) operation(op string, verb statev1alpha1.Verb, tenant, id string, v T, hasValue bool, ifVersion uint64, o *writeOpts, indexes []*commonv1alpha1.IndexEntry) (*statev1alpha1.Operation, error) {
	addr, err := c.address(tenant, id)
	if err != nil {
		return nil, describe(op, err)
	}
	operation := &statev1alpha1.Operation{Verb: verb, Address: addr, IfVersion: ifVersion, Indexes: indexes}
	if hasValue {
		b, err := proto.MarshalOptions{Deterministic: true}.Marshal(v)
		if err != nil {
			return nil, describe(op, refusal.New(connect.CodeInvalidArgument, "schema", "value"))
		}
		operation.Value = b
	}
	if o.ttl != 0 {
		if o.ttl < 0 {
			return nil, describe(op, refusal.New(connect.CodeInvalidArgument, "ttl", "ttl"))
		}
		operation.Ttl = durationpb.New(o.ttl)
	}
	return operation, nil
}

func (c *Client[T]) write(ctx context.Context, op string, verb statev1alpha1.Verb, tenant, id string, v T, hasValue bool, ifVersion uint64, opts []WriteOption) (Item[T], error) {
	o := applyWriteOptions(opts)
	operation, err := c.operation(op, verb, tenant, id, v, hasValue, ifVersion, o, o.indexes)
	if err != nil {
		return Item[T]{}, err
	}
	res, err := c.c.Write(ctx, connect.NewRequest(&statev1alpha1.WriteRequest{
		Operations:    []*statev1alpha1.Operation{operation},
		Authorization: o.authorization,
	}))
	if err != nil {
		return Item[T]{}, mapErr(op, err)
	}
	if verb == statev1alpha1.Verb_DELETE {
		return Item[T]{}, nil
	}
	if len(res.Msg.GetItems()) != 1 {
		return Item[T]{}, describe(op, refusal.New(connect.CodeInternal, "schema", "items"))
	}
	return c.decode(res.Msg.GetItems()[0])
}

// NewItem is one item of CreateAll.
type NewItem[T proto.Message] struct {
	Tenant, ID string
	Value      T
	// Indexes are the entries of the declared indexes of this item; the writer computes their values.
	Indexes []Index
}

// Index is an entry of a declared index.
type Index struct {
	Name  string
	Value []byte
}

// CreateAll creates the items in one write: all or none. If any address is taken, nothing is written and the error is ErrExists. The
// options (WithAuthorization, WithTTL) apply to every item; WithIndex is for Create, an item of CreateAll names its own Indexes. It
// returns the items as written, in order.
func (c *Client[T]) CreateAll(ctx context.Context, items []NewItem[T], opts ...WriteOption) ([]Item[T], error) {
	if len(items) == 0 || len(items) > MaxBatch {
		return nil, describe("create", refusal.New(connect.CodeInvalidArgument, "batch", "operations"))
	}
	o := applyWriteOptions(opts)
	ops := make([]*statev1alpha1.Operation, 0, len(items))
	for _, it := range items {
		idx := make([]*commonv1alpha1.IndexEntry, 0, len(it.Indexes))
		for _, e := range it.Indexes {
			idx = append(idx, &commonv1alpha1.IndexEntry{Name: e.Name, Value: e.Value})
		}
		op, err := c.operation("create", statev1alpha1.Verb_CREATE, it.Tenant, it.ID, it.Value, true, 0, o, idx)
		if err != nil {
			return nil, err
		}
		ops = append(ops, op)
	}
	res, err := c.c.Write(ctx, connect.NewRequest(&statev1alpha1.WriteRequest{Operations: ops, Authorization: o.authorization}))
	if err != nil {
		return nil, mapErr("create", err)
	}
	if len(res.Msg.GetItems()) != len(items) {
		return nil, describe("create", refusal.New(connect.CodeInternal, "schema", "items"))
	}
	out := make([]Item[T], 0, len(items))
	for _, it := range res.Msg.GetItems() {
		d, err := c.decode(it)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, nil
}

// Create writes a new item, only if the address is free; a taken address is ErrExists.
func (c *Client[T]) Create(ctx context.Context, tenant, id string, v T, opts ...WriteOption) (Item[T], error) {
	return c.write(ctx, "create", statev1alpha1.Verb_CREATE, tenant, id, v, true, 0, opts)
}

// Update writes the item only at ifVersion, the version the caller read; a moved version is ErrVersion.
func (c *Client[T]) Update(ctx context.Context, tenant, id string, v T, ifVersion uint64, opts ...WriteOption) (Item[T], error) {
	return c.write(ctx, "update", statev1alpha1.Verb_UPDATE, tenant, id, v, true, ifVersion, opts)
}

// Apply creates the item or sets it to the value, for a writer that owns the whole item and replays idempotently.
func (c *Client[T]) Apply(ctx context.Context, tenant, id string, v T, opts ...WriteOption) (Item[T], error) {
	return c.write(ctx, "apply", statev1alpha1.Verb_APPLY, tenant, id, v, true, 0, opts)
}

// Delete removes the item, at ifVersion when it is not 0; a moved version is ErrVersion.
func (c *Client[T]) Delete(ctx context.Context, tenant, id string, ifVersion uint64, opts ...WriteOption) error {
	var zero T
	_, err := c.write(ctx, "delete", statev1alpha1.Verb_DELETE, tenant, id, zero, false, ifVersion, opts)
	return err
}

// Counted is a counter after a Count.
type Counted struct {
	Counter int64  // the counter after the add
	Version uint64 // the item's version after the add
	// Replayed is true when the Count was a repeat of one that its idempotency key names: nothing was added now, and Counter and Version are
	// those of the first answer.
	Replayed bool
}

// Count adds delta (1 or more) to the counter of an item of a counter kind, only if the sum is at most ceiling (0 or more; a caller
// with no ceiling passes math.MaxInt64), in one conditional write of the store (record 0041). An absent or expired item starts from 0.
// A sum past the ceiling is ErrCeiling, and nothing is added. WithAuthorization and WithTTL apply (a TTL sets the lifetime of an item
// the call makes; a live item keeps its expiry) and WithIdempotencyKey apply; a counter kind declares no index, and WithIndex is refused
// before the call.
func (c *Client[T]) Count(ctx context.Context, tenant, id string, delta, ceiling int64, opts ...WriteOption) (Counted, error) {
	addr, err := c.address(tenant, id)
	if err != nil {
		return Counted{}, describe("count", err)
	}
	o := applyWriteOptions(opts)
	if len(o.indexes) > 0 {
		return Counted{}, describe("count", refusal.New(connect.CodeInvalidArgument, "index", "indexes"))
	}
	req := &statev1alpha1.CountRequest{Address: addr, Delta: delta, Ceiling: ceiling, Authorization: o.authorization, IdempotencyKey: o.idempotencyKey}
	if o.ttl != 0 {
		if o.ttl < 0 {
			return Counted{}, describe("count", refusal.New(connect.CodeInvalidArgument, "ttl", "ttl"))
		}
		req.Ttl = durationpb.New(o.ttl)
	}
	res, err := c.c.Count(ctx, connect.NewRequest(req))
	if err != nil {
		return Counted{}, mapErr("count", err)
	}
	return Counted{Counter: res.Msg.GetCounter(), Version: res.Msg.GetVersion(), Replayed: res.Msg.GetReplayed()}, nil
}
