// Package scoped is a handler of the item port that keeps one tenant to one key prefix: it sits in front of a client of any driver, puts
// the prefix before every key a call names, and takes it off every key an answer holds, so that the tenant sees its own keys and no
// others (record 0043). A host that keeps several tenants in one store gives each its own Service; the tenants share the driver and
// nothing else.
//
//	inner := storev1alpha1connect.NewItemServiceClient(hc, url, call.ClientOptions()...) // the driver, over a socket or in process
//	svc, err := scoped.New(inner, "site-a/")
//	path, h := svc.Handler()                                                           // mount it like a driver
//	hc2, stop := socket.InProcess(path, h)
//	tenant := storev1alpha1connect.NewItemServiceClient(hc2, "http://store")           // keys are "k", the driver holds "site-a/k"
//
// It is a handler and not a client because a Connect client cannot build the stream of TailLog; a handler is mounted exactly as a driver
// is (record 0009), so every call is still a call of the contract, and the tenant's client is the generated one.
//
// What the prefix does to each call:
//
//   - Get, Add: the key gets the prefix.
//   - Transact: the key of every condition, put and delete gets the prefix, and the keys of the answer lose it. Conditions, versions,
//     expiry, index entries and log rows are the driver's, as they were, on the prefixed keys.
//   - Query: the prefix of the request, whatever it is (empty too), gets the scope in front, so a listing never leaves it; the page token
//     of the request gets it and the next page token of the answer loses it; index entries are left as they are (the driver lists an
//     index entry "under the key prefix", which is now the tenant's).
//   - TailLog: the rows of keys outside the scope are dropped, and the others lose the prefix.
//   - Capabilities: the driver's answer, unchanged.
//
// A key a tenant sends cannot name a key outside its scope: the prefix is bytes put in front, a driver takes a key as it is, and a key
// is flat, so "..", "/" and the name of another tenant's prefix are only bytes of the tenant's own key. The one key that a prefix would
// make valid and that is not a key is the empty one: it is refused as the drivers refuse it, reason address.
//
// What the prefix does not hide. The driver is shared, so these are the driver's and not the tenant's: the log head and epoch of a
// Query (one sequence for the whole store, so a tenant sees how fast the store as a whole is written), the sequence of a TailLog row
// (a tenant sees gaps where other tenants wrote), the size and speed of the store, and its refusals, which are passed on as they come
// (a refusal names a field and never a key). A tenant that must not see these is not on a shared store.
//
// Two scopes must not nest: a Service on "a/" sees what a Service on "a/b/" writes as the keys "b/...". New refuses a prefix that does
// not end in "/" so that "a/" and "ab/" never overlap, but cannot know the other tenants; the host does.
package scoped

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	"github.com/truvity/atoom/common/refusal"
	storev1alpha1 "github.com/truvity/atoom/store/gen/atoom/store/v1alpha1"
	"github.com/truvity/atoom/store/gen/atoom/store/v1alpha1/storev1alpha1connect"
)

// maxKey is the longest key of the contract; the scope takes some of it.
const maxKey = 512

// ReasonScope is the reason of the one refusal this package makes besides the contract's: a driver answered a key that is not under the
// scope. It is internal, it names no key, and nothing of the answer is passed on.
const ReasonScope = "scope"

// Service is the handler of one scope. It is safe for concurrent use as far as its client is.
type Service struct {
	inner  storev1alpha1connect.ItemServiceClient
	prefix []byte
}

var _ storev1alpha1connect.ItemServiceHandler = (*Service)(nil)

// New returns the handler of the scope prefix over a client of a driver. The prefix is 1 to 256 bytes of printable ASCII without a
// space, ends in "/", and is the host's: the name of a tenant and a slash. The client should be made with call.ClientOptions() so that
// the correlation id of a call reaches the driver; the deadline of a call reaches it through the context.
func New(inner storev1alpha1connect.ItemServiceClient, prefix string) (*Service, error) {
	if inner == nil {
		return nil, errors.New("scoped: no client of the driver")
	}
	if len(prefix) < 2 || len(prefix) > maxKey/2 || prefix[len(prefix)-1] != '/' {
		return nil, errors.New("scoped: the prefix is 2 to 256 bytes and ends in a slash")
	}
	for i := 0; i < len(prefix); i++ {
		if prefix[i] < 0x21 || prefix[i] > 0x7e {
			return nil, errors.New("scoped: the prefix is printable ASCII without a space")
		}
	}
	return &Service{inner: inner, prefix: []byte(prefix)}, nil
}

// Prefix is the scope of the service.
func (s *Service) Prefix() string { return string(s.prefix) }

// Handler returns the Connect handler of the item service, to mount on a server or an in-memory transport as a driver is.
func (s *Service) Handler(opts ...connect.HandlerOption) (string, http.Handler) {
	return storev1alpha1connect.NewItemServiceHandler(s, opts...)
}

// in puts the scope before a key of a request.
func (s *Service) in(key []byte) []byte {
	out := make([]byte, 0, len(s.prefix)+len(key))
	return append(append(out, s.prefix...), key...)
}

// out takes the scope off a key of an answer; false when the key is not under the scope, or is the scope alone.
func (s *Service) out(key []byte) ([]byte, bool) {
	if len(key) <= len(s.prefix) || !bytes.HasPrefix(key, s.prefix) {
		return nil, false
	}
	return key[len(s.prefix):], true
}

// leak is what a driver's answer with a key outside the scope becomes.
func leak() error { return refusal.New(connect.CodeInternal, ReasonScope, "") }

// empty refuses the one key that the prefix would make valid: no key at all.
func empty(key []byte, path string) error {
	if len(key) == 0 {
		return refusal.New(connect.CodeInvalidArgument, "address", path)
	}
	return nil
}

// Capabilities is the driver's answer.
func (s *Service) Capabilities(ctx context.Context, req *connect.Request[storev1alpha1.CapabilitiesRequest]) (*connect.Response[storev1alpha1.CapabilitiesResponse], error) {
	return s.inner.Capabilities(ctx, connect.NewRequest(req.Msg))
}

// Get reads the item of the key under the scope.
func (s *Service) Get(ctx context.Context, req *connect.Request[storev1alpha1.ItemGetRequest]) (*connect.Response[storev1alpha1.ItemGetResponse], error) {
	if err := empty(req.Msg.GetKey(), "key"); err != nil {
		return nil, err
	}
	res, err := s.inner.Get(ctx, connect.NewRequest(&storev1alpha1.ItemGetRequest{Key: s.in(req.Msg.GetKey()), Linearizable: req.Msg.GetLinearizable()}))
	if err != nil {
		return nil, err
	}
	if err := s.item(res.Msg.GetItem()); err != nil {
		return nil, err
	}
	return connect.NewResponse(res.Msg), nil
}

// item takes the scope off the key of an item in place; an item with no key outside the scope is the only kind it lets pass.
func (s *Service) item(it *storev1alpha1.DriverItem) error {
	if it == nil {
		return nil
	}
	k, ok := s.out(it.GetKey())
	if !ok {
		return leak()
	}
	it.Key = k
	return nil
}

// Query lists the items under the scope, in key order.
func (s *Service) Query(ctx context.Context, req *connect.Request[storev1alpha1.QueryRequest]) (*connect.Response[storev1alpha1.QueryResponse], error) {
	m := proto.CloneOf(req.Msg)
	m.Prefix = s.in(m.GetPrefix())
	if len(m.GetPageToken()) > 0 {
		m.PageToken = s.in(m.GetPageToken())
	}
	res, err := s.inner.Query(ctx, connect.NewRequest(m))
	if err != nil {
		return nil, err
	}
	for _, it := range res.Msg.GetItems() {
		if err := s.item(it); err != nil {
			return nil, err
		}
	}
	if tok := res.Msg.GetNextPageToken(); len(tok) > 0 {
		k, ok := s.out(tok)
		if !ok {
			return nil, leak()
		}
		res.Msg.NextPageToken = k
	}
	return connect.NewResponse(res.Msg), nil
}

// Transact applies conditions, deletes and puts on the keys under the scope, all or none.
func (s *Service) Transact(ctx context.Context, req *connect.Request[storev1alpha1.TransactRequest]) (*connect.Response[storev1alpha1.TransactResponse], error) {
	m := proto.CloneOf(req.Msg)
	for i, c := range m.GetConditions() {
		if err := empty(c.GetKey(), fmt.Sprintf("conditions[%d].key", i)); err != nil {
			return nil, err
		}
		c.Key = s.in(c.GetKey())
	}
	for i, p := range m.GetPuts() {
		if err := empty(p.GetKey(), fmt.Sprintf("puts[%d].key", i)); err != nil {
			return nil, err
		}
		p.Key = s.in(p.GetKey())
	}
	for i, d := range m.GetDeletes() {
		if err := empty(d.GetKey(), fmt.Sprintf("deletes[%d].key", i)); err != nil {
			return nil, err
		}
		d.Key = s.in(d.GetKey())
	}
	res, err := s.inner.Transact(ctx, connect.NewRequest(m))
	if err != nil {
		return nil, err
	}
	for _, it := range res.Msg.GetItems() {
		if err := s.item(it); err != nil {
			return nil, err
		}
	}
	return connect.NewResponse(res.Msg), nil
}

// Add adds to the counter of the key under the scope.
func (s *Service) Add(ctx context.Context, req *connect.Request[storev1alpha1.AddRequest]) (*connect.Response[storev1alpha1.AddResponse], error) {
	if err := empty(req.Msg.GetKey(), "key"); err != nil {
		return nil, err
	}
	m := proto.CloneOf(req.Msg)
	m.Key = s.in(m.GetKey())
	res, err := s.inner.Add(ctx, connect.NewRequest(m))
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(res.Msg), nil
}

// TailLog streams the change log of the store, kept to the keys under the scope. The sequence of a row is the driver's.
func (s *Service) TailLog(ctx context.Context, req *connect.Request[storev1alpha1.TailLogRequest], stream *connect.ServerStream[storev1alpha1.TailLogResponse]) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	up, err := s.inner.TailLog(ctx, connect.NewRequest(req.Msg))
	if err != nil {
		return err
	}
	defer func() { _ = up.Close() }()
	for up.Receive() {
		row := up.Msg()
		k, ok := s.out(row.GetKey())
		if !ok {
			// A row of another tenant, or of a key that is the scope alone, which no tenant writes: not this tenant's.
			continue
		}
		row.Key = k
		if err := stream.Send(row); err != nil {
			return err
		}
	}
	return up.Err()
}
