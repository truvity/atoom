package socket

import (
	"context"
	"crypto/tls"
	"net/http"
)

// CallerKind says what a Caller holds.
type CallerKind uint8

const (
	// CallerUnix is a process at the other end of a UNIX socket: Caller.Peer holds what the kernel reported.
	CallerUnix CallerKind = iota + 1
	// CallerWorkload is a workload at the other end of the network listener ([ServeTLS]): Caller.Workload holds what the authenticator
	// verified, and Caller.Remote the remote address.
	CallerWorkload
)

// String names the kind for a log.
func (k CallerKind) String() string {
	switch k {
	case CallerUnix:
		return "unix"
	case CallerWorkload:
		return "workload"
	default:
		return "none"
	}
}

// Caller is who called: a UNIX peer the kernel reported, or a workload an authenticator verified (record 0027). It sits beside [Peer],
// which does not change: a rule written for uids ([AllowFunc]) never sees a workload, and so never reads one as uid 0.
type Caller struct {
	Kind     CallerKind // CallerUnix or CallerWorkload
	Peer     Peer       // CallerUnix: the kernel's peer credentials
	Workload Workload   // CallerWorkload: what the authenticator verified
	Remote   string     // CallerWorkload: the remote address, for the log only
}

// Workload is what an authenticator verified about a caller on the network listener: for a projected Kubernetes ServiceAccount token,
// its claims (socket/satoken); for a SPIFFE workload certificate, the parts of its ID (socket/spiffe).
type Workload struct {
	Issuer            string // the token's iss, equal to the configured issuer; "spiffe://<trust-domain>" for a certificate
	Cluster           string // the <cluster> of a certificate's ID (record 0047), the one cluster its verifier admits; empty for a token
	Namespace         string // kubernetes.io.namespace
	ServiceAccount    string // kubernetes.io.serviceaccount.name
	ServiceAccountUID string // kubernetes.io.serviceaccount.uid
	Pod, PodUID       string // kubernetes.io.pod: always present for a token (record 0027, Q4)
	Node, NodeUID     string // kubernetes.io.node, when the cluster sets it
	TokenID           string // jti, when the cluster sets it: for the record of a call, not for a rule
}

// String is "sa:<namespace>/<name>": the name for a log, and for a host that keys its rules by it. It has no cluster: the listener's
// authenticator admits one cluster (a token's issuer, a certificate's Verifier.Cluster), so the name is not ambiguous on it. A rule that
// must name the cluster reads Cluster.
func (w Workload) String() string { return "sa:" + w.Namespace + "/" + w.ServiceAccount }

type callerKey struct{}

// CallerFromContext returns the caller of the call that ctx belongs to: on the UNIX socket a Caller of kind CallerUnix (false when the
// platform could not read the credentials, as for [PeerFromContext]), on the network listener a Caller of kind CallerWorkload. It is
// false outside a handler of a server made by [Serve] or [ServeTLS].
func CallerFromContext(ctx context.Context) (Caller, bool) {
	if c, ok := ctx.Value(callerKey{}).(Caller); ok {
		return c, true
	}
	if p, ok := PeerFromContext(ctx); ok {
		return Caller{Kind: CallerUnix, Peer: p}, true
	}
	return Caller{}, false
}

// AllowCaller admits the callers that the host's own rule admits, on the UNIX socket and on the network listener alike: for every call,
// admit is asked with the Caller (of kind CallerUnix on the socket, CallerWorkload on the network listener, after the authenticator
// verified it) and the procedure (the path the caller sent), before the message is read. It returns "" to admit the call, or the
// reason of the refusal: the call is then answered permission_denied with a Refusal of that reason. A call whose caller is not known
// is refused with the reason "caller" without asking it. admit runs on the goroutine of the request and does not block. A nil admit admits nobody. It is the only [Allow] that
// [ServeTLS] takes.
func AllowCaller(admit func(c Caller, procedure string) (refuse string)) Allow {
	if admit == nil {
		return AllowUIDs()
	}
	return Allow{kind: callerRule, admitCaller: admit}
}

// Authenticator is the hook of the network listener: for every request, after the TLS handshake and before the message is decoded,
// [ServeTLS] asks it who the caller is.
type Authenticator interface {
	// Authenticate reads what the request carries before its body (headers, TLS state). It returns the workload, or an error whose
	// text is a fixed word for the log ("missing", "malformed", "expired", "audience", "signature", "kid", ...), never the token. The
	// word DetailKeys ("keys": the authenticator cannot verify yet, or no longer) is answered unavailable with the reason "keys", so
	// that the client retries; any other error is answered unauthenticated with the reason "token".
	Authenticate(ctx context.Context, h http.Header, tls *tls.ConnectionState) (Workload, error)
}

// The reasons of the refusals of the network listener, beside [ReasonCaller].
const (
	// ReasonToken is the reason of a call whose caller the authenticator did not verify: unauthenticated. The client gets a new
	// token (or certificate) and calls again.
	ReasonToken = "token"
	// ReasonKeys is the reason of a call that the authenticator cannot verify now, because it holds no key set (none yet, or none
	// recent enough): unavailable. The client retries.
	ReasonKeys = "keys"
)

// DetailKeys is the text of an authenticator's error that means "no keys to verify with": the call is answered unavailable, reason
// [ReasonKeys].
const DetailKeys = "keys"
