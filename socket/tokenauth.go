package socket

import (
	"context"
	"crypto/tls"
	"net/http"

	"github.com/truvity/atoom/socket/satoken"
)

// TokenAuthenticator is the [Authenticator] of projected Kubernetes ServiceAccount tokens (record 0027): it reads the request's
// "Authorization: Bearer" and verifies the token with v (socket/satoken). A refusal is the verifier's fixed word; "keys", while v holds
// no key set recent enough, is answered unavailable. It also has Ready, which [TLSConfig.Ready] asks.
func TokenAuthenticator(v *satoken.Verifier) Authenticator { return tokenAuth{v: v} }

type tokenAuth struct{ v *satoken.Verifier }

func (a tokenAuth) Authenticate(ctx context.Context, h http.Header, _ *tls.ConnectionState) (Workload, error) {
	id, err := a.v.Verify(ctx, h)
	if err != nil {
		return Workload{}, err
	}
	return Workload{
		Issuer:            id.Issuer,
		Namespace:         id.Namespace,
		ServiceAccount:    id.ServiceAccount,
		ServiceAccountUID: id.ServiceAccountUID,
		Pod:               id.Pod,
		PodUID:            id.PodUID,
		Node:              id.Node,
		NodeUID:           id.NodeUID,
		TokenID:           id.TokenID,
	}, nil
}

func (a tokenAuth) Ready() bool { return a.v.Ready() }

// Ready reports whether the authenticator can verify a caller now: false while a token verifier holds no key set recent enough (its
// calls are answered unavailable, reason "keys"), true for an authenticator that has no such state. For the readiness of a host.
func (c TLSConfig) Ready() bool {
	if r, ok := c.Authenticator.(interface{ Ready() bool }); ok {
		return r.Ready()
	}
	return c.Authenticator != nil
}
