package socket

import (
	"context"
	"crypto/tls"
	"net/http"

	"github.com/truvity/atoom/socket/spiffe"
)

// SPIFFEAuthenticator is the [Authenticator] of SPIFFE workload certificates (record 0027, Q8 B): the server asks the client for a
// certificate in the handshake, and v (socket/spiffe) verifies it against the trust bundle and reads its SPIFFE ID,
// spiffe://<trust-domain>/ns/<namespace>/sa/<name>. The Workload has the namespace and the ServiceAccount, and the issuer
// "spiffe://<trust-domain>"; it has no pod, node or token id. A refusal is the verifier's fixed word ("missing", "signature", ...),
// answered unauthenticated with the reason "token", as for a token. A host switches between tokens and certificates by configuration.
func SPIFFEAuthenticator(v *spiffe.Verifier) Authenticator { return spiffeAuth{v: v} }

type spiffeAuth struct{ v *spiffe.Verifier }

func (a spiffeAuth) Authenticate(_ context.Context, _ http.Header, st *tls.ConnectionState) (Workload, error) {
	id, err := a.v.Verify(st)
	if err != nil {
		return Workload{}, err
	}
	return Workload{Issuer: "spiffe://" + id.TrustDomain, Namespace: id.Namespace, ServiceAccount: id.ServiceAccount}, nil
}

// RequestsClientCertificate makes ServeTLS ask the client for a certificate.
func (spiffeAuth) RequestsClientCertificate() bool { return true }
