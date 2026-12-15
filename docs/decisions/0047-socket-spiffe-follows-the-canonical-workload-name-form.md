# 0047. `socket/spiffe` follows the canonical workload name form, with the cluster in it

Status: accepted, 2026-12-15 (owner decision, 2026-12-15: the canonical Kubernetes workload name is `spiffe://<trust-domain>/k8s/<cluster>/ns/<namespace>/sa/<sa>`; built in [pull request #196](https://github.com/truvity/atoom/pull/196) for 0.18.0). Refines [0027](0027-a-network-listener-with-tls-and-workload-identity.md), whose SPIFFE authenticator reads the form without a cluster.

## Context

`socket/spiffe` accepts exactly one form of a workload's SPIFFE ID: `spiffe://<trust-domain>/ns/<namespace>/sa/<name>` ([spiffe.go](../../socket/spiffe/spiffe.go), the reading of the URI name: five path elements, `ns` and `sa` at fixed places). The form names no cluster. Two clusters of one trust domain that each have a namespace `shop` and a ServiceAccount `api` give two workloads the same name, and a rule that admits one admits the other.

The owner decided on 2026-12-15 that the canonical name of a Kubernetes workload, across the estate, is `spiffe://<trust-domain>/k8s/<cluster>/ns/<namespace>/sa/<sa>`: the form that the platform's token exchange already uses.

**Who reads the form today** (checked 2026-12-15):

- In atoom: `socket/spiffe` (the verifier), `socket/spiffeauth.go` (the authenticator that hands the identity to the listener), `socket/tlsflags.go` (the flags `--spiffe-trust-domain` and `--spiffe-bundle` that build the verifier), the page [socket-guard.md](../socket-guard.md) and the tests (`socket/spiffe/spiffe_test.go`, `socket/tls_spiffe_test.go`).
- **No repository outside atoom imports `socket/spiffe`** (checked 2026-12-15 in the public repository truvity/nats, which has no import of `github.com/truvity/atoom`).
- The public repository truvity/nats spells the same no-cluster form on its own, for its broker: `pkg/tenancy/identity.go` builds each identity's `SPIFFEID` with `transport.SpiffeID(trustDomain, account, sa)` from truvity/policy, and that function returns `spiffe://<trust domain>/ns/<namespace>/sa/<account>`. The chart's values schema checks a `spiffeId` against the same shape, and the client test of `clients/go/natsclient` mints certificates with it.

## Decision

**`socket/spiffe` switches to the canonical form, and only to it.** It does not take a parametric path template.

- A workload's ID is `spiffe://<trust-domain>/k8s/<cluster>/ns/<namespace>/sa/<sa>`: seven path elements, `k8s`, `ns` and `sa` at fixed places, each of `<cluster>`, `<namespace>` and `<sa>` a segment as a Kubernetes name may be. The no-cluster form is refused as `malformed`.
- **The verifier is given its cluster name**, so that a peer's ID must name that cluster, or the set of clusters the host allows: `spiffe.Options` gains the cluster (or the allowed set). A certificate that names another cluster is refused with the same fixed word as another trust domain (`issuer`). An empty set is a configuration error at the start, not a pass.
- The identity the verifier returns (`spiffe.ID`) and the `Workload` that the authenticator builds gain the cluster. A host's rule that reads the namespace and the ServiceAccount keeps working; how the name `sa:<namespace>/<name>` carries the cluster is settled in the pull request that builds this.
- `socket/tlsflags.go` gains the flag for the cluster name beside `--spiffe-trust-domain`; the page and the tests follow.

**This is a breaking change.** It lands in the next minor version (0.x) of the repository, with the change listed in the changelog. The one consumer inside the repository, the seal kit through the network listener, follows in the same change.

## Consequences

- **atoom** changes `socket/spiffe`, `socket/spiffeauth.go`, `socket/tlsflags.go`, [socket-guard.md](../socket-guard.md) and their tests (`socket/spiffe/spiffe_test.go`, `socket/tls_spiffe_test.go`).
- **truvity/nats** has the no-cluster form in `pkg/tenancy/identity.go` (through `transport.SpiffeID`), in its chart's values schema and in its client test. It follows in its own change, together with truvity/policy, where the function lives. **Nothing is edited in that repository by this record.**

  **The order matters.** The no-cluster form `spiffe://<trust-domain>/ns/<namespace>/sa/<sa>` is also the form that a csi-driver-spiffe installation writes today into the URI names of live workload certificates, and `transport.SpiffeID` of truvity/policy and truvity/nats match those certificates. So truvity/policy and truvity/nats must not simply switch while such certificates are served: a switch would refuse every one of them. Either they accept **both** forms during the transition, or their switch takes effect only once the csi-driver-spiffe certificates are retired. The switch of atoom's `socket/spiffe` is unaffected, because nothing outside atoom imports it.
- **Any issuer of workload certificates** (a certificate controller of a cluster) is configured to put the canonical name in the URI name. That is the platform's configuration and not atoom's.
- **No consumer of `socket/spiffe` outside atoom is known** (checked 2026-12-15), so the break costs nothing outside the repository today.

## Roads not taken

- **A parametric path template** (the host gives a template for the path, and the verifier reads by it). Not taken: more surface to test and to document, and two forms of one name in the estate, which is the thing the canonical form removes.
- **Keeping the no-cluster form.** Not taken: it collides across clusters. A namespace and a ServiceAccount of the same names in two clusters of one trust domain are one identity to a rule, so a certificate issued for the one is admitted as the other.
