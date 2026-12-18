package spiffe_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/truvity/atoom/socket/sockettest"
	"github.com/truvity/atoom/socket/spiffe"
)

const (
	td      = "cluster.example"
	cluster = "prod-1"
	base    = "spiffe://" + td + "/k8s/" + cluster
)

func verifier(t *testing.T, ca *sockettest.CA, now func() time.Time) *spiffe.Verifier {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	v, err := spiffe.New(ctx, spiffe.Options{TrustDomain: td, Cluster: cluster, BundleFile: ca.File(), Now: now})
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func state(certs ...*x509.Certificate) *tls.ConnectionState {
	return &tls.ConnectionState{PeerCertificates: certs}
}

func TestAWorkloadCertificateIsItsID(t *testing.T) {
	ca := sockettest.NewCA(t, "trust domain CA")
	v := verifier(t, ca, nil)
	leaf := ca.Issue(t, sockettest.Leaf{URIs: []string{base + "/ns/ns1/sa/writer"}, Client: true}).Cert
	id, err := v.Verify(state(leaf))
	if err != nil {
		t.Fatal(err)
	}
	want := spiffe.ID{URI: base + "/ns/ns1/sa/writer", TrustDomain: td, Cluster: cluster, Namespace: "ns1", ServiceAccount: "writer", Expiry: leaf.NotAfter}
	if id != want {
		t.Fatalf("%+v; want %+v", id, want)
	}
}

func TestEachRuleRefusesWithItsWord(t *testing.T) {
	ca := sockettest.NewCA(t, "trust domain CA")
	other := sockettest.NewCA(t, "another CA")
	v := verifier(t, ca, nil)
	id := base + "/ns/ns1/sa/writer"
	issue := func(c *sockettest.CA, l sockettest.Leaf) *x509.Certificate { return c.Issue(t, l).Cert }
	inter := ca.Intermediate(t, "intermediate CA")
	byInter := issue(inter, sockettest.Leaf{URIs: []string{id}, Client: true})
	byOther := issue(other, sockettest.Leaf{URIs: []string{id}, Client: true})
	// want "" is a row the verifier accepts.
	rows := []struct {
		what string
		st   *tls.ConnectionState
		want spiffe.Error
	}{
		{"a leaf with its intermediate", state(byInter, inter.Cert), ""},
		{"the same leaf without its intermediate", state(byInter), spiffe.ErrSignature},
		{"a self-signed CA offered as the intermediate", state(byOther, other.Cert), spiffe.ErrSignature},
		{"a leaf that is a CA", state(issue(ca, sockettest.Leaf{URIs: []string{id}, Client: true, IsCA: true})), spiffe.ErrMalformed},
		{"a userinfo", state(issue(ca, sockettest.Leaf{URIs: []string{"spiffe://user@" + td + "/k8s/" + cluster + "/ns/ns1/sa/writer"}, Client: true})), spiffe.ErrMalformed},
		{"a fragment", state(issue(ca, sockettest.Leaf{URIs: []string{id + "#f"}, Client: true})), spiffe.ErrMalformed},
		{"an opaque URI", state(issue(ca, sockettest.Leaf{URIs: []string{"spiffe:opaque"}, Client: true})), spiffe.ErrMalformed},
		{"no handshake state", nil, spiffe.ErrMissing},
		{"no certificate", state(), spiffe.ErrMissing},
		{"another CA", state(issue(other, sockettest.Leaf{URIs: []string{id}, Client: true})), spiffe.ErrSignature},
		{"a server certificate", state(issue(ca, sockettest.Leaf{URIs: []string{id}})), spiffe.ErrSignature},
		{"expired", state(issue(ca, sockettest.Leaf{URIs: []string{id}, Client: true, NotBefore: time.Now().Add(-2 * time.Hour), NotAfter: time.Now().Add(-time.Hour)})), spiffe.ErrExpired},
		{"not valid yet", state(issue(ca, sockettest.Leaf{URIs: []string{id}, Client: true, NotBefore: time.Now().Add(time.Hour)})), spiffe.ErrExpired},
		{"another cluster", state(issue(ca, sockettest.Leaf{URIs: []string{"spiffe://" + td + "/k8s/prod-2/ns/ns1/sa/writer"}, Client: true})), spiffe.ErrIssuer},
		{"another trust domain", state(issue(ca, sockettest.Leaf{URIs: []string{"spiffe://other.example/k8s/" + cluster + "/ns/ns1/sa/writer"}, Client: true})), spiffe.ErrIssuer},
		{"no URI", state(issue(ca, sockettest.Leaf{Names: []string{"writer.example"}, Client: true})), spiffe.ErrMalformed},
		{"two URIs", state(issue(ca, sockettest.Leaf{URIs: []string{id, base + "/ns/ns1/sa/reader"}, Client: true})), spiffe.ErrMalformed},
		{"not spiffe", state(issue(ca, sockettest.Leaf{URIs: []string{"https://" + td + "/ns/ns1/sa/writer"}, Client: true})), spiffe.ErrMalformed},
		{"the form with no cluster", state(issue(ca, sockettest.Leaf{URIs: []string{"spiffe://" + td + "/ns/ns1/sa/writer"}, Client: true})), spiffe.ErrMalformed},
		{"k8s with no cluster", state(issue(ca, sockettest.Leaf{URIs: []string{"spiffe://" + td + "/k8s/ns/ns1/sa/writer"}, Client: true})), spiffe.ErrMalformed},
		{"k8s in another place", state(issue(ca, sockettest.Leaf{URIs: []string{"spiffe://" + td + "/x/" + cluster + "/ns/ns1/sa/writer"}, Client: true})), spiffe.ErrMalformed},
		{"ns and sa swapped", state(issue(ca, sockettest.Leaf{URIs: []string{base + "/sa/ns1/ns/writer"}, Client: true})), spiffe.ErrMalformed},
		{"an empty cluster", state(issue(ca, sockettest.Leaf{URIs: []string{"spiffe://" + td + "/k8s//ns/ns1/sa/writer"}, Client: true})), spiffe.ErrMalformed},
		{"a dot cluster", state(issue(ca, sockettest.Leaf{URIs: []string{"spiffe://" + td + "/k8s/../ns/ns1/sa/writer"}, Client: true})), spiffe.ErrMalformed},
		{"another path", state(issue(ca, sockettest.Leaf{URIs: []string{"spiffe://" + td + "/workload/writer"}, Client: true})), spiffe.ErrMalformed},
		{"a longer path", state(issue(ca, sockettest.Leaf{URIs: []string{id + "/extra"}, Client: true})), spiffe.ErrMalformed},
		{"an empty name", state(issue(ca, sockettest.Leaf{URIs: []string{base + "/ns/ns1/sa/"}, Client: true})), spiffe.ErrMalformed},
		{"a dot segment", state(issue(ca, sockettest.Leaf{URIs: []string{base + "/ns/../sa/writer"}, Client: true})), spiffe.ErrMalformed},
		{"a query", state(issue(ca, sockettest.Leaf{URIs: []string{id + "?x=1"}, Client: true})), spiffe.ErrMalformed},
		{"a port", state(issue(ca, sockettest.Leaf{URIs: []string{"spiffe://" + td + ":8443/k8s/" + cluster + "/ns/ns1/sa/writer"}, Client: true})), spiffe.ErrMalformed},
	}
	for _, r := range rows {
		_, err := v.Verify(r.st)
		if r.want == "" {
			if err != nil {
				t.Errorf("%s: %v; want it accepted", r.what, err)
			}
			continue
		}
		var got spiffe.Error
		if !errors.As(err, &got) || got != r.want {
			t.Errorf("%s: %v; want %q", r.what, err, r.want)
		}
	}
}

func TestTheBundleIsReadAgain(t *testing.T) {
	t.Cleanup(spiffe.SetReloadEvery(50 * time.Millisecond))
	first := sockettest.NewCA(t, "first")
	next := sockettest.NewCA(t, "next")
	bundle := filepath.Join(t.TempDir(), "ca.crt")
	sockettest.WriteFile(t, bundle, first.PEM)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	v, err := spiffe.New(ctx, spiffe.Options{TrustDomain: td, Cluster: cluster, BundleFile: bundle})
	if err != nil {
		t.Fatal(err)
	}
	leaf := next.Issue(t, sockettest.Leaf{URIs: []string{base + "/ns/a/sa/b"}, Client: true}).Cert
	if _, err := v.Verify(state(leaf)); err == nil {
		t.Fatal("a certificate of another CA verified")
	}
	sockettest.WriteFile(t, bundle, append(append([]byte{}, first.PEM...), next.PEM...))
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, err := v.Verify(state(leaf)); err == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("the bundle was not read again")
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func TestNewRefusesWhatIsNotRight(t *testing.T) {
	ca := sockettest.NewCA(t, "ca")
	for what, o := range map[string]spiffe.Options{
		"no trust domain":            {Cluster: cluster, BundleFile: ca.File()},
		"a trust domain with scheme": {TrustDomain: "spiffe://" + td, Cluster: cluster, BundleFile: ca.File()},
		"an upper-case trust domain": {TrustDomain: "Cluster.example", Cluster: cluster, BundleFile: ca.File()},
		"no cluster":                 {TrustDomain: td, BundleFile: ca.File()},
		"a cluster with a slash":     {TrustDomain: td, Cluster: "a/b", BundleFile: ca.File()},
		"a dot cluster":              {TrustDomain: td, Cluster: "..", BundleFile: ca.File()},
		"no bundle":                  {TrustDomain: td, Cluster: cluster},
		"a missing bundle":           {TrustDomain: td, Cluster: cluster, BundleFile: filepath.Join(t.TempDir(), "none")},
	} {
		if _, err := spiffe.New(context.Background(), o); err == nil {
			t.Errorf("%s: taken", what)
		}
	}
}
