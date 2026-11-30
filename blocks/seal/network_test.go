package seal_test

import (
	"bytes"
	"context"
	"net"
	"path/filepath"
	"testing"
	"time"

	"connectrpc.com/connect"

	"github.com/truvity/atoom/blocks/seal/conformance"
	sealv1alpha1 "github.com/truvity/atoom/blocks/seal/gen/atoom/seal/v1alpha1"
	"github.com/truvity/atoom/blocks/seal/gen/atoom/seal/v1alpha1/sealv1alpha1connect"
	"github.com/truvity/atoom/common/call"
	"github.com/truvity/atoom/socket"
	"github.com/truvity/atoom/socket/satoken"
	"github.com/truvity/atoom/socket/sockettest"
)

// The kit of the block, once through the network listener of the socket module (record 0027): the block served by socket.ServeTLS
// behind the token verifier against a fake issuer, and called by a client of socket.DialTLS with a projected token, to show that a whole
// port works behind the listener unchanged.
func TestTheKitPassesThroughTheNetworkListener(t *testing.T) {
	e := start(t, setup{})
	iss := sockettest.NewIssuer(t)
	ca := sockettest.NewCA(t, "seal test CA")
	cert, key := ca.ServerFiles(t, "seal.ns1.cluster.example")

	ctx, cancel := context.WithCancel(context.Background())
	v, err := satoken.New(ctx, satoken.Options{Issuer: iss.URL, Audience: "seal", JWKSCAFile: iss.CAFile})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	path, h := e.block.Handler()
	done := make(chan error, 1)
	go func() {
		done <- socket.ServeTLS(ctx, socket.TLSConfig{
			Listen:        addr,
			CertFile:      cert,
			KeyFile:       key,
			Authenticator: socket.TokenAuthenticator(v),
			Allow: socket.AllowCaller(func(c socket.Caller, _ string) string {
				if c.Workload.String() == "sa:ns1/writer" {
					return ""
				}
				return "role"
			}),
		}, path, h)
	}()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("serve: %v", err)
		}
	})

	dial := func(name string) sealv1alpha1connect.SealServiceClient {
		tok := filepath.Join(t.TempDir(), "token")
		sockettest.WriteFile(t, tok, []byte(iss.Mint(t, sockettest.Token{Claims: iss.Claims("seal", "ns1", name, time.Now())})))
		// The address dialled is the loopback; the certificate names the service, as a cluster's certificate names its zone.
		hc, err := socket.DialTLS(socket.DialConfig{Address: addr, ServerName: "seal.ns1.cluster.example", CAFile: ca.File(), TokenFile: tok})
		if err != nil {
			t.Fatal(err)
		}
		return sealv1alpha1connect.NewSealServiceClient(hc, "https://seal", call.ClientOptions()...)
	}
	writer := dial("writer")
	deadline := time.Now().Add(10 * time.Second)
	for {
		_, err := writer.Seal(context.Background(), connect.NewRequest(&sealv1alpha1.SealRequest{Purpose: conformance.PurposeSeal, Scope: "ready", Address: []string{"a"}, Plaintext: []byte("x")}))
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the block did not answer through the network listener: %v", err)
		}
		time.Sleep(20 * time.Millisecond)
	}
	var out bytes.Buffer
	if err := conformance.Run(context.Background(), writer, &out); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	t.Log(out.String())

	// Another workload of the same issuer is the host's rule to refuse, before the block sees the call.
	_, err = dial("reader").Seal(context.Background(), connect.NewRequest(&sealv1alpha1.SealRequest{Purpose: conformance.PurposeSeal, Scope: "s", Address: []string{"a"}, Plaintext: []byte("x")}))
	if connect.CodeOf(err) != connect.CodePermissionDenied || reasonOf(err) != "role" {
		t.Fatalf("another workload: %v; want permission_denied, role", err)
	}
}
