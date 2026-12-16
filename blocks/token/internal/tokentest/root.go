package tokentest

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"fmt"
	"sync/atomic"

	"connectrpc.com/connect"

	"github.com/truvity/atoom/common/refusal"
	keyv1alpha1 "github.com/truvity/atoom/key/gen/atoom/key/v1alpha1"
	"github.com/truvity/atoom/key/gen/atoom/key/v1alpha1/keyv1alpha1connect"
	"github.com/truvity/atoom/key/purpose"
)

// Root is a stand-in of the root layer of the key port (record 0048): one AES-256 root key, the five-field encryption context bound as
// the associated data of AES-GCM, and the operations each declared purpose allows. It is what the KMS driver's fake does, without the
// KMS: a wrong context, another root and a changed blob are refused alike (invalid_argument, reason "blob"). Several Root values over one
// root key (Sibling) are the minter's process and the server's, each with its own declaration of the same root purpose.
type Root struct {
	keyv1alpha1connect.UnimplementedKeyStoreServiceHandler
	Decl []purpose.Declaration
	aead cipher.AEAD

	Encrypts  atomic.Int64
	Decrypts  atomic.Int64
	Generates atomic.Int64
	Fail      atomic.Bool

	// Contexts are the contexts the calls carried, in order; a test reads them after the calls.
	Contexts chan *keyv1alpha1.EncryptionContext
}

// NewRoot is a root with a new key, serving the declared purposes.
func NewRoot(decl ...purpose.Declaration) *Root {
	k := make([]byte, 32)
	_, _ = rand.Read(k)
	block, _ := aes.NewCipher(k)
	aead, _ := cipher.NewGCM(block)
	return &Root{Decl: decl, aead: aead, Contexts: make(chan *keyv1alpha1.EncryptionContext, 1024)}
}

// Sibling is another process over the same root key, with its own declaration.
func (f *Root) Sibling(decl ...purpose.Declaration) *Root {
	return &Root{Decl: decl, aead: f.aead, Contexts: make(chan *keyv1alpha1.EncryptionContext, 1024)}
}

// RootPurpose is a declaration of a ROOT purpose with the given operations.
func RootPurpose(name string, ops ...purpose.Operation) purpose.Declaration {
	return purpose.Declaration{Name: name, Algorithm: purpose.ROOT, Operations: ops}
}

// Capabilities serves the declaration.
func (f *Root) Capabilities(context.Context, *connect.Request[keyv1alpha1.CapabilitiesRequest]) (*connect.Response[keyv1alpha1.CapabilitiesResponse], error) {
	out := &keyv1alpha1.CapabilitiesResponse{Store: "fake-root", Algorithms: []string{purpose.ROOT}}
	for _, d := range f.Decl {
		out.Purposes = append(out.Purposes, d.Info())
	}
	return connect.NewResponse(out), nil
}

// call is the start of every call: the purpose, its operation, the context and the failure switch, in the order of the drivers.
func (f *Root) call(name string, op purpose.Operation, c *keyv1alpha1.EncryptionContext) ([]byte, error) {
	var decl *purpose.Declaration
	for i := range f.Decl {
		if f.Decl[i].Name == name {
			decl = &f.Decl[i]
		}
	}
	if decl == nil || decl.Algorithm != purpose.ROOT || !decl.Allows(op) {
		return nil, refusal.New(connect.CodeInvalidArgument, "purpose", "purpose")
	}
	if c == nil || c.GetDomain() == "" || c.GetInstallation() == "" || c.GetScope() == "" || c.GetPurpose() == "" {
		return nil, refusal.New(connect.CodeInvalidArgument, "context", "context")
	}
	if f.Fail.Load() {
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("fake: down"))
	}
	select {
	case f.Contexts <- c:
	default:
	}
	return []byte(fmt.Sprintf("%q|%q|%q|%q|%d", c.GetDomain(), c.GetInstallation(), c.GetScope(), c.GetPurpose(), c.GetGeneration())), nil
}

func (f *Root) seal(plaintext, aad []byte) []byte {
	nonce := make([]byte, f.aead.NonceSize())
	_, _ = rand.Read(nonce)
	return f.aead.Seal(nonce, nonce, plaintext, aad)
}

// Encrypt wraps the key material under the root and the context.
func (f *Root) Encrypt(_ context.Context, req *connect.Request[keyv1alpha1.EncryptRequest]) (*connect.Response[keyv1alpha1.EncryptResponse], error) {
	aad, err := f.call(req.Msg.GetPurpose(), purpose.Encrypt, req.Msg.GetContext())
	if err != nil {
		return nil, err
	}
	f.Encrypts.Add(1)
	return connect.NewResponse(&keyv1alpha1.EncryptResponse{Blob: f.seal(req.Msg.GetPlaintext(), aad), KeyId: "fake-root"}), nil
}

// Decrypt opens a blob made under the same root and context.
func (f *Root) Decrypt(_ context.Context, req *connect.Request[keyv1alpha1.DecryptRequest]) (*connect.Response[keyv1alpha1.DecryptResponse], error) {
	aad, err := f.call(req.Msg.GetPurpose(), purpose.Decrypt, req.Msg.GetContext())
	if err != nil {
		return nil, err
	}
	f.Decrypts.Add(1)
	blob := req.Msg.GetBlob()
	if len(blob) < f.aead.NonceSize() {
		return nil, refusal.New(connect.CodeInvalidArgument, "blob", "blob")
	}
	plain, err := f.aead.Open(nil, blob[:f.aead.NonceSize()], blob[f.aead.NonceSize():], aad)
	if err != nil {
		return nil, refusal.New(connect.CodeInvalidArgument, "blob", "blob")
	}
	return connect.NewResponse(&keyv1alpha1.DecryptResponse{Plaintext: plain, KeyId: "fake-root"}), nil
}

// GenerateDataKeyPairWithoutPlaintext makes an ECDSA pair and answers its public key and its private key (PKCS#8) as a blob.
func (f *Root) GenerateDataKeyPairWithoutPlaintext(_ context.Context, req *connect.Request[keyv1alpha1.GenerateDataKeyPairWithoutPlaintextRequest]) (*connect.Response[keyv1alpha1.GenerateDataKeyPairWithoutPlaintextResponse], error) {
	aad, err := f.call(req.Msg.GetPurpose(), purpose.Encrypt, req.Msg.GetContext())
	if err != nil {
		return nil, err
	}
	var curve elliptic.Curve
	switch req.Msg.GetSpec() {
	case "P-256":
		curve = elliptic.P256()
	case "P-384":
		curve = elliptic.P384()
	default:
		return nil, refusal.New(connect.CodeInvalidArgument, "spec", "spec")
	}
	k, _ := ecdsa.GenerateKey(curve, rand.Reader)
	der, _ := x509.MarshalPKCS8PrivateKey(k)
	spki, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
	f.Generates.Add(1)
	return connect.NewResponse(&keyv1alpha1.GenerateDataKeyPairWithoutPlaintextResponse{SpkiDer: spki, PrivateBlob: f.seal(der, aad), KeyId: "fake-root"}), nil
}

// Tamper flips a bit of a blob: a blob that was changed.
func Tamper(blob []byte) []byte {
	out := bytes.Clone(blob)
	out[len(out)-1] ^= 1
	return out
}
