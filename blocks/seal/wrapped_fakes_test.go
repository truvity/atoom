package seal_test

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"connectrpc.com/connect"

	"github.com/truvity/atoom/common/refusal"
	keyv1alpha1 "github.com/truvity/atoom/key/gen/atoom/key/v1alpha1"
	"github.com/truvity/atoom/key/purpose"
)

// root is the stand-in of a root of the key port's root layer: one AES-256-GCM key, with the canonical encryption context as the
// associated data, so that a blob opens only under the context it was made with, as a key service's does. It counts the Decrypt calls
// and keeps the contexts they carried.
type root struct {
	once sync.Once
	aead cipher.AEAD

	decryptN atomic.Int64 // the Decrypt calls that reached the root, whatever their answer
	fail     atomic.Bool  // the root does not answer: unavailable
	delay    atomic.Int64 // nanoseconds a Decrypt waits, so that concurrent callers meet
	keyID    atomic.Pointer[string]
	gate     atomic.Pointer[gate]

	mu       sync.Mutex
	contexts []*keyv1alpha1.EncryptionContext
}

// gate holds the Decrypt calls that reach the root until the test lets them go: entered gets one value for each call that waits.
type gate struct {
	entered chan struct{}
	release chan struct{}
}

// hold makes every Decrypt wait until the returned function is called, and says when one is waiting.
func (r *root) hold() (entered <-chan struct{}, release func()) {
	g := &gate{entered: make(chan struct{}, 64), release: make(chan struct{})}
	r.gate.Store(g)
	var once sync.Once
	return g.entered, func() {
		once.Do(func() {
			r.gate.Store(nil)
			close(g.release)
		})
	}
}

// setKeyID changes the key_id that the root answers with.
func (r *root) setKeyID(id string) { r.keyID.Store(&id) }

func (r *root) currentKeyID() string {
	if id := r.keyID.Load(); id != nil {
		return *id
	}
	return "fake-root"
}

func (r *root) init() {
	r.once.Do(func() {
		k := make([]byte, 32)
		_, _ = rand.Read(k)
		b, _ := aes.NewCipher(k)
		r.aead, _ = cipher.NewGCM(b)
	})
}

// canonical is the one byte string of a context: the five fields in a fixed order, each with its length.
func canonical(c *keyv1alpha1.EncryptionContext) []byte {
	return fmt.Appendf(nil, "domain=%d:%s|installation=%d:%s|scope=%d:%s|purpose=%d:%s|generation=%d",
		len(c.GetDomain()), c.GetDomain(), len(c.GetInstallation()), c.GetInstallation(), len(c.GetScope()), c.GetScope(),
		len(c.GetPurpose()), c.GetPurpose(), c.GetGeneration())
}

func (r *root) encrypt(c *keyv1alpha1.EncryptionContext, plaintext []byte) []byte {
	r.init()
	nonce := make([]byte, r.aead.NonceSize())
	_, _ = rand.Read(nonce)
	return r.aead.Seal(nonce, nonce, plaintext, canonical(c))
}

// mintPair makes a signing pair on the curve of the spec ("P-256" or "P-384"), and returns its public key and its private key as the
// blob that GenerateDataKeyPairWithoutPlaintext would return: PKCS#8 DER under the root and the context.
func (f *fakeKeys) mintPair(c *keyv1alpha1.EncryptionContext, spec string) (blob []byte, pub *ecdsa.PublicKey) {
	curve := elliptic.P256()
	if spec == "P-384" {
		curve = elliptic.P384()
	}
	k, _ := ecdsa.GenerateKey(curve, rand.Reader)
	der, _ := x509.MarshalPKCS8PrivateKey(k)
	return f.root.encrypt(c, der), &k.PublicKey
}

// declaredRoot is the declaration of the root purpose when it is a ROOT purpose that allows the operation.
func (f *fakeKeys) declaredRoot(name string, op purpose.Operation) bool {
	d, ok := f.declared(name)
	return ok && d.Algorithm == purpose.ROOT && d.Allows(op)
}

func validContext(c *keyv1alpha1.EncryptionContext) string {
	switch {
	case c == nil:
		return "context"
	case c.GetDomain() == "":
		return "context.domain"
	case c.GetInstallation() == "":
		return "context.installation"
	case c.GetScope() == "":
		return "context.scope"
	case c.GetPurpose() == "":
		return "context.purpose"
	}
	return ""
}

func (f *fakeKeys) Decrypt(ctx context.Context, req *connect.Request[keyv1alpha1.DecryptRequest]) (*connect.Response[keyv1alpha1.DecryptResponse], error) {
	f.root.decryptN.Add(1)
	if d := f.root.delay.Load(); d > 0 {
		select {
		case <-time.After(time.Duration(d)):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if g := f.root.gate.Load(); g != nil {
		g.entered <- struct{}{}
		select {
		case <-g.release:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if f.root.fail.Load() {
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("down"))
	}
	if !f.declaredRoot(req.Msg.GetPurpose(), purpose.Decrypt) {
		return nil, refusal.New(connect.CodeInvalidArgument, "purpose", "purpose")
	}
	if field := validContext(req.Msg.GetContext()); field != "" {
		return nil, refusal.New(connect.CodeInvalidArgument, "context", field)
	}
	f.root.mu.Lock()
	f.root.contexts = append(f.root.contexts, req.Msg.GetContext())
	f.root.mu.Unlock()
	f.root.init()
	b := req.Msg.GetBlob()
	if len(b) < f.root.aead.NonceSize() {
		return nil, refusal.New(connect.CodeInvalidArgument, "blob", "blob")
	}
	pt, err := f.root.aead.Open(nil, b[:f.root.aead.NonceSize()], b[f.root.aead.NonceSize():], canonical(req.Msg.GetContext()))
	if err != nil {
		return nil, refusal.New(connect.CodeInvalidArgument, "blob", "blob")
	}
	return connect.NewResponse(&keyv1alpha1.DecryptResponse{Plaintext: pt, KeyId: f.root.currentKeyID()}), nil
}

func (f *fakeKeys) decryptContexts() []*keyv1alpha1.EncryptionContext {
	f.root.mu.Lock()
	defer f.root.mu.Unlock()
	return append([]*keyv1alpha1.EncryptionContext(nil), f.root.contexts...)
}
