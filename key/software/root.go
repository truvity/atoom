package software

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"fmt"

	"connectrpc.com/connect"

	keyv1alpha1 "github.com/truvity/atoom/key/gen/atoom/key/v1alpha1"
	"github.com/truvity/atoom/key/purpose"
	"github.com/truvity/atoom/key/software/internal/keystore"
)

// The lab root: the root layer of the port (record 0048, driver (b)) over a root key set in a file of the state directory, served when the
// host turns on Options.LabRoot. FOR DEVELOPMENT AND LAB HOSTS ONLY (record 0049): the key set is as copyable as any key file of this
// driver, and nothing seals it to hardware. The blob, its subkey and the file are in internal/keystore (root.go): AES-256-GCM under an
// HKDF-SHA384 subkey of the newest root version and a random salt, with the canonical encryption context in the HKDF info and as the
// associated data, so that a blob opens only under the context it was made with.

// maxPlaintext is the most that Encrypt takes, in octets: the limit of the port (a key service's).
const maxPlaintext = 4096

// The specs of a data key and of a data key pair, as the port names them.
const (
	specAES256 = "AES-256"
	specP256   = "P-256"
	specP384   = "P-384"
)

// AddRootVersion adds a new version to the root key set of a ROOT purpose of the declaration in the state directory, and makes the set,
// with its version 1, when there is none; it returns the new version. It is how a development or lab host makes and rotates its lab root
// (record 0049: never on a host that issues production tokens): the driver never makes a root itself. A running driver serves the set it
// read at its start, so a new version is used for new blobs from the next start, and blobs made under the older versions keep opening.
// The state directory is made when absent and held to the rules of New. The thin main runs it as `software root-version`.
func AddRootVersion(dir string, purposes []purpose.Declaration, name string) (uint32, error) {
	set, err := purpose.New(purposes)
	if err != nil {
		return 0, err
	}
	return keystore.AddRootVersion(dir, set, name, nil)
}

// Encrypt encrypts key material under the lab root of a purpose and the context.
func (s *Service) Encrypt(ctx context.Context, req *connect.Request[keyv1alpha1.EncryptRequest]) (*connect.Response[keyv1alpha1.EncryptResponse], error) {
	if !s.labRoot {
		return s.UnimplementedKeyStoreServiceHandler.Encrypt(ctx, req)
	}
	ec, err := s.rootCall(ctx, "Encrypt", req.Msg.GetPurpose(), purpose.Encrypt, req.Msg.GetContext())
	if err != nil {
		return nil, err
	}
	if n := len(req.Msg.GetPlaintext()); n < 1 || n > maxPlaintext {
		return nil, s.refuse(ctx, "Encrypt", connect.CodeInvalidArgument, reasonPlaintext, "plaintext")
	}
	blob, keyID, err := s.store.RootEncrypt(req.Msg.GetPurpose(), ec, req.Msg.GetPlaintext())
	if err != nil {
		return nil, s.failed(ctx, "Encrypt", err)
	}
	return connect.NewResponse(&keyv1alpha1.EncryptResponse{Blob: blob, KeyId: keyID}), nil
}

// Decrypt opens a blob under the lab root of a purpose and the context it was made with.
func (s *Service) Decrypt(ctx context.Context, req *connect.Request[keyv1alpha1.DecryptRequest]) (*connect.Response[keyv1alpha1.DecryptResponse], error) {
	if !s.labRoot {
		return s.UnimplementedKeyStoreServiceHandler.Decrypt(ctx, req)
	}
	ec, err := s.rootCall(ctx, "Decrypt", req.Msg.GetPurpose(), purpose.Decrypt, req.Msg.GetContext())
	if err != nil {
		return nil, err
	}
	if len(req.Msg.GetBlob()) == 0 {
		return nil, s.refuse(ctx, "Decrypt", connect.CodeInvalidArgument, reasonBlob, "blob")
	}
	plaintext, keyID, err := s.store.RootDecrypt(req.Msg.GetPurpose(), ec, req.Msg.GetBlob())
	if err != nil {
		return nil, s.failed(ctx, "Decrypt", err)
	}
	return connect.NewResponse(&keyv1alpha1.DecryptResponse{Plaintext: plaintext, KeyId: keyID}), nil
}

// GenerateDataKey makes an AES-256 data key in this process and answers it with its blob under the lab root: the default of record 0048
// for a store that has no native call, generate then Encrypt.
func (s *Service) GenerateDataKey(ctx context.Context, req *connect.Request[keyv1alpha1.GenerateDataKeyRequest]) (*connect.Response[keyv1alpha1.GenerateDataKeyResponse], error) {
	if !s.labRoot {
		return s.UnimplementedKeyStoreServiceHandler.GenerateDataKey(ctx, req)
	}
	ec, err := s.rootCall(ctx, "GenerateDataKey", req.Msg.GetPurpose(), purpose.Encrypt, req.Msg.GetContext())
	if err != nil {
		return nil, err
	}
	if req.Msg.GetSpec() != specAES256 {
		return nil, s.refuse(ctx, "GenerateDataKey", connect.CodeInvalidArgument, reasonSpec, "spec")
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, s.failed(ctx, "GenerateDataKey", err)
	}
	blob, keyID, err := s.store.RootEncrypt(req.Msg.GetPurpose(), ec, key)
	if err != nil {
		clear(key)
		return nil, s.failed(ctx, "GenerateDataKey", err)
	}
	return connect.NewResponse(&keyv1alpha1.GenerateDataKeyResponse{Plaintext: key, Blob: blob, KeyId: keyID}), nil
}

// GenerateDataKeyPairWithoutPlaintext makes an ECDSA key pair in this process and answers its public key and its private key, as PKCS#8
// DER, in a blob under the lab root; the private key is never answered in the clear, and its DER is cleared once it is sealed.
func (s *Service) GenerateDataKeyPairWithoutPlaintext(ctx context.Context, req *connect.Request[keyv1alpha1.GenerateDataKeyPairWithoutPlaintextRequest]) (*connect.Response[keyv1alpha1.GenerateDataKeyPairWithoutPlaintextResponse], error) {
	if !s.labRoot {
		return s.UnimplementedKeyStoreServiceHandler.GenerateDataKeyPairWithoutPlaintext(ctx, req)
	}
	const method = "GenerateDataKeyPairWithoutPlaintext"
	ec, err := s.rootCall(ctx, method, req.Msg.GetPurpose(), purpose.Encrypt, req.Msg.GetContext())
	if err != nil {
		return nil, err
	}
	var curve elliptic.Curve
	switch req.Msg.GetSpec() {
	case specP256:
		curve = elliptic.P256()
	case specP384:
		curve = elliptic.P384()
	default:
		return nil, s.refuse(ctx, method, connect.CodeInvalidArgument, reasonSpec, "spec")
	}
	priv, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		return nil, s.failed(ctx, method, fmt.Errorf("generate: %w", err))
	}
	spki, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		return nil, s.failed(ctx, method, fmt.Errorf("public key: %w", err))
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, s.failed(ctx, method, fmt.Errorf("private key: %w", err))
	}
	defer clear(der)
	blob, keyID, err := s.store.RootEncrypt(req.Msg.GetPurpose(), ec, der)
	if err != nil {
		return nil, s.failed(ctx, method, err)
	}
	return connect.NewResponse(&keyv1alpha1.GenerateDataKeyPairWithoutPlaintextResponse{SpkiDer: spki, PrivateBlob: blob, KeyId: keyID}), nil
}

// rootCall is the start of every call of the root layer, in the order of the KMS driver: the purpose, that it is a root, the operation the
// host allowed for it, the encryption context, and then the root key set (found, never made). It returns the canonical context.
func (s *Service) rootCall(ctx context.Context, method, name string, op purpose.Operation, c *keyv1alpha1.EncryptionContext) ([]byte, error) {
	decl, ok := s.purposes.Lookup(name)
	if !ok {
		return nil, s.refuse(ctx, method, connect.CodeInvalidArgument, reasonPurpose, "purpose")
	}
	if decl.Algorithm != purpose.ROOT {
		return nil, s.refuse(ctx, method, connect.CodeFailedPrecondition, reasonAlgorithm, "purpose")
	}
	if !decl.Allows(op) {
		return nil, s.refuse(ctx, method, connect.CodeInvalidArgument, reasonPurpose, "purpose")
	}
	if field := purpose.ValidateContext(c); field != "" {
		return nil, s.refuse(ctx, method, connect.CodeInvalidArgument, reasonContext, field)
	}
	if !s.store.HasRoot(name) {
		return nil, s.refuse(ctx, method, connect.CodeNotFound, reasonAbsent, "purpose")
	}
	return keystore.Context(c.GetDomain(), c.GetInstallation(), c.GetScope(), c.GetPurpose(), c.GetGeneration()), nil
}
