package awskms

import (
	"bytes"
	"context"
	"errors"
	"strconv"

	"connectrpc.com/connect"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"

	keyv1alpha1 "github.com/truvity/atoom/key/gen/atoom/key/v1alpha1"
	"github.com/truvity/atoom/key/purpose"
)

// The limits of the root layer.
const (
	// maxPlaintext is the most that Encrypt takes, in octets: what KMS Encrypt takes. A root encrypts key material, never a stored
	// value: a value is sealed by a data key, and one Decrypt opens the data key for as long as the host caches it.
	maxPlaintext = 4096
	// maxContextValue is the longest value of the encryption context that the driver passes on, in octets. KMS limits the whole context
	// and answers a mistake with an error that is not the caller's refusal; this limit makes it a refusal, before KMS is asked.
	maxContextValue = 1024
)

// The specs of a data key and of a data key pair, as the port names them.
const (
	specAES256 = "AES-256" // GenerateDataKey: a 32-octet key; KMS AES_256
	specP256   = "P-256"   // GenerateDataKeyPairWithoutPlaintext: KMS ECC_NIST_P256
	specP384   = "P-384"   // GenerateDataKeyPairWithoutPlaintext: KMS ECC_NIST_P384
)

// Encrypt encrypts key material under the root of a purpose: KMS Encrypt with the request's context as the EncryptionContext. The blob is
// KMS's own ciphertext, which names the key, so Decrypt needs nothing but the blob and the context.
func (s *Service) Encrypt(ctx context.Context, req *connect.Request[keyv1alpha1.EncryptRequest]) (*connect.Response[keyv1alpha1.EncryptResponse], error) {
	k, kmsCtx, err := s.rootCall(ctx, "Encrypt", req.Msg.GetPurpose(), purpose.Encrypt, req.Msg.GetContext())
	if err != nil {
		return nil, err
	}
	if n := len(req.Msg.GetPlaintext()); n < 1 || n > maxPlaintext {
		return nil, s.refuse(ctx, "Encrypt", connect.CodeInvalidArgument, reasonPlaintext, "plaintext")
	}
	out, kerr := s.api.Encrypt(ctx, &kms.EncryptInput{KeyId: &k.id, Plaintext: req.Msg.GetPlaintext(), EncryptionContext: kmsCtx})
	if kerr != nil {
		return nil, s.failed(ctx, "Encrypt", kerr)
	}
	return connect.NewResponse(&keyv1alpha1.EncryptResponse{Blob: out.CiphertextBlob, KeyId: k.keyID}), nil
}

// Decrypt opens a blob under the root of a purpose. It names the key (KeyId), so that a blob of another key is refused by KMS, and passes
// the request's context, so that a blob opens only under the context it was made with.
func (s *Service) Decrypt(ctx context.Context, req *connect.Request[keyv1alpha1.DecryptRequest]) (*connect.Response[keyv1alpha1.DecryptResponse], error) {
	k, kmsCtx, err := s.rootCall(ctx, "Decrypt", req.Msg.GetPurpose(), purpose.Decrypt, req.Msg.GetContext())
	if err != nil {
		return nil, err
	}
	if len(req.Msg.GetBlob()) == 0 {
		return nil, s.refuse(ctx, "Decrypt", connect.CodeInvalidArgument, reasonBlob, "blob")
	}
	out, kerr := s.api.Decrypt(ctx, &kms.DecryptInput{KeyId: &k.id, CiphertextBlob: req.Msg.GetBlob(), EncryptionContext: kmsCtx})
	if kerr != nil {
		// A blob that does not open is the caller's: its context is not the one it was made with, it was made by another key, or it was
		// changed. KMS says InvalidCiphertextException for a context or a changed blob and IncorrectKeyException for a KeyId that is not the
		// blob's, and cannot say which of the three the caller got wrong, so the port does not either: invalid_argument and the reason blob,
		// the field at fault being the pair of blob and context. Not permission_denied: that is the socket guard's word (reason caller), and
		// a key policy's refusal (AccessDenied) is the driver's internal/store as for every other call.
		var invalid *types.InvalidCiphertextException
		var wrongKey *types.IncorrectKeyException
		if errors.As(kerr, &invalid) || errors.As(kerr, &wrongKey) {
			s.log().Warn("the blob does not open under the root and the context", "purpose", req.Msg.GetPurpose())
			return nil, s.refuse(ctx, "Decrypt", connect.CodeInvalidArgument, reasonBlob, "blob")
		}
		return nil, s.failed(ctx, "Decrypt", kerr)
	}
	return connect.NewResponse(&keyv1alpha1.DecryptResponse{Plaintext: out.Plaintext, KeyId: k.keyID}), nil
}

// GenerateDataKey asks KMS for a new AES-256 data key under the root: KMS GenerateDataKey, with the request's context. The plaintext is
// the key, and the blob is the same key as Decrypt opens it.
func (s *Service) GenerateDataKey(ctx context.Context, req *connect.Request[keyv1alpha1.GenerateDataKeyRequest]) (*connect.Response[keyv1alpha1.GenerateDataKeyResponse], error) {
	k, kmsCtx, err := s.rootCall(ctx, "GenerateDataKey", req.Msg.GetPurpose(), purpose.Encrypt, req.Msg.GetContext())
	if err != nil {
		return nil, err
	}
	if req.Msg.GetSpec() != specAES256 {
		return nil, s.refuse(ctx, "GenerateDataKey", connect.CodeInvalidArgument, reasonSpec, "spec")
	}
	out, kerr := s.api.GenerateDataKey(ctx, &kms.GenerateDataKeyInput{KeyId: &k.id, KeySpec: types.DataKeySpecAes256, EncryptionContext: kmsCtx})
	if kerr != nil {
		return nil, s.failed(ctx, "GenerateDataKey", kerr)
	}
	return connect.NewResponse(&keyv1alpha1.GenerateDataKeyResponse{Plaintext: out.Plaintext, Blob: out.CiphertextBlob, KeyId: k.keyID}), nil
}

// GenerateDataKeyPairWithoutPlaintext asks KMS for a new key pair under the root: KMS GenerateDataKeyPairWithoutPlaintext, with the
// request's context. The public key is the SubjectPublicKeyInfo, and the private key is a blob that Decrypt opens to PKCS#8 DER.
func (s *Service) GenerateDataKeyPairWithoutPlaintext(ctx context.Context, req *connect.Request[keyv1alpha1.GenerateDataKeyPairWithoutPlaintextRequest]) (*connect.Response[keyv1alpha1.GenerateDataKeyPairWithoutPlaintextResponse], error) {
	k, kmsCtx, err := s.rootCall(ctx, "GenerateDataKeyPairWithoutPlaintext", req.Msg.GetPurpose(), purpose.Encrypt, req.Msg.GetContext())
	if err != nil {
		return nil, err
	}
	var pair types.DataKeyPairSpec
	switch req.Msg.GetSpec() {
	case specP256:
		pair = types.DataKeyPairSpecEccNistP256
	case specP384:
		pair = types.DataKeyPairSpecEccNistP384
	default:
		return nil, s.refuse(ctx, "GenerateDataKeyPairWithoutPlaintext", connect.CodeInvalidArgument, reasonSpec, "spec")
	}
	out, kerr := s.api.GenerateDataKeyPairWithoutPlaintext(ctx, &kms.GenerateDataKeyPairWithoutPlaintextInput{KeyId: &k.id, KeyPairSpec: pair, EncryptionContext: kmsCtx})
	if kerr != nil {
		return nil, s.failed(ctx, "GenerateDataKeyPairWithoutPlaintext", kerr)
	}
	return connect.NewResponse(&keyv1alpha1.GenerateDataKeyPairWithoutPlaintextResponse{
		SpkiDer: bytes.Clone(out.PublicKey), PrivateBlob: out.PrivateKeyCiphertextBlob, KeyId: k.keyID,
	}), nil
}

// rootCall is the start of every call of the root layer, in the order of the other calls of the port: the purpose, the operation the host
// allowed for it, the encryption context, and then the key (found by its alias or identifier and never made). Nothing here asks KMS but
// the lookup of the key, so a request that the driver can refuse costs no Encrypt and no Decrypt.
func (s *Service) rootCall(ctx context.Context, method, name string, op purpose.Operation, c *keyv1alpha1.EncryptionContext) (*key, map[string]string, error) {
	decl, ok := s.purposes.Lookup(name)
	if !ok {
		return nil, nil, s.refuse(ctx, method, connect.CodeInvalidArgument, reasonPurpose, "purpose")
	}
	// The root layer is for a root: a signing or agreement purpose does not encrypt, as a root does not sign (reason algorithm).
	if decl.Algorithm != ROOT {
		return nil, nil, s.refuse(ctx, method, connect.CodeFailedPrecondition, reasonAlgorithm, "purpose")
	}
	// A purpose declared without the operation is not one this host lets do it: the minter declares encrypt, the server decrypt.
	if !decl.Allows(op) {
		return nil, nil, s.refuse(ctx, method, connect.CodeInvalidArgument, reasonPurpose, "purpose")
	}
	kmsCtx, field := encryptionContext(c)
	if field != "" {
		return nil, nil, s.refuse(ctx, method, connect.CodeInvalidArgument, reasonContext, field)
	}
	k, _, err := s.load(ctx, name, ROOT, false)
	if err != nil {
		return nil, nil, s.failed(ctx, method, err)
	}
	return k, kmsCtx, nil
}

// encryptionContext is the KMS EncryptionContext of a context of the port: its five keys, the generation in decimal. It returns the path
// of the field at fault instead when the context is absent or has an empty domain, installation, scope or purpose, or a value over the
// limit. The five fields are the canonical key set, so a context has no key missing and none added by construction.
func encryptionContext(c *keyv1alpha1.EncryptionContext) (map[string]string, string) {
	if c == nil {
		return nil, "context"
	}
	fields := []struct{ name, value string }{
		{"domain", c.GetDomain()}, {"installation", c.GetInstallation()}, {"scope", c.GetScope()}, {"purpose", c.GetPurpose()},
	}
	out := make(map[string]string, 5)
	for _, f := range fields {
		if f.value == "" || len(f.value) > maxContextValue {
			return nil, "context." + f.name
		}
		out[f.name] = f.value
	}
	out["generation"] = strconv.FormatUint(c.GetGeneration(), 10)
	return out, ""
}
