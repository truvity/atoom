package conformance

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/x509"
	"errors"
	"fmt"

	"connectrpc.com/connect"

	keyv1alpha1 "github.com/truvity/atoom/key/gen/atoom/key/v1alpha1"
)

// The refusals of the root layer (a closed list, with the reasons above).
const (
	reasonContext   = "context"   // the encryption context is absent or has an empty domain, installation, scope or purpose
	reasonPlaintext = "plaintext" // the key material is empty or over 4096 octets
	reasonBlob      = "blob"      // the blob does not open under this root and this context: another context, another root, or a changed blob
	reasonSpec      = "spec"      // the spec of a data key or a data key pair is not the port's
)

// maxKeyMaterial is the most that Encrypt takes, in octets (docs/key-port.md, "The root layer").
const maxKeyMaterial = 4096

// ctxFor is the encryption context of the cases: the five fields of the port.
func ctxFor(scope string, generation uint64) *keyv1alpha1.EncryptionContext {
	return &keyv1alpha1.EncryptionContext{Domain: "conformance", Installation: "kit", Scope: scope, Purpose: "working-key", Generation: generation}
}

func encrypt(ctx context.Context, c Client, name string, ec *keyv1alpha1.EncryptionContext, plaintext []byte) (*keyv1alpha1.EncryptResponse, error) {
	res, err := c.Encrypt(ctx, connect.NewRequest(&keyv1alpha1.EncryptRequest{Purpose: name, Context: ec, Plaintext: plaintext}))
	if err != nil {
		return nil, fmt.Errorf("encrypt %s: %w", name, err)
	}
	return res.Msg, nil
}

func decrypt(ctx context.Context, c Client, name string, ec *keyv1alpha1.EncryptionContext, blob []byte) (*keyv1alpha1.DecryptResponse, error) {
	res, err := c.Decrypt(ctx, connect.NewRequest(&keyv1alpha1.DecryptRequest{Purpose: name, Context: ec, Blob: blob}))
	if err != nil {
		return nil, fmt.Errorf("decrypt %s: %w", name, err)
	}
	return res.Msg, nil
}

// caseRootRoundTrip: what Encrypt makes, Decrypt opens under the same purpose and context, and the key_id names the same key in both. The
// blob is not the plaintext and does not contain it, and two blobs of one plaintext differ (the store's cipher is not deterministic).
func caseRootRoundTrip(ctx context.Context, c Client) error {
	ec := ctxFor("scope-a", 1)
	secret := bytes.Repeat([]byte("atoom key conformance "), 3)
	enc, err := encrypt(ctx, c, PurposeRoot, ec, secret)
	if err != nil {
		return err
	}
	if len(enc.GetBlob()) == 0 || enc.GetKeyId() == "" {
		return errors.New("the answer of Encrypt has no blob or no key_id")
	}
	if bytes.Contains(enc.GetBlob(), secret) {
		return errors.New("the blob holds the plaintext")
	}
	dec, err := decrypt(ctx, c, PurposeRoot, ec, enc.GetBlob())
	if err != nil {
		return err
	}
	if !bytes.Equal(dec.GetPlaintext(), secret) {
		return errors.New("the plaintext of Decrypt is not the plaintext that Encrypt took")
	}
	if dec.GetKeyId() != enc.GetKeyId() {
		return errors.New("the key_id of Decrypt is not the key_id of Encrypt")
	}
	again, err := encrypt(ctx, c, PurposeRoot, ec, secret)
	if err != nil {
		return err
	}
	if bytes.Equal(again.GetBlob(), enc.GetBlob()) {
		return errors.New("two blobs of one plaintext are equal")
	}
	// The generation may be 0, and is a part of the context.
	zero, err := encrypt(ctx, c, PurposeRoot, ctxFor("scope-a", 0), secret)
	if err != nil {
		return fmt.Errorf("a context with generation 0: %w", err)
	}
	if _, err := decrypt(ctx, c, PurposeRoot, ctxFor("scope-a", 0), zero.GetBlob()); err != nil {
		return err
	}
	return nil
}

// caseRootWrongContext: a blob opens only under the context it was made with (each of the five fields, and no field is optional), only
// with the root that made it, and only as it was made. All three are refused alike (invalid_argument, reason blob): the store does not say
// which one the caller got wrong.
func caseRootWrongContext(ctx context.Context, c Client) error {
	ec := ctxFor("scope-a", 1)
	enc, err := encrypt(ctx, c, PurposeRoot, ec, []byte("atoom key conformance"))
	if err != nil {
		return err
	}
	for name, change := range map[string]func(*keyv1alpha1.EncryptionContext){
		"the domain":       func(x *keyv1alpha1.EncryptionContext) { x.Domain += "-x" },
		"the installation": func(x *keyv1alpha1.EncryptionContext) { x.Installation += "-x" },
		"the scope":        func(x *keyv1alpha1.EncryptionContext) { x.Scope += "-x" },
		"the purpose":      func(x *keyv1alpha1.EncryptionContext) { x.Purpose += "-x" },
		"the generation":   func(x *keyv1alpha1.EncryptionContext) { x.Generation++ },
	} {
		other := ctxFor("scope-a", 1)
		change(other)
		_, err := c.Decrypt(ctx, connect.NewRequest(&keyv1alpha1.DecryptRequest{Purpose: PurposeRoot, Context: other, Blob: enc.GetBlob()}))
		if err := wantRefusal(err, connect.CodeInvalidArgument, reasonBlob); err != nil {
			return fmt.Errorf("a blob under another %s: %w", name, err)
		}
	}
	// A blob of another root, under the right context.
	foreign, err := encrypt(ctx, c, PurposeRootOther, ec, []byte("atoom key conformance"))
	if err != nil {
		return err
	}
	_, err = c.Decrypt(ctx, connect.NewRequest(&keyv1alpha1.DecryptRequest{Purpose: PurposeRoot, Context: ec, Blob: foreign.GetBlob()}))
	if err := wantRefusal(err, connect.CodeInvalidArgument, reasonBlob); err != nil {
		return fmt.Errorf("a blob of another root: %w", err)
	}
	// A changed blob: the last octet, and a blob cut short; and no blob.
	for name, blob := range map[string][]byte{
		"a changed blob": flipLast(enc.GetBlob()),
		"a cut blob":     enc.GetBlob()[:len(enc.GetBlob())/2],
		"no blob":        nil,
	} {
		_, err = c.Decrypt(ctx, connect.NewRequest(&keyv1alpha1.DecryptRequest{Purpose: PurposeRoot, Context: ec, Blob: blob}))
		if err := wantRefusal(err, connect.CodeInvalidArgument, reasonBlob); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
	}
	// The right blob still opens: a refusal changed nothing.
	_, err = decrypt(ctx, c, PurposeRoot, ec, enc.GetBlob())
	return err
}

func flipLast(b []byte) []byte {
	out := bytes.Clone(b)
	out[len(out)-1] ^= 0x01
	return out
}

// caseRootPlaintextLimit: Encrypt takes 1 to 4096 octets of key material. A root is for keys, not for stored values: a value is sealed by a
// data key, and a longer plaintext is refused (invalid_argument, reason plaintext), as is none.
func caseRootPlaintextLimit(ctx context.Context, c Client) error {
	ec := ctxFor("scope-a", 1)
	for _, n := range []int{1, maxKeyMaterial} {
		material := bytes.Repeat([]byte{0x5a}, n)
		enc, err := encrypt(ctx, c, PurposeRoot, ec, material)
		if err != nil {
			return fmt.Errorf("%d octets: %w", n, err)
		}
		dec, err := decrypt(ctx, c, PurposeRoot, ec, enc.GetBlob())
		if err != nil {
			return fmt.Errorf("%d octets: %w", n, err)
		}
		if !bytes.Equal(dec.GetPlaintext(), material) {
			return fmt.Errorf("%d octets: Decrypt did not return the plaintext", n)
		}
	}
	for _, n := range []int{0, maxKeyMaterial + 1, 2 * maxKeyMaterial} {
		_, err := c.Encrypt(ctx, connect.NewRequest(&keyv1alpha1.EncryptRequest{Purpose: PurposeRoot, Context: ec, Plaintext: make([]byte, n)}))
		if err := wantRefusal(err, connect.CodeInvalidArgument, reasonPlaintext); err != nil {
			return fmt.Errorf("a plaintext of %d octets: %w", n, err)
		}
	}
	return nil
}

// caseRootDataKey: GenerateDataKey answers a 32-octet AES-256 key and the blob that Decrypt opens to that key under the same purpose and
// context. Two calls make two keys, and another spec is refused (reason spec).
func caseRootDataKey(ctx context.Context, c Client) error {
	ec := ctxFor("scope-b", 2)
	gen := func() (*keyv1alpha1.GenerateDataKeyResponse, error) {
		res, err := c.GenerateDataKey(ctx, connect.NewRequest(&keyv1alpha1.GenerateDataKeyRequest{Purpose: PurposeRoot, Context: ec, Spec: "AES-256"}))
		if err != nil {
			return nil, fmt.Errorf("generate data key: %w", err)
		}
		return res.Msg, nil
	}
	first, err := gen()
	if err != nil {
		return err
	}
	if len(first.GetPlaintext()) != 32 || len(first.GetBlob()) == 0 || first.GetKeyId() == "" {
		return errors.New("the data key is not 32 octets, or has no blob or no key_id")
	}
	dec, err := decrypt(ctx, c, PurposeRoot, ec, first.GetBlob())
	if err != nil {
		return err
	}
	if !bytes.Equal(dec.GetPlaintext(), first.GetPlaintext()) {
		return errors.New("the blob of the data key does not open to the data key")
	}
	if dec.GetKeyId() != first.GetKeyId() {
		return errors.New("the key_id of the data key is not the key_id that opened its blob")
	}
	if _, err := c.Decrypt(ctx, connect.NewRequest(&keyv1alpha1.DecryptRequest{Purpose: PurposeRoot, Context: ctxFor("scope-b", 3), Blob: first.GetBlob()})); connect.CodeOf(err) != connect.CodeInvalidArgument {
		return fmt.Errorf("the blob of a data key opened under another context: %w", err)
	}
	second, err := gen()
	if err != nil {
		return err
	}
	if bytes.Equal(second.GetPlaintext(), first.GetPlaintext()) {
		return errors.New("two data keys are equal")
	}
	_, err = c.GenerateDataKey(ctx, connect.NewRequest(&keyv1alpha1.GenerateDataKeyRequest{Purpose: PurposeRoot, Context: ec, Spec: "AES-128"}))
	return wantRefusal(err, connect.CodeInvalidArgument, reasonSpec)
}

// caseRootKeyPair: GenerateDataKeyPairWithoutPlaintext answers the public key (SubjectPublicKeyInfo, of the curve the spec names) and the
// private key as a blob; Decrypt of the blob, under the same purpose and context, is the private key as PKCS#8 DER, and its public key is
// the one that was answered.
func caseRootKeyPair(ctx context.Context, c Client) error {
	ec := ctxFor("scope-c", 4)
	for spec, curve := range map[string]string{"P-256": "P-256", "P-384": "P-384"} {
		res, err := c.GenerateDataKeyPairWithoutPlaintext(ctx, connect.NewRequest(&keyv1alpha1.GenerateDataKeyPairWithoutPlaintextRequest{Purpose: PurposeRoot, Context: ec, Spec: spec}))
		if err != nil {
			return fmt.Errorf("generate data key pair %s: %w", spec, err)
		}
		pub, err := parseECDSA(res.Msg.GetSpkiDer(), curve)
		if err != nil {
			return fmt.Errorf("%s: %w", spec, err)
		}
		if len(res.Msg.GetPrivateBlob()) == 0 || res.Msg.GetKeyId() == "" {
			return fmt.Errorf("%s: no private blob or no key_id", spec)
		}
		dec, err := decrypt(ctx, c, PurposeRoot, ec, res.Msg.GetPrivateBlob())
		if err != nil {
			return fmt.Errorf("%s: %w", spec, err)
		}
		parsed, err := x509.ParsePKCS8PrivateKey(dec.GetPlaintext())
		if err != nil {
			return fmt.Errorf("%s: the private blob does not open to PKCS#8 DER", spec)
		}
		priv, ok := parsed.(*ecdsa.PrivateKey)
		if !ok || !priv.PublicKey.Equal(pub) {
			return fmt.Errorf("%s: the private key of the blob does not match the public key", spec)
		}
		if _, err := c.Decrypt(ctx, connect.NewRequest(&keyv1alpha1.DecryptRequest{Purpose: PurposeRoot, Context: ctxFor("scope-c", 5), Blob: res.Msg.GetPrivateBlob()})); connect.CodeOf(err) != connect.CodeInvalidArgument {
			return fmt.Errorf("%s: the private blob opened under another context: %w", spec, err)
		}
	}
	_, err := c.GenerateDataKeyPairWithoutPlaintext(ctx, connect.NewRequest(&keyv1alpha1.GenerateDataKeyPairWithoutPlaintextRequest{Purpose: PurposeRoot, Context: ec, Spec: "P-521"}))
	return wantRefusal(err, connect.CodeInvalidArgument, reasonSpec)
}

// caseRootEmptyContext: the context has exactly the five fields, and an empty domain, installation, scope or purpose (or no context) is
// refused by each of the four calls that take one (invalid_argument, reason context). The generation may be 0 (the round trip shows it).
func caseRootEmptyContext(ctx context.Context, c Client) error {
	bad := map[string]*keyv1alpha1.EncryptionContext{
		"no context":            nil,
		"an empty domain":       {Installation: "kit", Scope: "s", Purpose: "p"},
		"an empty installation": {Domain: "d", Scope: "s", Purpose: "p"},
		"an empty scope":        {Domain: "d", Installation: "kit", Purpose: "p"},
		"an empty purpose":      {Domain: "d", Installation: "kit", Scope: "s"},
		"only a generation":     {Generation: 7},
	}
	for name, ec := range bad {
		calls := map[string]func() error{
			"Encrypt": func() error {
				_, err := c.Encrypt(ctx, connect.NewRequest(&keyv1alpha1.EncryptRequest{Purpose: PurposeRoot, Context: ec, Plaintext: []byte("x")}))
				return err
			},
			"Decrypt": func() error {
				_, err := c.Decrypt(ctx, connect.NewRequest(&keyv1alpha1.DecryptRequest{Purpose: PurposeRoot, Context: ec, Blob: []byte("x")}))
				return err
			},
			"GenerateDataKey": func() error {
				_, err := c.GenerateDataKey(ctx, connect.NewRequest(&keyv1alpha1.GenerateDataKeyRequest{Purpose: PurposeRoot, Context: ec, Spec: "AES-256"}))
				return err
			},
			"GenerateDataKeyPairWithoutPlaintext": func() error {
				_, err := c.GenerateDataKeyPairWithoutPlaintext(ctx, connect.NewRequest(&keyv1alpha1.GenerateDataKeyPairWithoutPlaintextRequest{Purpose: PurposeRoot, Context: ec, Spec: "P-256"}))
				return err
			},
		}
		for call, f := range calls {
			if err := wantRefusal(f(), connect.CodeInvalidArgument, reasonContext); err != nil {
				return fmt.Errorf("%s with %s: %w", call, name, err)
			}
		}
	}
	return nil
}

// caseRootOperations: the operations of a root purpose are the host's. A purpose declared with encrypt only (the minter) cannot Decrypt,
// and one declared with decrypt only (the server) cannot Encrypt or make a data key, each refused as the contract refuses an operation the
// host did not allow (invalid_argument, reason purpose). A purpose that is not a root does not encrypt, and a root does not sign (reason
// algorithm), and a name the host did not declare is refused by every call (reason purpose).
func caseRootOperations(ctx context.Context, c Client) error {
	ec := ctxFor("scope-d", 1)
	minted, err := encrypt(ctx, c, PurposeRootMinter, ec, []byte("atoom key conformance"))
	if err != nil {
		return fmt.Errorf("the minter: %w", err)
	}
	if _, err := c.GenerateDataKey(ctx, connect.NewRequest(&keyv1alpha1.GenerateDataKeyRequest{Purpose: PurposeRootMinter, Context: ec, Spec: "AES-256"})); err != nil {
		return fmt.Errorf("the minter makes a data key: %w", err)
	}
	if _, err := c.GenerateDataKeyPairWithoutPlaintext(ctx, connect.NewRequest(&keyv1alpha1.GenerateDataKeyPairWithoutPlaintextRequest{Purpose: PurposeRootMinter, Context: ec, Spec: "P-256"})); err != nil {
		return fmt.Errorf("the minter makes a key pair: %w", err)
	}
	_, err = c.Decrypt(ctx, connect.NewRequest(&keyv1alpha1.DecryptRequest{Purpose: PurposeRootMinter, Context: ec, Blob: minted.GetBlob()}))
	if err := wantRefusal(err, connect.CodeInvalidArgument, reasonPurpose); err != nil {
		return fmt.Errorf("a Decrypt by the minter: %w", err)
	}
	for name, f := range map[string]func() error{
		"Encrypt": func() error {
			_, err := c.Encrypt(ctx, connect.NewRequest(&keyv1alpha1.EncryptRequest{Purpose: PurposeRootServer, Context: ec, Plaintext: []byte("x")}))
			return err
		},
		"GenerateDataKey": func() error {
			_, err := c.GenerateDataKey(ctx, connect.NewRequest(&keyv1alpha1.GenerateDataKeyRequest{Purpose: PurposeRootServer, Context: ec, Spec: "AES-256"}))
			return err
		},
		"GenerateDataKeyPairWithoutPlaintext": func() error {
			_, err := c.GenerateDataKeyPairWithoutPlaintext(ctx, connect.NewRequest(&keyv1alpha1.GenerateDataKeyPairWithoutPlaintextRequest{Purpose: PurposeRootServer, Context: ec, Spec: "P-256"}))
			return err
		},
	} {
		if err := wantRefusal(f(), connect.CodeInvalidArgument, reasonPurpose); err != nil {
			return fmt.Errorf("%s by the server: %w", name, err)
		}
	}
	// A name the host did not declare, and a purpose that is not a root.
	_, err = c.Encrypt(ctx, connect.NewRequest(&keyv1alpha1.EncryptRequest{Purpose: PurposeUndeclared, Context: ec, Plaintext: []byte("x")}))
	if err := wantRefusal(err, connect.CodeInvalidArgument, reasonPurpose); err != nil {
		return fmt.Errorf("an Encrypt of an undeclared purpose: %w", err)
	}
	_, err = c.Decrypt(ctx, connect.NewRequest(&keyv1alpha1.DecryptRequest{Purpose: PurposeUndeclared, Context: ec, Blob: []byte("x")}))
	if err := wantRefusal(err, connect.CodeInvalidArgument, reasonPurpose); err != nil {
		return fmt.Errorf("a Decrypt of an undeclared purpose: %w", err)
	}
	if hasPurpose(ctx, c, PurposeES384) {
		_, err = c.Encrypt(ctx, connect.NewRequest(&keyv1alpha1.EncryptRequest{Purpose: PurposeES384, Context: ec, Plaintext: []byte("x")}))
		if err := wantAlgorithmRefusal(err); err != nil {
			return fmt.Errorf("an Encrypt with a signing purpose: %w", err)
		}
		_, err = c.Decrypt(ctx, connect.NewRequest(&keyv1alpha1.DecryptRequest{Purpose: PurposeES384, Context: ec, Blob: []byte("x")}))
		if err := wantAlgorithmRefusal(err); err != nil {
			return fmt.Errorf("a Decrypt with a signing purpose: %w", err)
		}
	}
	d := make([]byte, 48)
	_, err = c.Sign(ctx, connect.NewRequest(&keyv1alpha1.SignRequest{Purpose: PurposeRoot, Digest: d, Algorithm: ES384}))
	if err := wantAlgorithmRefusal(err); err != nil {
		return fmt.Errorf("a Sign with a root: %w", err)
	}
	_, err = c.Ecdh(ctx, connect.NewRequest(&keyv1alpha1.EcdhRequest{Purpose: PurposeRoot, PeerPublic: make([]byte, 97)}))
	if err := wantAlgorithmRefusal(err); err != nil {
		return fmt.Errorf("an Ecdh with a root: %w", err)
	}
	return nil
}

// hasPurpose says whether the store serves the purpose of the kit's declaration (a store that serves a root and no signing purpose is not
// failed for it: the case then leaves out the refusals that need one).
func hasPurpose(ctx context.Context, c Client, name string) bool {
	res, err := c.Capabilities(ctx, connect.NewRequest(&keyv1alpha1.CapabilitiesRequest{}))
	if err != nil {
		return false
	}
	for _, p := range res.Msg.GetPurposes() {
		if p.GetName() == name {
			return true
		}
	}
	return false
}
