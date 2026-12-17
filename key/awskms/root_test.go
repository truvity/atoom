package awskms_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"

	"github.com/truvity/atoom/common/refusal"
	"github.com/truvity/atoom/key/awskms"
	"github.com/truvity/atoom/key/awskms/internal/kmsfake"
	"github.com/truvity/atoom/key/conformance"
	keyv1alpha1 "github.com/truvity/atoom/key/gen/atoom/key/v1alpha1"
	"github.com/truvity/atoom/key/gen/atoom/key/v1alpha1/keyv1alpha1connect"
	"github.com/truvity/atoom/key/purpose"
	"github.com/truvity/atoom/key/requestid"
)

// rootPurposes is a host's declaration with a root, a minter that may only encrypt and a server that may only decrypt (one purpose of a
// KMS key each), and two signing purposes.
func rootPurposes() []purpose.Declaration {
	return []purpose.Declaration{
		{Name: "root", Algorithm: purpose.ROOT, Operations: []purpose.Operation{purpose.Encrypt, purpose.Decrypt}},
		{Name: "minter", Algorithm: purpose.ROOT, Operations: []purpose.Operation{purpose.Encrypt}},
		{Name: "server", Algorithm: purpose.ROOT, Operations: []purpose.Operation{purpose.Decrypt}},
		{Name: "sign-a", Algorithm: purpose.ES256, Operations: []purpose.Operation{purpose.Sign}},
		{Name: "sign-b", Algorithm: purpose.ES384, Operations: []purpose.Operation{purpose.Sign}},
	}
}

// addRoots makes the keys of a deployment for the purposes of a declaration, as its code would: a driver makes none of a root.
func addRoots(t *testing.T, f *kmsfake.Fake, decls []purpose.Declaration) {
	t.Helper()
	for _, d := range decls {
		spec, usage := "ECC_NIST_P256", "SIGN_VERIFY"
		switch d.Algorithm {
		case purpose.ROOT:
			spec, usage = "SYMMETRIC_DEFAULT", "ENCRYPT_DECRYPT"
		case purpose.ES384:
			spec = "ECC_NIST_P384"
		}
		if _, err := f.AddKey("alias/atoom/"+d.Name, spec, usage); err != nil {
			t.Fatal(err)
		}
	}
}

func testContext() *keyv1alpha1.EncryptionContext {
	return &keyv1alpha1.EncryptionContext{Domain: "d", Installation: "i", Scope: "s", Purpose: "p", Generation: 7}
}

func encryptOK(t *testing.T, c keyv1alpha1connect.KeyStoreServiceClient, name string, plaintext []byte) *keyv1alpha1.EncryptResponse {
	t.Helper()
	res, err := c.Encrypt(context.Background(), connect.NewRequest(&keyv1alpha1.EncryptRequest{Purpose: name, Context: testContext(), Plaintext: plaintext}))
	if err != nil {
		t.Fatalf("Encrypt(%s): %v", name, err)
	}
	return res.Msg
}

// The kit passes with its root cases against the driver over the fake, which holds the keys of the root purposes as a deployment makes
// them (the driver makes none of a root), and the kit with no root purpose declared skips them.
func TestConformanceOfTheRootLayer(t *testing.T) {
	f := kmsfake.New()
	addRoots(t, f, conformance.RootDeclaration())
	c, _ := start(t, f, awskms.Options{CreateKeys: true, Purposes: append(conformance.Declaration(), conformance.RootDeclaration()...)})
	var out bytes.Buffer
	err := conformance.Run(context.Background(), c, &out)
	t.Log("\n" + out.String())
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range []string{
		"ok   a root encrypts and decrypts under a context", "ok   a root takes key material of 1 to 4096 octets",
		"ok   a root refuses a context with an empty field", "ok   a root refuses an operation the host did not allow, and a purpose that is not a root",
		"22 cases, 21 ok, 0 failed, 1 skipped",
	} {
		if !strings.Contains(out.String(), line) {
			t.Errorf("no %q in the report", line)
		}
	}
	// Declared without a root, the kit's root cases are skipped, and the run passes as before.
	plain, _ := start(t, kmsfake.New(), awskms.Options{CreateKeys: true, Purposes: conformance.Declaration()})
	out.Reset()
	if err := conformance.Run(context.Background(), plain, &out); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	if !strings.Contains(out.String(), "22 cases, 14 ok, 0 failed, 8 skipped") || !strings.Contains(out.String(), "skip a root encrypts and decrypts under a context: the store serves no ROOT purpose") {
		t.Fatalf("the root cases were not skipped:\n%s", out.String())
	}
}

// A root is the deployment's: the driver never makes it, whatever CreateKeys says. An absent root is the refusal of any absent key, and
// nothing was made; a root that is there is found, and has no public key.
func TestTheDriverNeverMakesARoot(t *testing.T) {
	f := kmsfake.New()
	c, _ := start(t, f, awskms.Options{CreateKeys: true, Purposes: rootPurposes()})
	ctx := context.Background()
	_, err := c.Ensure(ctx, connect.NewRequest(&keyv1alpha1.EnsureRequest{Purpose: "root", Algorithm: "ROOT"}))
	want(t, err, connect.CodeNotFound, "absent")
	_, err = c.Encrypt(ctx, connect.NewRequest(&keyv1alpha1.EncryptRequest{Purpose: "root", Context: testContext(), Plaintext: []byte("k")}))
	want(t, err, connect.CodeNotFound, "absent")
	_, err = c.Decrypt(ctx, connect.NewRequest(&keyv1alpha1.DecryptRequest{Purpose: "root", Context: testContext(), Blob: []byte("b")}))
	want(t, err, connect.CodeNotFound, "absent")
	if f.Calls("CreateKey") != 0 || f.Calls("CreateAlias") != 0 || len(f.Keys()) != 0 {
		t.Fatal("the driver made a root")
	}
	// The same for a root that the host names by key ID and that is not there.
	c2, _ := start(t, f, awskms.Options{CreateKeys: true, Purposes: rootPurposes(), KeyIDs: map[string]string{"root": "alias/elsewhere/root"}})
	_, err = c2.Encrypt(ctx, connect.NewRequest(&keyv1alpha1.EncryptRequest{Purpose: "root", Context: testContext(), Plaintext: []byte("k")}))
	want(t, err, connect.CodeNotFound, "absent")
	// A root that the deployment made is found by Ensure, which says it made nothing and has no public key to give.
	addRoots(t, f, rootPurposes()[:1])
	res, err := c.Ensure(ctx, connect.NewRequest(&keyv1alpha1.EnsureRequest{Purpose: "root", Algorithm: "ROOT"}))
	if err != nil || res.Msg.GetCreated() || len(res.Msg.GetSpkiDer()) != 0 || f.Calls("GetPublicKey") != 0 {
		t.Fatalf("Ensure of a root that is there: %v %v (GetPublicKey %d)", res, err, f.Calls("GetPublicKey"))
	}
	_, err = c.PublicKey(ctx, connect.NewRequest(&keyv1alpha1.PublicKeyRequest{Purpose: "root"}))
	want(t, err, connect.CodeFailedPrecondition, "algorithm")
	// Ensure with the algorithm of another purpose is refused as ever.
	_, err = c.Ensure(ctx, connect.NewRequest(&keyv1alpha1.EnsureRequest{Purpose: "root", Algorithm: "ES256"}))
	want(t, err, connect.CodeFailedPrecondition, "algorithm")
}

// A KMS key of another spec or usage under a root's alias is refused, and so is a symmetric key under a signing purpose's: nothing is
// used and nothing is replaced.
func TestTheShapeOfTheRootKeyIsHeld(t *testing.T) {
	f := kmsfake.New()
	if _, err := f.AddKey("alias/atoom/root", "ECC_NIST_P256", "SIGN_VERIFY"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.AddKey("alias/atoom/sign-a", "SYMMETRIC_DEFAULT", "ENCRYPT_DECRYPT"); err != nil {
		t.Fatal(err)
	}
	c, _ := start(t, f, awskms.Options{CreateKeys: true, Purposes: rootPurposes()})
	ctx := context.Background()
	_, err := c.Encrypt(ctx, connect.NewRequest(&keyv1alpha1.EncryptRequest{Purpose: "root", Context: testContext(), Plaintext: []byte("k")}))
	want(t, err, connect.CodeFailedPrecondition, "algorithm")
	_, err = c.Ensure(ctx, connect.NewRequest(&keyv1alpha1.EnsureRequest{Purpose: "sign-a", Algorithm: "ES256"}))
	want(t, err, connect.CodeFailedPrecondition, "algorithm")
	if f.Calls("Encrypt") != 0 || f.Calls("CreateKey") != 0 {
		t.Fatal("a key of the wrong shape was used or replaced")
	}
}

// The encryption context goes to KMS as the map of five keys, the generation in decimal, and nothing else: a blob that the driver made
// opens with that map through the KMS client directly, and with no other. The key_id is the ARN, and Capabilities lists the root.
func TestTheContextIsTheKMSEncryptionContext(t *testing.T) {
	f := kmsfake.New()
	addRoots(t, f, rootPurposes())
	client := kmsClient(t, f)
	c, _ := start(t, f, awskms.Options{KMS: client, Purposes: rootPurposes()})
	enc := encryptOK(t, c, "root", []byte("key material"))
	arn := f.KeyByAlias("alias/atoom/root").ARN()
	if enc.GetKeyId() != arn {
		t.Fatalf("key_id %q, want the ARN %q", enc.GetKeyId(), arn)
	}
	exact := map[string]string{"domain": "d", "installation": "i", "scope": "s", "purpose": "p", "generation": "7"}
	open := func(m map[string]string) error {
		_, err := client.Decrypt(context.Background(), &kms.DecryptInput{KeyId: aws.String(arn), CiphertextBlob: enc.GetBlob(), EncryptionContext: m})
		return err
	}
	if err := open(exact); err != nil {
		t.Fatalf("the blob does not open with the five-key map: %v", err)
	}
	for name, m := range map[string]map[string]string{
		"a missing key": {"domain": "d", "installation": "i", "scope": "s", "purpose": "p"},
		"a key added":   {"domain": "d", "installation": "i", "scope": "s", "purpose": "p", "generation": "7", "extra": "x"},
		"hex":           {"domain": "d", "installation": "i", "scope": "s", "purpose": "p", "generation": "0x7"},
		"no context":    nil,
	} {
		if open(m) == nil {
			t.Errorf("the blob opens with %s", name)
		}
	}
	caps, err := c.Capabilities(context.Background(), connect.NewRequest(&keyv1alpha1.CapabilitiesRequest{}))
	if err != nil || !contains(caps.Msg.GetAlgorithms(), "ROOT") {
		t.Fatalf("capabilities %v %v: no ROOT", caps, err)
	}
	var seen bool
	for _, p := range caps.Msg.GetPurposes() {
		seen = seen || (p.GetName() == "minter" && p.GetAlgorithm() == "ROOT" && len(p.GetOperations()) == 1 && p.GetOperations()[0] == "encrypt")
	}
	if !seen {
		t.Fatalf("the minter is not a ROOT purpose with encrypt in %v", caps.Msg.GetPurposes())
	}
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// The fake binds the context for real, as KMS does: another context, a changed or foreign blob are InvalidCiphertextException, and a KeyId
// that is another key than the blob's is IncorrectKeyException. The blob of a key opens under every version of the key after a rotation.
func TestTheFakeBindsTheContextAndKeepsOldVersions(t *testing.T) {
	f := kmsfake.New()
	a, _ := f.AddKey("alias/a", "SYMMETRIC_DEFAULT", "ENCRYPT_DECRYPT")
	b, _ := f.AddKey("alias/b", "SYMMETRIC_DEFAULT", "ENCRYPT_DECRYPT")
	client := kmsClient(t, f)
	ctx := context.Background()
	ec := map[string]string{"k": "v", "a": "b"}
	enc, err := client.Encrypt(ctx, &kms.EncryptInput{KeyId: aws.String(a.ID), Plaintext: []byte("secret"), EncryptionContext: ec})
	if err != nil {
		t.Fatal(err)
	}
	dec := func(key string, blob []byte, m map[string]string) error {
		in := &kms.DecryptInput{CiphertextBlob: blob, EncryptionContext: m}
		if key != "" {
			in.KeyId = aws.String(key)
		}
		_, err := client.Decrypt(ctx, in)
		return err
	}
	code := func(err error) string {
		if err == nil {
			return ""
		}
		return err.Error()
	}
	if err := dec("", enc.CiphertextBlob, ec); err != nil {
		t.Fatalf("a blob opens without a KeyId: %v", err)
	}
	if err := dec(a.ARN(), enc.CiphertextBlob, map[string]string{"a": "b", "k": "v"}); err != nil {
		t.Fatalf("the order of the map is not a part of the context: %v", err)
	}
	for name, err := range map[string]error{
		"another context":    dec(a.ID, enc.CiphertextBlob, map[string]string{"k": "v"}),
		"another value":      dec(a.ID, enc.CiphertextBlob, map[string]string{"k": "v", "a": "c"}),
		"a changed blob":     dec(a.ID, append(append([]byte{}, enc.CiphertextBlob[:len(enc.CiphertextBlob)-1]...), enc.CiphertextBlob[len(enc.CiphertextBlob)-1]^1), ec),
		"a cut blob":         dec(a.ID, enc.CiphertextBlob[:20], ec),
		"a blob of no key":   dec("", []byte("not a blob"), ec),
		"a rewritten key ID": dec("", bytes.Replace(enc.CiphertextBlob, []byte(a.ID), []byte(b.ID), 1), ec),
	} {
		if !strings.Contains(code(err), "InvalidCiphertextException") {
			t.Errorf("%s: %q, want InvalidCiphertextException", name, code(err))
		}
	}
	if err := dec(b.ID, enc.CiphertextBlob, ec); !strings.Contains(code(err), "IncorrectKeyException") {
		t.Errorf("a KeyId of another key: %q, want IncorrectKeyException", code(err))
	}
	// A rotation adds a version: the old blob opens, and the next blob is made under the new version and opens as well.
	if n, err := f.Rotate(a.ID); err != nil || n != 2 {
		t.Fatalf("Rotate: %d %v", n, err)
	}
	if err := dec(a.ID, enc.CiphertextBlob, ec); err != nil {
		t.Fatalf("a blob made before the rotation: %v", err)
	}
	after, err := client.Encrypt(ctx, &kms.EncryptInput{KeyId: aws.String(a.ID), Plaintext: []byte("secret"), EncryptionContext: ec})
	if err != nil {
		t.Fatal(err)
	}
	// The fake's blob: "KF1", the key ID (36 octets) and the version of the key (4 octets, big endian).
	if v := binary.BigEndian.Uint32(after.CiphertextBlob[39:43]); v != 1 || binary.BigEndian.Uint32(enc.CiphertextBlob[39:43]) != 0 {
		t.Fatalf("the blobs are not made under the versions 0 and 1")
	}
	if err := dec(a.ID, after.CiphertextBlob, ec); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Rotate("no-such-key"); err == nil {
		t.Error("Rotate of a key that is not there")
	}
	// A symmetric key has no public key, and an asymmetric one does not encrypt.
	if _, err := client.GetPublicKey(ctx, &kms.GetPublicKeyInput{KeyId: aws.String(a.ID)}); err == nil || !strings.Contains(err.Error(), "UnsupportedOperationException") {
		t.Errorf("GetPublicKey of a symmetric key: %v", err)
	}
	sig, _ := f.AddKey("alias/sig", "ECC_NIST_P256", "SIGN_VERIFY")
	if _, err := client.Encrypt(ctx, &kms.EncryptInput{KeyId: aws.String(sig.ID), Plaintext: []byte("x")}); err == nil || !strings.Contains(err.Error(), "InvalidKeyUsageException") {
		t.Errorf("Encrypt with a signing key: %v", err)
	}
}

// A new blob after a rotation of the root opens through the driver, and so does one made before it.
func TestABlobMadeBeforeARotationOfTheRootStillOpens(t *testing.T) {
	f := kmsfake.New()
	addRoots(t, f, rootPurposes())
	c, _ := start(t, f, awskms.Options{Purposes: rootPurposes()})
	before := encryptOK(t, c, "root", []byte("before"))
	if n, err := f.Rotate(f.KeyByAlias("alias/atoom/root").ID); err != nil || n != 2 {
		t.Fatalf("Rotate: %d %v", n, err)
	}
	after := encryptOK(t, c, "root", []byte("after"))
	for blob, plain := range map[*keyv1alpha1.EncryptResponse]string{before: "before", after: "after"} {
		res, err := c.Decrypt(context.Background(), connect.NewRequest(&keyv1alpha1.DecryptRequest{Purpose: "root", Context: testContext(), Blob: blob.GetBlob()}))
		if err != nil || string(res.Msg.GetPlaintext()) != plain {
			t.Fatalf("Decrypt of %q: %v %v", plain, res, err)
		}
	}
}

// The split of the minter and the server is the host's declaration: the minter's purpose encrypts and makes data keys and does not
// decrypt, the server's decrypts and does not encrypt, and KMS is not asked for what the driver refuses.
func TestTheMinterAndTheServerAreSplitByTheDeclaration(t *testing.T) {
	f := kmsfake.New()
	addRoots(t, f, rootPurposes())
	c, _ := start(t, f, awskms.Options{Purposes: rootPurposes()})
	ctx := context.Background()
	enc := encryptOK(t, c, "minter", []byte("k"))
	if _, err := c.GenerateDataKey(ctx, connect.NewRequest(&keyv1alpha1.GenerateDataKeyRequest{Purpose: "minter", Context: testContext(), Spec: "AES-256"})); err != nil {
		t.Fatal(err)
	}
	if _, err := c.GenerateDataKeyPairWithoutPlaintext(ctx, connect.NewRequest(&keyv1alpha1.GenerateDataKeyPairWithoutPlaintextRequest{Purpose: "minter", Context: testContext(), Spec: "P-384"})); err != nil {
		t.Fatal(err)
	}
	_, err := c.Decrypt(ctx, connect.NewRequest(&keyv1alpha1.DecryptRequest{Purpose: "minter", Context: testContext(), Blob: enc.GetBlob()}))
	want(t, err, connect.CodeInvalidArgument, "purpose")
	_, err = c.Encrypt(ctx, connect.NewRequest(&keyv1alpha1.EncryptRequest{Purpose: "server", Context: testContext(), Plaintext: []byte("k")}))
	want(t, err, connect.CodeInvalidArgument, "purpose")
	_, err = c.GenerateDataKey(ctx, connect.NewRequest(&keyv1alpha1.GenerateDataKeyRequest{Purpose: "server", Context: testContext(), Spec: "AES-256"}))
	want(t, err, connect.CodeInvalidArgument, "purpose")
	_, err = c.GenerateDataKeyPairWithoutPlaintext(ctx, connect.NewRequest(&keyv1alpha1.GenerateDataKeyPairWithoutPlaintextRequest{Purpose: "server", Context: testContext(), Spec: "P-256"}))
	want(t, err, connect.CodeInvalidArgument, "purpose")
	if f.Calls("Decrypt") != 0 || f.Calls("Encrypt") != 1 || f.Calls("GenerateDataKey") != 1 || f.Calls("GenerateDataKeyPairWithoutPlaintext") != 1 {
		t.Fatalf("KMS calls: Decrypt %d, Encrypt %d, GenerateDataKey %d, pair %d", f.Calls("Decrypt"), f.Calls("Encrypt"), f.Calls("GenerateDataKey"), f.Calls("GenerateDataKeyPairWithoutPlaintext"))
	}
	// A signing purpose does not encrypt, and a root does not sign or agree.
	_, err = c.Encrypt(ctx, connect.NewRequest(&keyv1alpha1.EncryptRequest{Purpose: "sign-a", Context: testContext(), Plaintext: []byte("k")}))
	want(t, err, connect.CodeFailedPrecondition, "algorithm")
	_, err = c.Sign(ctx, connect.NewRequest(&keyv1alpha1.SignRequest{Purpose: "root", Digest: digest384(), Algorithm: "ES384"}))
	want(t, err, connect.CodeFailedPrecondition, "algorithm")
	_, err = c.Encrypt(ctx, connect.NewRequest(&keyv1alpha1.EncryptRequest{Purpose: "nope", Context: testContext(), Plaintext: []byte("k")}))
	want(t, err, connect.CodeInvalidArgument, "purpose")
}

// What the driver can refuse it refuses before it asks KMS: an empty or absent context, a value over the limit, a plaintext of no octet
// or of more than 4096, an empty blob and a spec that is not the port's.
func TestTheRootCallsAreRefusedBeforeKMS(t *testing.T) {
	f := kmsfake.New()
	addRoots(t, f, rootPurposes())
	c, _ := start(t, f, awskms.Options{Purposes: rootPurposes()})
	ctx := context.Background()
	long := strings.Repeat("x", 1025)
	for name, ec := range map[string]*keyv1alpha1.EncryptionContext{
		"no context":   nil,
		"no domain":    {Installation: "i", Scope: "s", Purpose: "p"},
		"no scope":     {Domain: "d", Installation: "i", Purpose: "p"},
		"a long value": {Domain: "d", Installation: "i", Scope: long, Purpose: "p"},
	} {
		_, err := c.Encrypt(ctx, connect.NewRequest(&keyv1alpha1.EncryptRequest{Purpose: "root", Context: ec, Plaintext: []byte("k")}))
		want(t, err, connect.CodeInvalidArgument, "context")
		if name == "no scope" {
			if path := fieldOf(err); path != "context.scope" {
				t.Errorf("the field at fault is %q, want context.scope", path)
			}
		}
	}
	_, err := c.Encrypt(ctx, connect.NewRequest(&keyv1alpha1.EncryptRequest{Purpose: "root", Context: testContext(), Plaintext: make([]byte, 4097)}))
	want(t, err, connect.CodeInvalidArgument, "plaintext")
	_, err = c.Encrypt(ctx, connect.NewRequest(&keyv1alpha1.EncryptRequest{Purpose: "root", Context: testContext()}))
	want(t, err, connect.CodeInvalidArgument, "plaintext")
	_, err = c.Decrypt(ctx, connect.NewRequest(&keyv1alpha1.DecryptRequest{Purpose: "root", Context: testContext()}))
	want(t, err, connect.CodeInvalidArgument, "blob")
	_, err = c.GenerateDataKey(ctx, connect.NewRequest(&keyv1alpha1.GenerateDataKeyRequest{Purpose: "root", Context: testContext(), Spec: "AES-128"}))
	want(t, err, connect.CodeInvalidArgument, "spec")
	_, err = c.GenerateDataKeyPairWithoutPlaintext(ctx, connect.NewRequest(&keyv1alpha1.GenerateDataKeyPairWithoutPlaintextRequest{Purpose: "root", Context: testContext(), Spec: "RSA-2048"}))
	want(t, err, connect.CodeInvalidArgument, "spec")
	for _, op := range []string{"Encrypt", "Decrypt", "GenerateDataKey", "GenerateDataKeyPairWithoutPlaintext"} {
		if f.Calls(op) != 0 {
			t.Errorf("KMS was asked for %s on a request that the driver could refuse", op)
		}
	}
	// 4096 octets are taken: the limit is KMS's own.
	encryptOK(t, c, "root", make([]byte, 4096))
}

func fieldOf(err error) string {
	path, _ := refusal.FieldPath(err)
	return path
}

func digest256() []byte {
	d := sha256.Sum256([]byte("atoom awskms"))
	return d[:]
}

// What KMS says about a blob that does not open is the caller's refusal (invalid_argument, blob), whichever of the two answers it gives; an
// access denial is permission_denied with the reason denied, on every call, and the text of KMS is not the caller's. Each refusal that
// followed a call to KMS carries the request id of KMS's answer.
func TestAnUnopenableBlobIsTheCallersAndADenialIsNot(t *testing.T) {
	f := kmsfake.New()
	addRoots(t, f, rootPurposes())
	c, _ := start(t, f, awskms.Options{Purposes: rootPurposes()})
	enc := encryptOK(t, c, "root", []byte("k"))
	req := func() error {
		_, err := c.Decrypt(context.Background(), connect.NewRequest(&keyv1alpha1.DecryptRequest{Purpose: "root", Context: testContext(), Blob: enc.GetBlob()}))
		return err
	}
	wantID := func(err error) {
		t.Helper()
		if id, ok := requestid.Of(err); !ok || id != f.LastRequestID() {
			t.Errorf("the request id of the refusal is %q, %v; KMS answered %q", id, ok, f.LastRequestID())
		}
	}
	for _, code := range []string{"InvalidCiphertextException", "IncorrectKeyException"} {
		f.Fail("Decrypt", code)
		err := req()
		want(t, err, connect.CodeInvalidArgument, "blob")
		wantID(err)
		if strings.Contains(err.Error(), code) {
			t.Errorf("the refusal carries what KMS said: %v", err)
		}
	}
	for _, tc := range []struct {
		kmsCode string
		want    connect.Code
		reason  string
	}{
		{"AccessDeniedException", connect.CodePermissionDenied, "denied"},
		{"ThrottlingException", connect.CodeUnavailable, "store"},
		{"DisabledException", connect.CodeFailedPrecondition, "store"},
	} {
		f.Fail("Decrypt", tc.kmsCode)
		err := req()
		want(t, err, tc.want, tc.reason)
		wantID(err)
		if strings.Contains(err.Error(), tc.kmsCode) {
			t.Errorf("the refusal carries what KMS said: %v", err)
		}
	}
	f.Fail("Decrypt", "")
	ctx := context.Background()
	for name, call := range map[string]func() error{
		"Encrypt": func() error {
			_, err := c.Encrypt(ctx, connect.NewRequest(&keyv1alpha1.EncryptRequest{Purpose: "root", Context: testContext(), Plaintext: []byte("k")}))
			return err
		},
		"GenerateDataKey": func() error {
			_, err := c.GenerateDataKey(ctx, connect.NewRequest(&keyv1alpha1.GenerateDataKeyRequest{Purpose: "root", Context: testContext(), Spec: "AES-256"}))
			return err
		},
		"GenerateDataKeyPairWithoutPlaintext": func() error {
			_, err := c.GenerateDataKeyPairWithoutPlaintext(ctx, connect.NewRequest(&keyv1alpha1.GenerateDataKeyPairWithoutPlaintextRequest{Purpose: "root", Context: testContext(), Spec: "P-256"}))
			return err
		},
	} {
		f.Fail(name, "AccessDeniedException")
		err := call()
		want(t, err, connect.CodePermissionDenied, "denied")
		wantID(err)
		f.Fail(name, "")
	}
	// A denial of the lookup of the key (DescribeKey) is the same refusal, with the request id of that call.
	f2 := kmsfake.New()
	addRoots(t, f2, rootPurposes())
	c2, _ := start(t, f2, awskms.Options{Purposes: rootPurposes()})
	f2.Fail("DescribeKey", "AccessDeniedException")
	_, err := c2.Decrypt(ctx, connect.NewRequest(&keyv1alpha1.DecryptRequest{Purpose: "root", Context: testContext(), Blob: enc.GetBlob()}))
	want(t, err, connect.CodePermissionDenied, "denied")
	if id, ok := requestid.Of(err); !ok || id != f2.LastRequestID() {
		t.Errorf("the request id of a denied lookup is %q, %v; KMS answered %q", id, ok, f2.LastRequestID())
	}
}

// Each answer of the root layer names the KMS call that made it, by the request id of KMS's answer; a refusal that the driver makes before
// it calls KMS names none.
func TestTheRootAnswersCarryTheRequestIDOfKMS(t *testing.T) {
	f := kmsfake.New()
	addRoots(t, f, rootPurposes())
	c, _ := start(t, f, awskms.Options{Purposes: rootPurposes()})
	ctx := context.Background()
	enc := encryptOK(t, c, "root", []byte("k"))
	if enc.GetStoreRequestId() == "" || enc.GetStoreRequestId() != f.LastRequestID() {
		t.Errorf("Encrypt: store_request_id %q, KMS answered %q", enc.GetStoreRequestId(), f.LastRequestID())
	}
	dec, err := c.Decrypt(ctx, connect.NewRequest(&keyv1alpha1.DecryptRequest{Purpose: "root", Context: testContext(), Blob: enc.GetBlob()}))
	if err != nil {
		t.Fatal(err)
	}
	if dec.Msg.GetStoreRequestId() == "" || dec.Msg.GetStoreRequestId() != f.LastRequestID() || dec.Msg.GetStoreRequestId() == enc.GetStoreRequestId() {
		t.Errorf("Decrypt: store_request_id %q, KMS answered %q", dec.Msg.GetStoreRequestId(), f.LastRequestID())
	}
	dk, err := c.GenerateDataKey(ctx, connect.NewRequest(&keyv1alpha1.GenerateDataKeyRequest{Purpose: "root", Context: testContext(), Spec: "AES-256"}))
	if err != nil {
		t.Fatal(err)
	}
	if dk.Msg.GetStoreRequestId() != f.LastRequestID() {
		t.Errorf("GenerateDataKey: store_request_id %q, KMS answered %q", dk.Msg.GetStoreRequestId(), f.LastRequestID())
	}
	pair, err := c.GenerateDataKeyPairWithoutPlaintext(ctx, connect.NewRequest(&keyv1alpha1.GenerateDataKeyPairWithoutPlaintextRequest{Purpose: "root", Context: testContext(), Spec: "P-384"}))
	if err != nil {
		t.Fatal(err)
	}
	if pair.Msg.GetStoreRequestId() != f.LastRequestID() {
		t.Errorf("GenerateDataKeyPairWithoutPlaintext: store_request_id %q, KMS answered %q", pair.Msg.GetStoreRequestId(), f.LastRequestID())
	}
	// Refused before KMS: no request id.
	_, err = c.Encrypt(ctx, connect.NewRequest(&keyv1alpha1.EncryptRequest{Purpose: "root", Plaintext: []byte("k")}))
	want(t, err, connect.CodeInvalidArgument, "context")
	if id, ok := requestid.Of(err); ok {
		t.Errorf("a refusal made before KMS carries the request id %q", id)
	}
}

// The data key and the key pair are the KMS ones: the blob of the key opens to it, and the pair's private blob opens to PKCS#8 for its
// public key (the kit checks the same; this one names the formats).
func TestTheDataKeyAndTheKeyPair(t *testing.T) {
	f := kmsfake.New()
	addRoots(t, f, rootPurposes())
	c, _ := start(t, f, awskms.Options{Purposes: rootPurposes()})
	ctx := context.Background()
	dk, err := c.GenerateDataKey(ctx, connect.NewRequest(&keyv1alpha1.GenerateDataKeyRequest{Purpose: "root", Context: testContext(), Spec: "AES-256"}))
	if err != nil || len(dk.Msg.GetPlaintext()) != 32 {
		t.Fatalf("GenerateDataKey: %v %v", dk, err)
	}
	pair, err := c.GenerateDataKeyPairWithoutPlaintext(ctx, connect.NewRequest(&keyv1alpha1.GenerateDataKeyPairWithoutPlaintextRequest{Purpose: "root", Context: testContext(), Spec: "P-384"}))
	if err != nil {
		t.Fatal(err)
	}
	pub, err := x509.ParsePKIXPublicKey(pair.Msg.GetSpkiDer())
	if err != nil || pub.(*ecdsa.PublicKey).Curve.Params().Name != "P-384" {
		t.Fatalf("the public key: %v %v", pub, err)
	}
	opened, err := c.Decrypt(ctx, connect.NewRequest(&keyv1alpha1.DecryptRequest{Purpose: "root", Context: testContext(), Blob: pair.Msg.GetPrivateBlob()}))
	if err != nil {
		t.Fatal(err)
	}
	priv, err := x509.ParsePKCS8PrivateKey(opened.Msg.GetPlaintext())
	if err != nil || !priv.(*ecdsa.PrivateKey).PublicKey.Equal(pub) {
		t.Fatalf("the private blob does not open to the PKCS#8 of the public key: %v", err)
	}
	if dk.Msg.GetKeyId() != f.KeyByAlias("alias/atoom/root").ARN() || pair.Msg.GetKeyId() != dk.Msg.GetKeyId() {
		t.Fatal("the key_id of a data key is not the ARN of the root")
	}
}

// The lock of the driver is held for a lookup of its memory and never across a call to KMS: a call of one purpose that waits for KMS
// (the lookup of its key, the read of its public key, a Decrypt) does not stop a Sign, a PublicKey or a Decrypt of another purpose whose
// key is already read, and does not stop the read of a third.
func TestASlowCallToKMSDoesNotBlockAnotherPurpose(t *testing.T) {
	for _, tc := range []struct {
		name, op string
		block    func(c keyv1alpha1connect.KeyStoreServiceClient) error
	}{
		{"the lookup of a key", "DescribeKey", func(c keyv1alpha1connect.KeyStoreServiceClient) error {
			_, err := c.PublicKey(context.Background(), connect.NewRequest(&keyv1alpha1.PublicKeyRequest{Purpose: "sign-b"}))
			return err
		}},
		{"the read of a public key", "GetPublicKey", func(c keyv1alpha1connect.KeyStoreServiceClient) error {
			_, err := c.PublicKey(context.Background(), connect.NewRequest(&keyv1alpha1.PublicKeyRequest{Purpose: "sign-b"}))
			return err
		}},
		{"a Decrypt", "Decrypt", func(c keyv1alpha1connect.KeyStoreServiceClient) error {
			_, err := c.Decrypt(context.Background(), connect.NewRequest(&keyv1alpha1.DecryptRequest{Purpose: "root", Context: testContext(), Blob: []byte("b")}))
			return err
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := kmsfake.New()
			addRoots(t, f, rootPurposes())
			c, _ := start(t, f, awskms.Options{Purposes: rootPurposes()})
			// The keys of sign-a and root are read before the hook is set; sign-b is not, so its first call goes to KMS.
			ensure(t, c, "sign-a", "ES256")
			enc := encryptOK(t, c, "root", []byte("k"))
			entered, release := make(chan struct{}), make(chan struct{})
			var once, free sync.Once
			t.Cleanup(func() { free.Do(func() { close(release) }) })
			f.SetHook(func(op string) {
				if op == tc.op {
					once.Do(func() { close(entered) })
					<-release
				}
			})
			blocked := make(chan error, 1)
			go func() { blocked <- tc.block(c) }()
			select {
			case <-entered:
			case <-time.After(5 * time.Second):
				t.Fatal("the call did not reach KMS")
			}
			// Held in KMS: the calls of purposes that are read must still be served at once.
			served := make(chan error, 3)
			go func() {
				_, err := c.Sign(context.Background(), connect.NewRequest(&keyv1alpha1.SignRequest{Purpose: "sign-a", Digest: digest256(), Algorithm: "ES256"}))
				served <- err
			}()
			go func() {
				_, err := c.PublicKey(context.Background(), connect.NewRequest(&keyv1alpha1.PublicKeyRequest{Purpose: "sign-a"}))
				served <- err
			}()
			if tc.op != "Decrypt" {
				// The root is read, and a Decrypt of it is not the blocked call here: it must be served as well.
				go func() {
					_, err := c.Decrypt(context.Background(), connect.NewRequest(&keyv1alpha1.DecryptRequest{Purpose: "root", Context: testContext(), Blob: enc.GetBlob()}))
					served <- err
				}()
			} else {
				served <- nil
			}
			for range 3 {
				select {
				case err := <-served:
					if err != nil {
						t.Fatalf("a call of a purpose that is read failed while another waited for KMS: %v", err)
					}
				case <-time.After(3 * time.Second):
					free.Do(func() { close(release) })
					t.Fatalf("a call of a purpose that is read was blocked by %s of another", tc.name)
				}
			}
			free.Do(func() { close(release) })
			if err := <-blocked; tc.op != "Decrypt" && err != nil {
				t.Fatalf("the slow call: %v", err)
			}
		})
	}
}

// Two calls that read the same purpose at once both ask KMS, and every caller ends with the key that was stored first: one public key, one
// key_id.
func TestTwoCallsThatReadTheSamePurposeAtOnceServeOneKey(t *testing.T) {
	f := kmsfake.New()
	addRoots(t, f, rootPurposes())
	c, _ := start(t, f, awskms.Options{Purposes: rootPurposes()})
	var gate sync.WaitGroup
	gate.Add(2)
	f.SetHook(func(op string) {
		if op == "GetPublicKey" {
			gate.Done() // both callers hold their read of the key and wait for each other
			gate.Wait()
		}
	})
	var wg sync.WaitGroup
	ids := make([]string, 2)
	for i := range ids {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res, err := c.PublicKey(context.Background(), connect.NewRequest(&keyv1alpha1.PublicKeyRequest{Purpose: "sign-a"}))
			if err != nil {
				t.Error(err)
				return
			}
			ids[i] = res.Msg.GetKeyId()
		}()
	}
	wg.Wait()
	if ids[0] == "" || ids[0] != ids[1] || f.Calls("GetPublicKey") != 2 {
		t.Fatalf("key_ids %q and %q after %d reads", ids[0], ids[1], f.Calls("GetPublicKey"))
	}
}
