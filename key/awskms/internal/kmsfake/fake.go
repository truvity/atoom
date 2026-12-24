// Package kmsfake is a fake of AWS KMS for the tests of the driver: an HTTP handler that speaks the KMS JSON protocol (awsJson1_1,
// X-Amz-Target TrentService.<Operation>), so that the driver is tested through the real AWS SDK client, its serialisation included, and
// with real cryptography behind it. It makes keys of the specs the driver uses (ECC_NIST_P384, ECC_NIST_P256, RSA_2048 and the symmetric
// SYMMETRIC_DEFAULT), signs digests, derives ECDH secrets, encrypts and decrypts under an encryption context, makes data keys and data key
// pairs, keeps aliases and tags, names every answer with a request id (X-Amzn-Requestid, LastRequestID) and can be told to fail a call or
// to lose the answer of one that it served.
//
// The symmetric calls bind the context for real. A blob is AES-256-GCM that names its key and its key version, with the encryption context
// (its keys sorted, each key and value with its length) as the associated data, so Decrypt with another context, with a blob of another
// key or with a changed blob is refused as KMS refuses it: InvalidCiphertextException for a context, a changed blob or a blob that names
// no key, IncorrectKeyException for a KeyId that is another key than the blob's. Rotate adds a key version, as KMS's automatic rotation
// does: a blob made under an older version still decrypts, and a new blob is made under the newest.
//
// It is not a KMS emulator. It knows only the operations the driver calls, it checks only what the driver can get wrong, and
// where it is unsure how the real service answers (an error code, a quota) the driver's docs say so (key/awskms/docs/research).
package kmsfake

import (
	"context"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
)

// account and region of the ARNs that the fake makes: the example account of the AWS documentation.
const (
	account = "111122223333"
	region  = "us-east-1"
)

// Serve starts an HTTP server for the fake and returns a KMS client of the real AWS SDK that talks to it, with credentials that are
// placeholders and no retries (so that a failure the fake is told to make is seen once), and the function that stops the server.
func (f *Fake) Serve() (*kms.Client, func()) {
	srv := httptest.NewServer(f)
	client := kms.New(kms.Options{
		Region:       region,
		BaseEndpoint: aws.String(srv.URL),
		HTTPClient:   srv.Client(),
		Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
			return aws.Credentials{AccessKeyID: "placeholder", SecretAccessKey: "placeholder"}, nil
		}),
		RetryMaxAttempts: 1,
	})
	return client, srv.Close
}

// Key is a key of the fake as a test sees it.
type Key struct {
	ID           string
	Spec         string
	Usage        string
	State        string
	Tags         map[string]string
	Created      time.Time
	DeletionDays int // the pending window of a key that was scheduled for deletion
	priv         crypto.Signer
	sym          [][]byte // the AES-256 key of each version of a SYMMETRIC_DEFAULT key, the oldest first
}

// Versions is how many key versions a symmetric key has: 1 when it is made, one more for each Rotate.
func (k *Key) Versions() int { return len(k.sym) }

// ARN is the ARN of the key.
func (k *Key) ARN() string { return fmt.Sprintf("arn:aws:kms:%s:%s:key/%s", region, account, k.ID) }

// Fake is the state of one fake KMS. It is safe for concurrent use.
type Fake struct {
	mu      sync.Mutex
	keys    map[string]*Key
	aliases map[string]string // alias name -> key ID
	calls   map[string]int
	fail    map[string]string // operation -> error code, until cleared
	lag     map[string]int    // operation -> how many more calls answer NotFoundException (eventual consistency)
	lose    map[string]loss   // operation -> how the answers of its next served calls are lost
	hook    func(op string)   // called with the operation name before it is served, without the lock
	// after is called after an operation is served and before it is answered, without the lock.
	after func(ctx context.Context, op string)
	now   func() time.Time

	requests    int    // how many calls the fake took: the number in each request id
	lastRequest string // the request id of the last call
}

// loss is how many more answers of an operation are lost after the call is served, and how: an HTTP 500, or a closed connection.
type loss struct {
	n     int
	reset bool
}

// LastRequestID is the request id of the last call the fake took (the header X-Amzn-Requestid, which KMS sets on every answer).
func (f *Fake) LastRequestID() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.lastRequest
}

// New returns an empty fake.
func New() *Fake {
	return &Fake{keys: map[string]*Key{}, aliases: map[string]string{}, calls: map[string]int{}, fail: map[string]string{}, lag: map[string]int{}, lose: map[string]loss{}, now: time.Now}
}

// SetHook sets a function that runs before each operation is served (a test that holds a call to make two race).
func (f *Fake) SetHook(h func(op string)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.hook = h
}

// SetAfterHook sets a function that runs after each operation is served, its change made, and before it is answered. Its context is the
// request's, which is done when the caller has gone away (a test that ends the caller's context after KMS made the change).
func (f *Fake) SetAfterHook(h func(ctx context.Context, op string)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.after = h
}

// LoseAnswer makes the next n served calls of the operation lose their answer: the change is made, and the caller gets an HTTP 500
// (KMSInternalException) or, with reset, a connection closed with no answer. It is KMS making a change whose answer does not reach the
// caller; a client that retries sends the call again.
func (f *Fake) LoseAnswer(op string, n int, reset bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lose[op] = loss{n: n, reset: reset}
}

// Fail makes every call of the operation answer the KMS error code (for example "ThrottlingException") until Fail is called with "".
func (f *Fake) Fail(op, code string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if code == "" {
		delete(f.fail, op)
		return
	}
	f.fail[op] = code
}

// Lag makes the next n calls of the operation answer NotFoundException, as KMS does for a key that was made a moment ago and is not
// visible everywhere yet (its API is eventually consistent).
func (f *Fake) Lag(op string, n int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lag[op] = n
}

// Calls returns how many times an operation was called.
func (f *Fake) Calls(op string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls[op]
}

// KeyByAlias returns the key that an alias names, or nil.
func (f *Fake) KeyByAlias(alias string) *Key {
	f.mu.Lock()
	defer f.mu.Unlock()
	id, ok := f.aliases[alias]
	if !ok {
		return nil
	}
	k := *f.keys[id]
	return &k
}

// Keys returns a copy of every key, in no order.
func (f *Fake) Keys() []Key {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]Key, 0, len(f.keys))
	for _, k := range f.keys {
		out = append(out, *k)
	}
	return out
}

// SetState sets the state of a key ("Enabled", "Disabled", "PendingDeletion"), as an operator would.
func (f *Fake) SetState(id, state string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.keys[id].State = state
}

// Rotate adds a version to a symmetric key, as KMS's automatic rotation does: the blobs made before still decrypt, and the next one is made
// under the new version. It returns the number of versions.
func (f *Fake) Rotate(id string) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	k, ok := f.keys[id]
	if !ok || len(k.sym) == 0 {
		return 0, errors.New("kmsfake: no symmetric key with that ID")
	}
	v := make([]byte, 32)
	if _, err := rand.Read(v); err != nil {
		return 0, err
	}
	k.sym = append(k.sym, v)
	return len(k.sym), nil
}

// AddKey makes a key of a spec and usage under an alias, as a deployment's code would, and returns it.
func (f *Fake) AddKey(alias, spec, usage string) (*Key, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	k, err := f.newKey(spec, usage)
	if err != nil {
		return nil, err
	}
	if alias != "" {
		f.aliases[alias] = k.ID
	}
	c := *k
	return &c, nil
}

type apiError struct {
	code string
	msg  string
}

func (e *apiError) Error() string { return e.code + ": " + e.msg }

func errorf(code, format string, args ...any) *apiError {
	return &apiError{code: code, msg: fmt.Sprintf(format, args...)}
}

// ServeHTTP serves one KMS call.
func (f *Fake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	op := strings.TrimPrefix(r.Header.Get("X-Amz-Target"), "TrentService.")
	body, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	f.calls[op]++
	code, failing := f.fail[op]
	if f.lag[op] > 0 {
		f.lag[op]--
		code, failing = "NotFoundException", true
	}
	hook := f.hook
	f.requests++
	id := fmt.Sprintf("fake-request-%06d", f.requests)
	f.lastRequest = id
	f.mu.Unlock()
	// Every answer, an error included, names its request as KMS does, in the header that the SDK reads into the metadata of a result and
	// into the error of a failed call.
	w.Header().Set("X-Amzn-Requestid", id)
	if hook != nil {
		hook(op)
	}
	var out any
	var err error
	switch {
	case failing:
		err = errorf(code, "the fake was told to fail %s", op)
	default:
		out, err = f.dispatch(op, body)
		if f.served(r.Context(), w, op) {
			return
		}
	}
	if err != nil {
		var ae *apiError
		if !errors.As(err, &ae) {
			ae = errorf("KMSInternalException", "%v", err)
		}
		writeError(w, http.StatusBadRequest, ae)
		return
	}
	w.Header().Set("Content-Type", "application/x-amz-json-1.1")
	_ = json.NewEncoder(w).Encode(out)
}

// served runs the after hook of a served call and loses its answer when the fake was told to. It reports whether the answer was lost.
func (f *Fake) served(ctx context.Context, w http.ResponseWriter, op string) bool {
	f.mu.Lock()
	after := f.after
	l := f.lose[op]
	lost := l.n > 0
	if lost {
		f.lose[op] = loss{n: l.n - 1, reset: l.reset}
	}
	f.mu.Unlock()
	if after != nil {
		after(ctx, op)
	}
	if !lost {
		return false
	}
	if l.reset {
		if hj, ok := w.(http.Hijacker); ok {
			if conn, _, err := hj.Hijack(); err == nil {
				_ = conn.Close()
				return true
			}
		}
	}
	writeError(w, http.StatusInternalServerError, errorf("KMSInternalException", "the fake lost the answer of %s", op))
	return true
}

func writeError(w http.ResponseWriter, status int, ae *apiError) {
	w.Header().Set("Content-Type", "application/x-amz-json-1.1")
	w.Header().Set("X-Amzn-ErrorType", ae.code)
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"__type": ae.code, "message": ae.msg})
}

func (f *Fake) dispatch(op string, body []byte) (any, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch op {
	case "CreateKey":
		return f.createKey(body)
	case "CreateAlias":
		return f.createAlias(body)
	case "DescribeKey":
		return f.describeKey(body)
	case "GetPublicKey":
		return f.getPublicKey(body)
	case "Sign":
		return f.sign(body)
	case "DeriveSharedSecret":
		return f.deriveSharedSecret(body)
	case "Encrypt":
		return f.encrypt(body)
	case "Decrypt":
		return f.decrypt(body)
	case "GenerateDataKey":
		return f.generateDataKey(body)
	case "GenerateDataKeyPairWithoutPlaintext":
		return f.generateDataKeyPair(body)
	case "ScheduleKeyDeletion":
		return f.scheduleKeyDeletion(body)
	}
	return nil, errorf("UnknownOperationException", "the fake does not know %q", op)
}

type metadata struct {
	KeyID        string  `json:"KeyId"`
	Arn          string  `json:"Arn"`
	KeySpec      string  `json:"KeySpec"`
	KeyUsage     string  `json:"KeyUsage"`
	KeyState     string  `json:"KeyState"`
	Origin       string  `json:"Origin"`
	Enabled      bool    `json:"Enabled"`
	CreationDate float64 `json:"CreationDate"`
	Description  string  `json:"Description,omitempty"`
}

func (k *Key) metadata() metadata {
	return metadata{
		KeyID: k.ID, Arn: k.ARN(), KeySpec: k.Spec, KeyUsage: k.Usage, KeyState: k.State, Origin: "AWS_KMS",
		Enabled: k.State == "Enabled", CreationDate: float64(k.Created.UnixMilli()) / 1000,
	}
}

func (f *Fake) newKey(spec, usage string) (*Key, error) {
	var priv crypto.Signer
	var sym [][]byte
	var err error
	switch spec {
	case "SYMMETRIC_DEFAULT":
		if usage != "ENCRYPT_DECRYPT" {
			return nil, errorf("ValidationException", "a symmetric key is for ENCRYPT_DECRYPT")
		}
		v := make([]byte, 32)
		if _, err := rand.Read(v); err != nil {
			return nil, err
		}
		sym = [][]byte{v}
	case "ECC_NIST_P384":
		priv, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case "ECC_NIST_P256":
		priv, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case "RSA_2048":
		priv, err = rsa.GenerateKey(rand.Reader, 2048)
	default:
		return nil, errorf("ValidationException", "the fake does not make %q keys", spec)
	}
	if err != nil {
		return nil, err
	}
	if usage == "KEY_AGREEMENT" && strings.HasPrefix(spec, "RSA") {
		return nil, errorf("ValidationException", "an RSA key cannot be used for key agreement")
	}
	if spec != "SYMMETRIC_DEFAULT" && usage == "ENCRYPT_DECRYPT" {
		return nil, errorf("ValidationException", "the fake makes ENCRYPT_DECRYPT keys of the spec SYMMETRIC_DEFAULT only")
	}
	id := make([]byte, 16)
	_, _ = rand.Read(id)
	h := hex.EncodeToString(id)
	idStr := h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
	k := &Key{ID: idStr, Spec: spec, Usage: usage, State: "Enabled", Tags: map[string]string{}, Created: f.now().Truncate(time.Millisecond), priv: priv, sym: sym}
	f.keys[k.ID] = k
	return k, nil
}

// resolve finds a key by ID, ARN or alias name.
func (f *Fake) resolve(ref string) (*Key, error) {
	if strings.HasPrefix(ref, "alias/") {
		id, ok := f.aliases[ref]
		if !ok {
			return nil, errorf("NotFoundException", "alias %s is not found", ref)
		}
		return f.keys[id], nil
	}
	id := ref
	if strings.HasPrefix(ref, "arn:") {
		id = ref[strings.LastIndex(ref, "/")+1:]
	}
	k, ok := f.keys[id]
	if !ok {
		return nil, errorf("NotFoundException", "key %s is not found", ref)
	}
	return k, nil
}

func (f *Fake) usable(k *Key) error {
	switch k.State {
	case "Enabled":
		return nil
	case "PendingDeletion":
		return errorf("KMSInvalidStateException", "key is pending deletion")
	default:
		return errorf("DisabledException", "key is disabled")
	}
}

func (f *Fake) createKey(body []byte) (any, error) {
	var in struct {
		KeySpec  string
		KeyUsage string
		Tags     []struct{ TagKey, TagValue string }
	}
	if err := json.Unmarshal(body, &in); err != nil {
		return nil, errorf("ValidationException", "bad request: %v", err)
	}
	k, err := f.newKey(in.KeySpec, in.KeyUsage)
	if err != nil {
		return nil, err
	}
	for _, t := range in.Tags {
		k.Tags[t.TagKey] = t.TagValue
	}
	return map[string]any{"KeyMetadata": k.metadata()}, nil
}

func (f *Fake) createAlias(body []byte) (any, error) {
	var in struct {
		AliasName   string `json:"AliasName"`
		TargetKeyID string `json:"TargetKeyId"`
	}
	if err := json.Unmarshal(body, &in); err != nil {
		return nil, errorf("ValidationException", "bad request: %v", err)
	}
	if !strings.HasPrefix(in.AliasName, "alias/") || strings.HasPrefix(in.AliasName, "alias/aws/") {
		return nil, errorf("ValidationException", "alias name %q is not allowed", in.AliasName)
	}
	k, err := f.resolve(in.TargetKeyID)
	if err != nil {
		return nil, err
	}
	if _, taken := f.aliases[in.AliasName]; taken {
		return nil, errorf("AlreadyExistsException", "an alias with the name %s already exists", in.AliasName)
	}
	f.aliases[in.AliasName] = k.ID
	return map[string]any{}, nil
}

func (f *Fake) describeKey(body []byte) (any, error) {
	var in struct {
		KeyID string `json:"KeyId"`
	}
	if err := json.Unmarshal(body, &in); err != nil {
		return nil, errorf("ValidationException", "bad request: %v", err)
	}
	k, err := f.resolve(in.KeyID)
	if err != nil {
		return nil, err
	}
	return map[string]any{"KeyMetadata": k.metadata()}, nil
}

func (f *Fake) getPublicKey(body []byte) (any, error) {
	var in struct {
		KeyID string `json:"KeyId"`
	}
	if err := json.Unmarshal(body, &in); err != nil {
		return nil, errorf("ValidationException", "bad request: %v", err)
	}
	k, err := f.resolve(in.KeyID)
	if err != nil {
		return nil, err
	}
	if err := f.usable(k); err != nil {
		return nil, err
	}
	if k.priv == nil {
		return nil, errorf("UnsupportedOperationException", "a symmetric key has no public key")
	}
	der, err := x509.MarshalPKIXPublicKey(k.priv.Public())
	if err != nil {
		return nil, err
	}
	return map[string]any{"KeyId": k.ARN(), "PublicKey": der, "KeySpec": k.Spec, "KeyUsage": k.Usage}, nil
}

func (f *Fake) sign(body []byte) (any, error) {
	var in struct {
		KeyID            string `json:"KeyId"`
		Message          []byte
		MessageType      string
		SigningAlgorithm string
	}
	if err := json.Unmarshal(body, &in); err != nil {
		return nil, errorf("ValidationException", "bad request: %v", err)
	}
	k, err := f.resolve(in.KeyID)
	if err != nil {
		return nil, err
	}
	if err := f.usable(k); err != nil {
		return nil, err
	}
	if k.Usage != "SIGN_VERIFY" {
		return nil, errorf("InvalidKeyUsageException", "the key usage is %s", k.Usage)
	}
	if in.MessageType != "DIGEST" {
		return nil, errorf("ValidationException", "the fake signs digests only")
	}
	var sig []byte
	switch in.SigningAlgorithm {
	case "ECDSA_SHA_384", "ECDSA_SHA_256":
		want, spec := 48, "ECC_NIST_P384"
		if in.SigningAlgorithm == "ECDSA_SHA_256" {
			want, spec = 32, "ECC_NIST_P256"
		}
		if k.Spec != spec {
			return nil, errorf("InvalidKeyUsageException", "%s does not go with %s", in.SigningAlgorithm, k.Spec)
		}
		if len(in.Message) != want {
			return nil, errorf("ValidationException", "a digest for %s is %d bytes", in.SigningAlgorithm, want)
		}
		sig, err = ecdsa.SignASN1(rand.Reader, k.priv.(*ecdsa.PrivateKey), in.Message)
	case "RSASSA_PKCS1_V1_5_SHA_256":
		if k.Spec != "RSA_2048" {
			return nil, errorf("InvalidKeyUsageException", "%s does not go with %s", in.SigningAlgorithm, k.Spec)
		}
		if len(in.Message) != 32 {
			return nil, errorf("ValidationException", "a digest for %s is 32 bytes", in.SigningAlgorithm)
		}
		sig, err = rsa.SignPKCS1v15(rand.Reader, k.priv.(*rsa.PrivateKey), crypto.SHA256, in.Message)
	default:
		return nil, errorf("ValidationException", "the fake does not know the signing algorithm %q", in.SigningAlgorithm)
	}
	if err != nil {
		return nil, err
	}
	return map[string]any{"KeyId": k.ARN(), "Signature": sig, "SigningAlgorithm": in.SigningAlgorithm}, nil
}

func (f *Fake) deriveSharedSecret(body []byte) (any, error) {
	var in struct {
		KeyID                 string `json:"KeyId"`
		KeyAgreementAlgorithm string
		PublicKey             []byte
	}
	if err := json.Unmarshal(body, &in); err != nil {
		return nil, errorf("ValidationException", "bad request: %v", err)
	}
	k, err := f.resolve(in.KeyID)
	if err != nil {
		return nil, err
	}
	if err := f.usable(k); err != nil {
		return nil, err
	}
	if k.Usage != "KEY_AGREEMENT" {
		return nil, errorf("InvalidKeyUsageException", "the key usage is %s", k.Usage)
	}
	if in.KeyAgreementAlgorithm != "ECDH" {
		return nil, errorf("ValidationException", "the key agreement algorithm is ECDH")
	}
	parsed, err := x509.ParsePKIXPublicKey(in.PublicKey)
	if err != nil {
		return nil, errorf("ValidationException", "the public key is not SubjectPublicKeyInfo in DER")
	}
	var peer *ecdh.PublicKey
	switch p := parsed.(type) {
	case *ecdsa.PublicKey:
		peer, err = p.ECDH()
	case *ecdh.PublicKey:
		peer = p
	default:
		err = fmt.Errorf("not an EC key")
	}
	if err != nil {
		return nil, errorf("ValidationException", "the public key is not an EC key")
	}
	own, err := k.priv.(*ecdsa.PrivateKey).ECDH()
	if err != nil {
		return nil, err
	}
	secret, err := own.ECDH(peer)
	if err != nil {
		return nil, errorf("ValidationException", "the public key is not on the curve of the key")
	}
	return map[string]any{"KeyId": k.ARN(), "SharedSecret": secret, "KeyAgreementAlgorithm": "ECDH"}, nil
}

func (f *Fake) scheduleKeyDeletion(body []byte) (any, error) {
	var in struct {
		KeyID               string `json:"KeyId"`
		PendingWindowInDays int
	}
	if err := json.Unmarshal(body, &in); err != nil {
		return nil, errorf("ValidationException", "bad request: %v", err)
	}
	k, err := f.resolve(in.KeyID)
	if err != nil {
		return nil, err
	}
	days := in.PendingWindowInDays
	if days == 0 {
		days = 30
	}
	if days < 7 || days > 30 {
		return nil, errorf("ValidationException", "the pending window is 7 to 30 days")
	}
	k.State, k.DeletionDays = "PendingDeletion", days
	return map[string]any{"KeyId": k.ARN(), "KeyState": "PendingDeletion", "PendingWindowInDays": days}, nil
}

// The symmetric calls. A blob is blobMagic, the ID of the key (36 octets), the version of the key (4 octets, big endian), a 12-octet nonce
// and the AES-256-GCM ciphertext with its tag. The key and its version are in the clear, as the key ID is in a KMS ciphertext, and the
// encryption context is the associated data, so a blob opens only under the context it was made with.
const (
	blobMagic    = "KF1"
	keyIDLen     = 36
	blobHeader   = len(blobMagic) + keyIDLen + 4
	maxPlaintext = 4096 // what KMS Encrypt takes
)

// canonicalContext is the encryption context as one byte string: the keys sorted, each key and each value with its length in front. Two
// maps that are equal give the same bytes and two that differ give different bytes.
func canonicalContext(ctx map[string]string) []byte {
	keys := make([]string, 0, len(ctx))
	for k := range ctx {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	var out []byte
	for _, k := range keys {
		for _, s := range []string{k, ctx[k]} {
			out = binary.BigEndian.AppendUint32(out, uint32(len(s))) //nolint:gosec // a context value of a test fake, far under 4 GiB
			out = append(out, s...)
		}
	}
	return out
}

func gcmOf(key []byte) cipher.AEAD {
	block, err := aes.NewCipher(key)
	if err != nil {
		panic(err) // a key of 32 octets
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		panic(err)
	}
	return aead
}

// seal makes the blob of a plaintext under the newest version of the key.
func (k *Key) seal(plaintext []byte, ctx map[string]string) ([]byte, error) {
	version := len(k.sym) - 1
	aead := gcmOf(k.sym[version])
	blob := append([]byte(blobMagic+k.ID), 0, 0, 0, 0)
	binary.BigEndian.PutUint32(blob[len(blob)-4:], uint32(version)) //nolint:gosec // the count of versions of a test fake key
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	blob = append(blob, nonce...)
	return aead.Seal(blob, nonce, plaintext, canonicalContext(ctx)), nil
}

// symmetricKey finds the key of a request and holds it to what the symmetric calls need: usable, and a symmetric key made for
// ENCRYPT_DECRYPT.
func (f *Fake) symmetricKey(ref string) (*Key, error) {
	k, err := f.resolve(ref)
	if err != nil {
		return nil, err
	}
	if err := f.usable(k); err != nil {
		return nil, err
	}
	if k.Usage != "ENCRYPT_DECRYPT" || len(k.sym) == 0 {
		return nil, errorf("InvalidKeyUsageException", "the key usage is %s", k.Usage)
	}
	return k, nil
}

func (f *Fake) encrypt(body []byte) (any, error) {
	var in struct {
		KeyID             string `json:"KeyId"`
		Plaintext         []byte
		EncryptionContext map[string]string
	}
	if err := json.Unmarshal(body, &in); err != nil {
		return nil, errorf("ValidationException", "bad request: %v", err)
	}
	k, err := f.symmetricKey(in.KeyID)
	if err != nil {
		return nil, err
	}
	if len(in.Plaintext) < 1 || len(in.Plaintext) > maxPlaintext {
		return nil, errorf("ValidationException", "the plaintext is 1 to %d octets", maxPlaintext)
	}
	blob, err := k.seal(in.Plaintext, in.EncryptionContext)
	if err != nil {
		return nil, err
	}
	return map[string]any{"KeyId": k.ARN(), "CiphertextBlob": blob, "EncryptionAlgorithm": "SYMMETRIC_DEFAULT"}, nil
}

// open reads a blob under a context. A blob that is not one, that names no key or a version the key lacks, or that does not open under the
// context is InvalidCiphertextException. A KeyId in the request that is not the key the blob names is IncorrectKeyException, as KMS
// documents it for Decrypt; a request with no KeyId opens the key that the blob names.
func (f *Fake) open(blob []byte, keyID string, ctx map[string]string) (*Key, []byte, error) {
	bad := func() (*Key, []byte, error) {
		return nil, nil, errorf("InvalidCiphertextException", "the ciphertext is not valid for this key and context")
	}
	if len(blob) < blobHeader || string(blob[:len(blobMagic)]) != blobMagic {
		return bad()
	}
	named, ok := f.keys[string(blob[len(blobMagic):len(blobMagic)+keyIDLen])]
	if !ok || len(named.sym) == 0 {
		return bad()
	}
	if keyID != "" {
		asked, err := f.resolve(keyID)
		if err != nil {
			return nil, nil, err
		}
		if asked.ID != named.ID {
			return nil, nil, errorf("IncorrectKeyException", "the key cannot decrypt the ciphertext")
		}
	}
	if err := f.usable(named); err != nil {
		return nil, nil, err
	}
	version := binary.BigEndian.Uint32(blob[blobHeader-4 : blobHeader])
	if int64(version) >= int64(len(named.sym)) {
		return bad()
	}
	aead := gcmOf(named.sym[version])
	rest := blob[blobHeader:]
	if len(rest) < aead.NonceSize() {
		return bad()
	}
	plaintext, err := aead.Open(nil, rest[:aead.NonceSize()], rest[aead.NonceSize():], canonicalContext(ctx))
	if err != nil {
		return bad()
	}
	return named, plaintext, nil
}

func (f *Fake) decrypt(body []byte) (any, error) {
	var in struct {
		KeyID             string `json:"KeyId"`
		CiphertextBlob    []byte
		EncryptionContext map[string]string
	}
	if err := json.Unmarshal(body, &in); err != nil {
		return nil, errorf("ValidationException", "bad request: %v", err)
	}
	k, plaintext, err := f.open(in.CiphertextBlob, in.KeyID, in.EncryptionContext)
	if err != nil {
		return nil, err
	}
	return map[string]any{"KeyId": k.ARN(), "Plaintext": plaintext, "EncryptionAlgorithm": "SYMMETRIC_DEFAULT"}, nil
}

func (f *Fake) generateDataKey(body []byte) (any, error) {
	var in struct {
		KeyID             string `json:"KeyId"`
		KeySpec           string
		NumberOfBytes     int
		EncryptionContext map[string]string
	}
	if err := json.Unmarshal(body, &in); err != nil {
		return nil, errorf("ValidationException", "bad request: %v", err)
	}
	k, err := f.symmetricKey(in.KeyID)
	if err != nil {
		return nil, err
	}
	n := in.NumberOfBytes
	switch {
	case in.KeySpec == "AES_256" && n == 0:
		n = 32
	case in.KeySpec == "" && n >= 1 && n <= 1024:
	default:
		return nil, errorf("ValidationException", "the fake makes AES_256 data keys, or NumberOfBytes of 1 to 1024")
	}
	// The switch bounds n already; the same bound stated where the slice is made, so that a reader (and a static check) sees it.
	if n < 1 || n > 1024 {
		return nil, errorf("ValidationException", "NumberOfBytes of 1 to 1024")
	}
	plaintext := make([]byte, n)
	if _, err := rand.Read(plaintext); err != nil {
		return nil, err
	}
	blob, err := k.seal(plaintext, in.EncryptionContext)
	if err != nil {
		return nil, err
	}
	return map[string]any{"KeyId": k.ARN(), "Plaintext": plaintext, "CiphertextBlob": blob}, nil
}

// generateDataKeyPair makes the key pair of the request and answers the public key (SubjectPublicKeyInfo in DER) and the private key as a
// blob that Decrypt opens to PKCS#8 DER, as KMS does. The plaintext private key is never answered.
func (f *Fake) generateDataKeyPair(body []byte) (any, error) {
	var in struct {
		KeyID             string `json:"KeyId"`
		KeyPairSpec       string
		EncryptionContext map[string]string
	}
	if err := json.Unmarshal(body, &in); err != nil {
		return nil, errorf("ValidationException", "bad request: %v", err)
	}
	k, err := f.symmetricKey(in.KeyID)
	if err != nil {
		return nil, err
	}
	var curve elliptic.Curve
	switch in.KeyPairSpec {
	case "ECC_NIST_P256":
		curve = elliptic.P256()
	case "ECC_NIST_P384":
		curve = elliptic.P384()
	default:
		return nil, errorf("ValidationException", "the fake makes ECC_NIST_P256 and ECC_NIST_P384 key pairs")
	}
	priv, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		return nil, err
	}
	pub, err := x509.MarshalPKIXPublicKey(priv.Public())
	if err != nil {
		return nil, err
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, err
	}
	blob, err := k.seal(pkcs8, in.EncryptionContext)
	if err != nil {
		return nil, err
	}
	return map[string]any{"KeyId": k.ARN(), "KeyPairSpec": in.KeyPairSpec, "PublicKey": pub, "PrivateKeyCiphertextBlob": blob}, nil
}
