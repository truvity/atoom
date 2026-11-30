// Package ssmfake is a fake of AWS Systems Manager Parameter Store for the tests of the driver: an HTTP handler that speaks the AWS JSON 1.1
// protocol of the one operation the driver calls (POST / with X-Amz-Target: AmazonSSM.GetParameter), so that the driver is tested through
// the real AWS SDK client, its serialisation included. It holds parameters by full name with a version that grows at each write and a
// modification time, answers a SecureString in clear only when decryption is asked for, and can be told to fail every call.
//
// It is not a Parameter Store emulator. It knows only GetParameter and checks only what the driver can get wrong; where it is unsure how
// the real service answers, the driver's page says so (source/ssm/docs/ssm.md).
package ssmfake

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsssm "github.com/aws/aws-sdk-go-v2/service/ssm"
)

// Region is the region of the clients the fake makes.
const Region = "us-east-1"

// The types of a parameter.
const (
	String       = "String"
	StringList   = "StringList"
	SecureString = "SecureString"
)

// Fake is the state of one fake Parameter Store. It is safe for concurrent use.
type Fake struct {
	mu     sync.Mutex
	params map[string]parameter
	fail   string // the error type every call answers; "" = none
	calls  int
	plain  int // calls that asked for no decryption
	clock  time.Time
}

type parameter struct {
	typ      string
	value    string
	version  int64
	modified time.Time
}

// New returns an empty fake.
func New() *Fake {
	return &Fake{params: map[string]parameter{}, clock: time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)}
}

// Put writes the parameter of the full name name, of the type typ (String, StringList or SecureString): its version grows by one from the
// last write, and its modification time moves on by a second, as each write of Parameter Store has a time of its own. A parameter that was
// deleted starts again at version 1.
func (f *Fake) Put(name, typ, value string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.clock = f.clock.Add(time.Second)
	p := f.params[name]
	f.params[name] = parameter{typ: typ, value: value, version: p.version + 1, modified: f.clock}
}

// Delete deletes the parameter: a read of it is refused as not found from then on.
func (f *Fake) Delete(name string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.params, name)
}

// Fail makes every call answer the error type errType (ThrottlingException, InternalServerError, AccessDeniedException, ...); an empty
// errType stops it.
func (f *Fake) Fail(errType string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.fail = errType
}

// Calls returns how many times GetParameter was called.
func (f *Fake) Calls() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

// Undecrypted returns how many calls asked for no decryption.
func (f *Fake) Undecrypted() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.plain
}

// Client returns a client of the real AWS SDK that talks to the fake at url, with placeholder credentials and no retry.
func Client(url string, hc *http.Client) *awsssm.Client {
	return awsssm.New(awsssm.Options{
		Region:       Region,
		BaseEndpoint: aws.String(url),
		HTTPClient:   hc,
		Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
			return aws.Credentials{AccessKeyID: "placeholder", SecretAccessKey: "placeholder"}, nil
		}),
		RetryMaxAttempts: 1,
	})
}

// Serve starts an HTTP server for the fake and returns a client of the real AWS SDK that talks to it, and the function that stops it.
func (f *Fake) Serve() (*awsssm.Client, func()) {
	srv := httptest.NewServer(f)
	return Client(srv.URL, srv.Client()), srv.Close
}

// writeError answers an error of the type errType, as the service does: the type in the body's __type, and 500 for a server error.
func writeError(w http.ResponseWriter, errType, msg string) {
	status := http.StatusBadRequest
	if errType == "InternalServerError" {
		status = http.StatusInternalServerError
	}
	w.Header().Set("Content-Type", "application/x-amz-json-1.1")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"__type": errType, "message": msg})
}

// ServeHTTP is the service.
func (f *Fake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || r.URL.Path != "/" || r.Header.Get("X-Amz-Target") != "AmazonSSM.GetParameter" {
		writeError(w, "ValidationException", "the fake knows no such operation")
		return
	}
	var in struct {
		Name           string
		WithDecryption bool
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeError(w, "ValidationException", "the body is not JSON")
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if !in.WithDecryption {
		f.plain++
	}
	if f.fail != "" {
		writeError(w, f.fail, "the fake was told to fail")
		return
	}
	if in.Name == "" || len(in.Name) > 2048 {
		writeError(w, "ValidationException", "the name is empty or too long")
		return
	}
	p, ok := f.params[in.Name]
	if !ok {
		writeError(w, "ParameterNotFound", "")
		return
	}
	value := p.value
	if p.typ == SecureString && !in.WithDecryption {
		// What the service answers is the ciphertext, in base64; the fake's stands for it.
		value = base64.StdEncoding.EncodeToString([]byte("ciphertext of " + in.Name))
	}
	w.Header().Set("Content-Type", "application/x-amz-json-1.1")
	_ = json.NewEncoder(w).Encode(map[string]any{"Parameter": map[string]any{
		"Name":             in.Name,
		"Type":             p.typ,
		"Value":            value,
		"Version":          p.version,
		"LastModifiedDate": float64(p.modified.UnixMilli()) / 1000,
		"ARN":              "arn:aws:ssm:" + Region + ":000000000000:parameter" + in.Name,
		"DataType":         "text",
	}})
}
