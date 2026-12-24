package s3_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/retry"
	awss3 "github.com/aws/aws-sdk-go-v2/service/s3"

	blobv1alpha1 "atoom.id/blob/gen/atoom/blob/v1alpha1"
	"atoom.id/blob/gen/atoom/blob/v1alpha1/blobv1alpha1connect"
	"atoom.id/blob/s3"
	"atoom.id/blob/s3/internal/s3fake"
	"atoom.id/common/refusal"
)

const bucket = "test-bucket"

// client is the real AWS SDK client against url, path style, with plain bodies.
func client(url string) *awss3.Client {
	return awss3.New(awss3.Options{
		Region:                     "us-east-1",
		BaseEndpoint:               aws.String(url),
		UsePathStyle:               true,
		Credentials:                aws.AnonymousCredentials{},
		RequestChecksumCalculation: aws.RequestChecksumCalculationWhenRequired,
		ResponseChecksumValidation: aws.ResponseChecksumValidationWhenRequired,
		RetryMaxAttempts:           1,
	})
}

// retryingClient is the client as a host makes it, with the SDK's standard retryer (three attempts) and no client-wide limit on the
// attempts; its backoff is zero, so that a test does not wait.
func retryingClient(url string) *awss3.Client {
	return awss3.New(awss3.Options{
		Region:                     "us-east-1",
		BaseEndpoint:               aws.String(url),
		UsePathStyle:               true,
		Credentials:                aws.AnonymousCredentials{},
		RequestChecksumCalculation: aws.RequestChecksumCalculationWhenRequired,
		ResponseChecksumValidation: aws.ResponseChecksumValidationWhenRequired,
		Retryer: retry.NewStandard(func(o *retry.StandardOptions) {
			o.Backoff = retry.BackoffDelayerFunc(func(int, error) (time.Duration, error) { return 0, nil })
		}),
	})
}

type rig struct {
	fake *s3fake.Fake
	svc  *s3.Service
	c    blobv1alpha1connect.BlobServiceClient
}

func start(t *testing.T, opts s3.Options) *rig {
	t.Helper()
	return startWith(t, opts, client)
}

// startWith is start with the S3 client newClient makes.
func startWith(t *testing.T, opts s3.Options, newClient func(url string) *awss3.Client) *rig {
	t.Helper()
	fake := s3fake.New(bucket)
	srv := httptest.NewServer(fake)
	t.Cleanup(srv.Close)
	opts.S3 = newClient(srv.URL)
	if opts.Bucket == "" {
		opts.Bucket = bucket
	}
	svc, err := s3.New(opts)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.Handle(svc.Handler())
	api := httptest.NewServer(mux)
	t.Cleanup(api.Close)
	return &rig{fake: fake, svc: svc, c: blobv1alpha1connect.NewBlobServiceClient(api.Client(), api.URL)}
}

func reasonOf(t *testing.T, err error, wantCode connect.Code, wantReason string) {
	t.Helper()
	if err == nil {
		t.Fatalf("no error; want %v/%s", wantCode, wantReason)
	}
	if got := connect.CodeOf(err); got != wantCode {
		t.Fatalf("code %v (%v); want %v", got, err, wantCode)
	}
	if got, _ := refusal.Reason(err); got != wantReason {
		t.Fatalf("reason %q; want %q", got, wantReason)
	}
}

func (r *rig) create(path string, data []byte) (string, error) {
	res, err := r.c.Create(context.Background(), connect.NewRequest(&blobv1alpha1.CreateRequest{Path: path, Data: data}))
	if err != nil {
		return "", err
	}
	return res.Msg.GetEtag(), nil
}

func (r *rig) put(path string, data []byte, ifMatch string) (string, error) {
	res, err := r.c.Put(context.Background(), connect.NewRequest(&blobv1alpha1.PutRequest{Path: path, Data: data, IfMatch: ifMatch}))
	if err != nil {
		return "", err
	}
	return res.Msg.GetEtag(), nil
}

func TestCreateIsWriteOnceAndTheTagIsTheSHA384(t *testing.T) {
	r := start(t, s3.Options{Prefix: "logs/"})
	tag, err := r.create("a/tile/0", []byte("one"))
	if err != nil || tag != s3.Tag([]byte("one")) || len(tag) != 96 {
		t.Fatalf("create = %q, %v", tag, err)
	}
	_, err = r.create("a/tile/0", []byte("two"))
	reasonOf(t, err, connect.CodeAlreadyExists, "taken")
	if d, ok := r.fake.Object(bucket, "logs/a/tile/0"); !ok || string(d) != "one" {
		t.Fatalf("the object under the prefix is %q, %v", d, ok)
	}
	got, err := r.c.Get(context.Background(), connect.NewRequest(&blobv1alpha1.BlobGetRequest{Path: "a/tile/0"}))
	if err != nil || string(got.Msg.GetData()) != "one" || got.Msg.GetEtag() != tag {
		t.Fatalf("get = %v, %v", got, err)
	}
	_, err = r.c.Get(context.Background(), connect.NewRequest(&blobv1alpha1.BlobGetRequest{Path: "a/none"}))
	reasonOf(t, err, connect.CodeNotFound, "absent")
}

// Of many creators of one path exactly one wins: S3's If-None-Match: * is the fence.
func TestOneOfManyCreatorsWins(t *testing.T) {
	r := start(t, s3.Options{})
	var (
		wg    sync.WaitGroup
		mu    sync.Mutex
		wins  int
		taken int
	)
	for i := range 32 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := r.create("race", fmt.Appendf(nil, "%d", i))
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil:
				wins++
			case connect.CodeOf(err) == connect.CodeAlreadyExists:
				taken++
			default:
				t.Errorf("create: %v", err)
			}
		}()
	}
	wg.Wait()
	if wins != 1 || taken != 31 {
		t.Fatalf("%d wins, %d taken", wins, taken)
	}
}

func TestPutOverwritesOnlyADeclaredPointerUnderItsTag(t *testing.T) {
	r := start(t, s3.Options{Pointers: []string{"head", "state"}})
	if !slices.Equal(r.svc.Pointers(), []string{"head", "state"}) {
		t.Fatalf("pointers %v", r.svc.Pointers())
	}
	if _, err := r.create("log/tile", []byte("x")); err != nil {
		t.Fatal(err)
	}
	_, err := r.put("log/tile", []byte("y"), "")
	reasonOf(t, err, connect.CodePermissionDenied, "rule")
	_, err = r.put("log/checkpoint", []byte("y"), "")
	reasonOf(t, err, connect.CodePermissionDenied, "rule")

	_, err = r.put("log/head", []byte("c1"), "stale")
	reasonOf(t, err, connect.CodeAborted, "version")
	t1, err := r.put("log/head", []byte("c1"), "")
	if err != nil {
		t.Fatal(err)
	}
	_, err = r.put("log/head", []byte("c1"), "")
	reasonOf(t, err, connect.CodeAborted, "version")
	t2, err := r.put("log/head", []byte("c2"), t1)
	if err != nil || t2 == t1 {
		t.Fatalf("put under the tag = %q, %v", t2, err)
	}
	_, err = r.put("log/head", []byte("c3"), t1)
	reasonOf(t, err, connect.CodeAborted, "version")
	if d, _ := r.fake.Object(bucket, "log/head"); string(d) != "c2" {
		t.Fatalf("the pointer holds %q", d)
	}
	// A pointer under another prefix is a pointer too.
	if _, err := r.put("other/deeper/state", []byte("s"), ""); err != nil {
		t.Fatal(err)
	}
}

// A write between the driver's read and its replace makes the replace fail: the If-Match on the ETag it read is the compare-and-swap.
func TestAWriteBetweenTheReadAndTheReplaceIsAVersionRefusal(t *testing.T) {
	r := start(t, s3.Options{Pointers: []string{"head"}})
	t1, err := r.put("log/head", []byte("c1"), "")
	if err != nil {
		t.Fatal(err)
	}
	once := sync.Once{}
	r.fake.BeforePut = func(b, k string) {
		once.Do(func() { r.fake.Set(b, k, []byte("intruder")) })
	}
	_, err = r.put("log/head", []byte("c2"), t1)
	reasonOf(t, err, connect.CodeAborted, "version")
	if d, _ := r.fake.Object(bucket, "log/head"); string(d) != "intruder" {
		t.Fatalf("the pointer holds %q", d)
	}
}

// With no pointer declared, every Put is refused.
func TestNoPointerDeclaredRefusesEveryPut(t *testing.T) {
	r := start(t, s3.Options{})
	_, err := r.put("log/checkpoint", []byte("x"), "")
	reasonOf(t, err, connect.CodePermissionDenied, "rule")
	if r.fake.Puts() != 0 {
		t.Fatal("a refused put reached S3")
	}
}

func TestMalformedPathsAreRefusedBeforeS3(t *testing.T) {
	r := start(t, s3.Options{Pointers: []string{"head"}})
	for _, p := range []string{"", "../x", "/x", "a//b", "a/../b", "a/.hidden", "a\x00b", string(make([]byte, 1025))} {
		_, err := r.create(p, []byte("x"))
		reasonOf(t, err, connect.CodeInvalidArgument, "path")
		_, err = r.c.Get(context.Background(), connect.NewRequest(&blobv1alpha1.BlobGetRequest{Path: p}))
		reasonOf(t, err, connect.CodeInvalidArgument, "path")
	}
	_, err := r.c.List(context.Background(), connect.NewRequest(&blobv1alpha1.BlobListRequest{Prefix: "../"}))
	reasonOf(t, err, connect.CodeInvalidArgument, "path")
	if r.fake.Puts() != 0 {
		t.Fatal("a refused create reached S3")
	}
}

// deep is a path of n segments, d1/d2/.../d<n-1>/leaf; an empty leaf makes a prefix that ends in "/".
func deep(n int, leaf string) string {
	parts := make([]string, 0, n)
	for i := 1; i < n; i++ {
		parts = append(parts, fmt.Sprintf("d%d", i))
	}
	return strings.Join(append(parts, leaf), "/")
}

func TestAPathHasAtMost32Segments(t *testing.T) {
	// 32 is the depth of blob-port.md, spelled here so that the test pins the number of the contract.
	r := start(t, s3.Options{Prefix: "p/"})
	path := deep(32, "f")
	if _, err := r.create(path, []byte("deep")); err != nil {
		t.Fatal(err)
	}
	got, err := r.c.Get(context.Background(), connect.NewRequest(&blobv1alpha1.BlobGetRequest{Path: path}))
	if err != nil || string(got.Msg.GetData()) != "deep" {
		t.Fatalf("get at the maximum depth: %v, %v", got, err)
	}
	res, err := r.c.List(context.Background(), connect.NewRequest(&blobv1alpha1.BlobListRequest{Prefix: deep(32, "")}))
	if err != nil || !slices.Equal(res.Msg.GetPaths(), []string{path}) {
		t.Fatalf("list at the maximum depth: %v, %v", res, err)
	}
	// An object one segment deeper, put in the bucket behind the driver's back, is not an object of the contract.
	r.fake.Set(bucket, "p/"+deep(33, "f"), []byte("x"))
	res, err = r.c.List(context.Background(), connect.NewRequest(&blobv1alpha1.BlobListRequest{Prefix: ""}))
	if err != nil || !slices.Equal(res.Msg.GetPaths(), []string{path}) {
		t.Fatalf("list of a deeper key: %v, %v", res, err)
	}
	puts := r.fake.Puts()
	over := deep(33, "f")
	_, err = r.create(over, []byte("x"))
	reasonOf(t, err, connect.CodeInvalidArgument, "path")
	_, err = r.c.Get(context.Background(), connect.NewRequest(&blobv1alpha1.BlobGetRequest{Path: over}))
	reasonOf(t, err, connect.CodeInvalidArgument, "path")
	_, err = r.c.List(context.Background(), connect.NewRequest(&blobv1alpha1.BlobListRequest{Prefix: deep(33, "")}))
	reasonOf(t, err, connect.CodeInvalidArgument, "path")
	if r.fake.Puts() != puts {
		t.Fatal("a refused create reached S3")
	}
	if _, err := s3.New(s3.Options{S3: client("http://127.0.0.1:1"), Bucket: bucket, Prefix: deep(34, "")}); err == nil {
		t.Fatal("a key prefix of 33 segments was taken")
	}
}

func TestListPagesInByteOrderUnderThePrefix(t *testing.T) {
	r := start(t, s3.Options{Prefix: "p/q/"})
	r.fake.Set(bucket, "outside", []byte("x"))
	r.fake.Set(bucket, "p/q/.hidden", []byte("x")) // not an object of the contract
	want := []string{"d/a", "d/b", "d/c", "d/c0", "d/e", "x"}
	for _, p := range slices.Backward(want) {
		if _, err := r.create(p, []byte(p)); err != nil {
			t.Fatal(err)
		}
	}
	for _, size := range []int32{0, 1, 2, 3, 100} {
		var got []string
		token := ""
		for pages := 0; ; pages++ {
			res, err := r.c.List(context.Background(), connect.NewRequest(&blobv1alpha1.BlobListRequest{Prefix: "", PageToken: token, PageSize: size}))
			if err != nil {
				t.Fatal(err)
			}
			if size > 0 && len(res.Msg.GetPaths()) > int(size) {
				t.Fatalf("a page of %d for %d", len(res.Msg.GetPaths()), size)
			}
			got = append(got, res.Msg.GetPaths()...)
			token = res.Msg.GetNextPageToken()
			if token == "" || pages > 20 {
				break
			}
		}
		if !slices.Equal(got, want) {
			t.Fatalf("size %d: %v", size, got)
		}
	}
	res, err := r.c.List(context.Background(), connect.NewRequest(&blobv1alpha1.BlobListRequest{Prefix: "d/c"}))
	if err != nil || !slices.Equal(res.Msg.GetPaths(), []string{"d/c", "d/c0"}) {
		t.Fatalf("a prefix inside a segment: %v, %v", res, err)
	}
}

func TestAFailureOfS3IsUnavailableWithNoText(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("<Error><Code>InternalError</Code><Message>secret detail</Message></Error>"))
	}))
	defer srv.Close()
	svc, err := s3.New(s3.Options{S3: client(srv.URL), Bucket: bucket})
	if err != nil {
		t.Fatal(err)
	}
	_, err = svc.Get(context.Background(), connect.NewRequest(&blobv1alpha1.BlobGetRequest{Path: "a"}))
	reasonOf(t, err, connect.CodeUnavailable, "engine")
	var ce *connect.Error
	if errors.As(err, &ce) && ce.Message() != "engine" {
		t.Fatalf("message %q", ce.Message())
	}
}

// A write that S3 made but whose answer was lost is unavailable / engine, never already_exists / taken or aborted / version: the driver
// makes a conditional write once, whatever the host's client retries, so that no retry runs into the write's own object and reports a
// write that was made as refused. The caller reads the path to learn whether its bytes are there.
func TestAWriteWhoseAnswerIsLostIsNeverARefusal(t *testing.T) {
	for lossName, loss := range map[string]s3fake.Loss{"a 500 after the write": s3fake.Failed, "no answer": s3fake.Dropped} {
		for _, op := range []string{"create", "put of an absent pointer", "put under the tag"} {
			t.Run(op+", "+lossName, func(t *testing.T) {
				r := startWith(t, s3.Options{Pointers: []string{"head"}}, retryingClient)
				const path = "log/head"
				ifMatch := ""
				if op == "put under the tag" {
					if _, err := r.put(path, []byte("c1"), ""); err != nil {
						t.Fatal(err)
					}
					ifMatch = s3.Tag([]byte("c1"))
				}
				before := r.fake.PutRequests()
				var lost atomic.Bool
				r.fake.AfterPut = func(string, string) s3fake.Loss {
					if lost.CompareAndSwap(false, true) {
						return loss
					}
					return s3fake.Answered
				}
				var err error
				if op == "create" {
					_, err = r.create(path, []byte("c2"))
				} else {
					_, err = r.put(path, []byte("c2"), ifMatch)
				}
				reasonOf(t, err, connect.CodeUnavailable, "engine")
				if n := r.fake.PutRequests() - before; n != 1 {
					t.Fatalf("%d PutObject attempts; want 1", n)
				}
				got, err := r.c.Get(context.Background(), connect.NewRequest(&blobv1alpha1.BlobGetRequest{Path: path}))
				if err != nil || string(got.Msg.GetData()) != "c2" || got.Msg.GetEtag() != s3.Tag([]byte("c2")) {
					t.Fatalf("the read after the lost answer = %v, %v; want the write's bytes", got, err)
				}
			})
		}
	}
}

// A conditional write is one attempt whatever the host's client retries, also when S3 wrote nothing; a read keeps the client's retries.
func TestAConditionalWriteIsOneAttemptAndAReadKeepsTheRetries(t *testing.T) {
	var puts, gets atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodPut:
			puts.Add(1)
		case http.MethodGet:
			gets.Add(1)
		}
		w.Header().Set("Content-Type", "application/xml")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("<Error><Code>InternalError</Code><Message>x</Message></Error>"))
	}))
	defer srv.Close()
	svc, err := s3.New(s3.Options{S3: retryingClient(srv.URL), Bucket: bucket, Pointers: []string{"head"}})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	_, err = svc.Create(ctx, connect.NewRequest(&blobv1alpha1.CreateRequest{Path: "t", Data: []byte("1")}))
	reasonOf(t, err, connect.CodeUnavailable, "engine")
	if n := puts.Load(); n != 1 {
		t.Fatalf("Create made %d PutObject attempts; want 1", n)
	}
	_, err = svc.Put(ctx, connect.NewRequest(&blobv1alpha1.PutRequest{Path: "x/head", Data: []byte("c1")}))
	reasonOf(t, err, connect.CodeUnavailable, "engine")
	if n := puts.Load(); n != 2 {
		t.Fatalf("Put made %d PutObject attempts; want 1", n-1)
	}
	_, err = svc.Get(ctx, connect.NewRequest(&blobv1alpha1.BlobGetRequest{Path: "t"}))
	reasonOf(t, err, connect.CodeUnavailable, "engine")
	if n := gets.Load(); n != 3 {
		t.Fatalf("Get made %d GetObject attempts; want the client's 3", n)
	}
}

// Only NoSuchKey is an absent object. A bucket that is not there is a failure of the store on every call, unavailable / engine, never
// not_found / absent or aborted / version: a wrong bucket never reads as an empty store.
func TestAMissingBucketIsAFailureNotAnEmptyStore(t *testing.T) {
	r := start(t, s3.Options{Bucket: "no-such-bucket", Pointers: []string{"head"}})
	_, err := r.c.Get(context.Background(), connect.NewRequest(&blobv1alpha1.BlobGetRequest{Path: "log/head"}))
	reasonOf(t, err, connect.CodeUnavailable, "engine")
	_, err = r.put("log/head", []byte("c1"), s3.Tag([]byte("c0")))
	reasonOf(t, err, connect.CodeUnavailable, "engine")
	_, err = r.put("log/head", []byte("c1"), "")
	reasonOf(t, err, connect.CodeUnavailable, "engine")
	_, err = r.create("log/tile", []byte("x"))
	reasonOf(t, err, connect.CodeUnavailable, "engine")
	_, err = r.c.List(context.Background(), connect.NewRequest(&blobv1alpha1.BlobListRequest{Prefix: "log/"}))
	reasonOf(t, err, connect.CodeUnavailable, "engine")
}

// An endpoint that answers 404 with no S3 error (a wrong endpoint, a proxy) is a failure of the store, not an absent object.
func TestAWrongEndpointIsAFailureNotAnEmptyStore(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	defer srv.Close()
	svc, err := s3.New(s3.Options{S3: client(srv.URL), Bucket: bucket, Pointers: []string{"head"}})
	if err != nil {
		t.Fatal(err)
	}
	_, err = svc.Get(context.Background(), connect.NewRequest(&blobv1alpha1.BlobGetRequest{Path: "log/head"}))
	reasonOf(t, err, connect.CodeUnavailable, "engine")
	_, err = svc.Put(context.Background(), connect.NewRequest(&blobv1alpha1.PutRequest{Path: "log/head", Data: []byte("c1"), IfMatch: s3.Tag([]byte("c0"))}))
	reasonOf(t, err, connect.CodeUnavailable, "engine")
}

// Between the read and the replace of a pointer: a key that went away is aborted / version (S3's NoSuchKey to the If-Match), a bucket
// that went away is unavailable / engine (NoSuchBucket).
func TestWhatGoesAwayBeforeTheReplace(t *testing.T) {
	r := start(t, s3.Options{Pointers: []string{"head"}})
	t1, err := r.put("log/head", []byte("c1"), "")
	if err != nil {
		t.Fatal(err)
	}
	r.fake.BeforePut = func(b, k string) { r.fake.Delete(b, k) }
	_, err = r.put("log/head", []byte("c2"), t1)
	reasonOf(t, err, connect.CodeAborted, "version")

	r.fake.BeforePut = nil
	if _, err := r.put("log/head", []byte("c1"), ""); err != nil {
		t.Fatal(err)
	}
	r.fake.BeforePut = func(b, _ string) { r.fake.DeleteBucket(b) }
	_, err = r.put("log/head", []byte("c2"), t1)
	reasonOf(t, err, connect.CodeUnavailable, "engine")
}

// With a KMS key named, every write of Create and Put asks for SSE-KMS with that key; with none, no write sends an encryption header and
// the bucket's default applies. The port's tag is the SHA-384 of the bytes either way, and the replace of a pointer works on the ETag S3
// answers for an encrypted object, which is not the MD5 of its bytes.
func TestTheKMSKeyIsSentOnEveryWriteAndOnlyWhenNamed(t *testing.T) {
	const key = "arn:aws:kms:eu-west-1:111122223333:key/0000aaaa-bb11-cc22-dd33-eeeeee444444"
	for _, kms := range []string{key, ""} {
		r := start(t, s3.Options{Pointers: []string{"head"}, SSEKMSKeyID: kms})
		created, err := r.create("log/tile", []byte("x"))
		if err != nil || created != s3.Tag([]byte("x")) {
			t.Fatalf("create = %q, %v", created, err)
		}
		if _, err := r.put("log/head", []byte("c1"), ""); err != nil {
			t.Fatal(err)
		}
		checkEncryption(t, r, "log/tile", kms)
		checkEncryption(t, r, "log/head", kms)
		t2, err := r.put("log/head", []byte("c2"), s3.Tag([]byte("c1")))
		if err != nil || t2 != s3.Tag([]byte("c2")) {
			t.Fatalf("kms %q: put under the tag = %q, %v", kms, t2, err)
		}
		checkEncryption(t, r, "log/head", kms)
		if r.fake.Puts() != 3 {
			t.Fatalf("kms %q: %d writes", kms, r.fake.Puts())
		}
	}
}

func checkEncryption(t *testing.T, r *rig, key, kms string) {
	t.Helper()
	sse, gotKey, found := r.fake.Encryption(bucket, key)
	want := ""
	if kms != "" {
		want = "aws:kms"
	}
	if !found || sse != want || gotKey != kms {
		t.Fatalf("the write of %s sent encryption %q with key %q (found %v); want %q with key %q", key, sse, gotKey, found, want, kms)
	}
}

func TestOptions(t *testing.T) {
	c := client("http://127.0.0.1:1")
	for name, o := range map[string]s3.Options{
		"no client":           {Bucket: bucket},
		"no bucket":           {S3: c},
		"a prefix without /":  {S3: c, Bucket: bucket, Prefix: "logs"},
		"a dot prefix":        {S3: c, Bucket: bucket, Prefix: "../"},
		"a pointer with /":    {S3: c, Bucket: bucket, Pointers: []string{"a/b"}},
		"an empty pointer":    {S3: c, Bucket: bucket, Pointers: []string{""}},
		"a dot pointer":       {S3: c, Bucket: bucket, Pointers: []string{".x"}},
		"a negative bound":    {S3: c, Bucket: bucket, ObjectMax: -1},
		"too many pointers":   {S3: c, Bucket: bucket, Pointers: make([]string, s3.PointersMax+1)},
		"a KMS key in blanks": {S3: c, Bucket: bucket, SSEKMSKeyID: " alias/k"},
		"a KMS key with a NL": {S3: c, Bucket: bucket, SSEKMSKeyID: "alias/k\nx"},
	} {
		if _, err := s3.New(o); !errors.Is(err, s3.ErrOptions) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// Against a real S3-compatible server when the conformance run gives one (ATOOM_S3_ENDPOINT, a bucket that exists, path style): the
// conditional writes are the server's, not the fake's.
func TestAgainstARealServer(t *testing.T) {
	url, b := os.Getenv("ATOOM_S3_ENDPOINT"), os.Getenv("ATOOM_S3_BUCKET")
	if url == "" || b == "" {
		t.Skip("no S3-compatible server (ATOOM_S3_ENDPOINT, ATOOM_S3_BUCKET)")
	}
	c := awss3.New(awss3.Options{
		Region: "us-east-1", BaseEndpoint: aws.String(url), UsePathStyle: true,
		Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
			return aws.Credentials{AccessKeyID: os.Getenv("AWS_ACCESS_KEY_ID"), SecretAccessKey: os.Getenv("AWS_SECRET_ACCESS_KEY")}, nil
		}),
		RequestChecksumCalculation: aws.RequestChecksumCalculationWhenRequired,
		ResponseChecksumValidation: aws.ResponseChecksumValidationWhenRequired,
	})
	svc, err := s3.New(s3.Options{S3: c, Bucket: b, Prefix: fmt.Sprintf("go-test-%d/", os.Getpid()), Pointers: []string{"head"}})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := svc.Create(ctx, connect.NewRequest(&blobv1alpha1.CreateRequest{Path: "t", Data: []byte("1")})); err != nil {
		t.Fatal(err)
	}
	_, err = svc.Create(ctx, connect.NewRequest(&blobv1alpha1.CreateRequest{Path: "t", Data: []byte("2")}))
	reasonOf(t, err, connect.CodeAlreadyExists, "taken")
	res, err := svc.Put(ctx, connect.NewRequest(&blobv1alpha1.PutRequest{Path: "x/head", Data: []byte("c1")}))
	if err != nil {
		t.Fatal(err)
	}
	t1 := res.Msg.GetEtag()
	if _, err := svc.Put(ctx, connect.NewRequest(&blobv1alpha1.PutRequest{Path: "x/head", Data: []byte("c2"), IfMatch: t1})); err != nil {
		t.Fatal(err)
	}
	_, err = svc.Put(ctx, connect.NewRequest(&blobv1alpha1.PutRequest{Path: "x/head", Data: []byte("c3"), IfMatch: t1}))
	reasonOf(t, err, connect.CodeAborted, "version")
}
