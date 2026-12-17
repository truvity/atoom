// Package s3fake is an in-process fake of the part of S3 the blob driver calls, for its tests and its conformance run: PutObject with
// If-None-Match: * and If-Match, GetObject and ListObjectsV2, on path-style URLs (/bucket/key). Objects are kept in memory. The ETag is
// the MD5 of the bytes, quoted, as S3 answers for an object written in one part without KMS; an object written with SSE-KMS gets an ETag
// that is not the MD5 of its bytes, as on S3. The fake records the server-side encryption headers of each write (Encryption) and answers
// them back; it encrypts nothing and calls no KMS. It checks no signature. A test can lose the answer to a write the fake made (AfterPut),
// as a network or a server that fails after S3 committed, and take a bucket away (DeleteBucket).
package s3fake

import (
	"crypto/md5" //nolint:gosec // S3's own ETag of a single-part object, not a security function
	"encoding/hex"
	"encoding/xml"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
)

// Fake is an S3 of one or more buckets in memory. The zero value is not usable: call New.
type Fake struct {
	mu      sync.Mutex
	buckets map[string]map[string]object
	// BeforePut, when set, runs inside a PutObject after its conditions were checked and before the write, with the lock released: a
	// test makes a second write race the first there.
	BeforePut func(bucket, key string)
	// AfterPut, when set, runs after a PutObject wrote, with the lock released, and says what becomes of its answer: a test loses the
	// answer to a write that was made there.
	AfterPut    func(bucket, key string) Loss
	puts        int
	putRequests int
}

// Loss is what becomes of the answer to a PutObject that wrote (Fake.AfterPut).
type Loss int

const (
	// Answered is no loss: the answer goes back.
	Answered Loss = iota
	// Failed keeps the object written and answers 500 InternalError, as a server (or a proxy in front of it) that fails after the
	// commit answers.
	Failed
	// Dropped keeps the object written and closes the connection with no answer, as a network that loses it.
	Dropped
)

// New makes a fake that holds the named buckets, empty.
func New(buckets ...string) *Fake {
	f := &Fake{buckets: map[string]map[string]object{}}
	for _, b := range buckets {
		f.buckets[b] = map[string]object{}
	}
	return f
}

// object is what the fake keeps of one object: its bytes, its ETag and the encryption its write asked for.
type object struct {
	data   []byte
	etag   string
	sse    string // the x-amz-server-side-encryption header of the write: "", "AES256" or "aws:kms"
	kmsKey string // its x-amz-server-side-encryption-aws-kms-key-id header
}

// Headers of the server-side encryption of a PutObject, as S3 names them.
const (
	HeaderSSE       = "X-Amz-Server-Side-Encryption"
	HeaderSSEKMSKey = "X-Amz-Server-Side-Encryption-Aws-Kms-Key-Id"
)

// Encryption is what the write of the object at key sent in the server-side encryption headers: sse is the encryption it asked for
// (empty: none) and kmsKey the KMS key it named (empty: none); found is false for no object.
func (f *Fake) Encryption(bucket, key string) (sse, kmsKey string, found bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	o, ok := f.buckets[bucket][key]
	return o.sse, o.kmsKey, ok
}

// Puts is the number of PutObject calls that wrote.
func (f *Fake) Puts() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.puts
}

// PutRequests is the number of PutObject requests that reached the fake, whether they wrote or not: each attempt of a client counts.
func (f *Fake) PutRequests() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.putRequests
}

// Delete removes the object at key, if any (a test's fixture: the driver never deletes).
func (f *Fake) Delete(bucket, key string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.buckets[bucket], key)
}

// DeleteBucket removes a bucket and its objects: every later call on it is 404 NoSuchBucket.
func (f *Fake) DeleteBucket(bucket string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.buckets, bucket)
}

// Object is the bytes at key, and whether there are any.
func (f *Fake) Object(bucket, key string) ([]byte, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	o, ok := f.buckets[bucket][key]
	return o.data, ok
}

// Set writes an object with no condition (a test's fixture).
func (f *Fake) Set(bucket, key string, data []byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.buckets[bucket][key] = object{data: data, etag: etag(data)}
}

func etag(d []byte) string {
	sum := md5.Sum(d) //nolint:gosec // see the import
	return `"` + hex.EncodeToString(sum[:]) + `"`
}

// kmsETag is the ETag of an object written with SSE-KMS: not the MD5 of its bytes, as on S3.
func kmsETag(d []byte, key string) string {
	return etag(append([]byte("aws:kms\x00"+key+"\x00"), d...))
}

type s3error struct {
	XMLName xml.Name `xml:"Error"`
	Code    string   `xml:"Code"`
	Message string   `xml:"Message"`
}

func fail(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(status)
	_ = xml.NewEncoder(w).Encode(s3error{Code: code, Message: code})
}

// ServeHTTP answers the calls of the driver.
func (f *Fake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimPrefix(r.URL.EscapedPath(), "/")
	bucketName, rawKey, _ := strings.Cut(path, "/")
	key, err := url.PathUnescape(rawKey)
	if err != nil {
		fail(w, http.StatusBadRequest, "InvalidURI")
		return
	}
	f.mu.Lock()
	_, ok := f.buckets[bucketName]
	f.mu.Unlock()
	if !ok {
		fail(w, http.StatusNotFound, "NoSuchBucket")
		return
	}
	switch {
	case r.Method == http.MethodPut && key != "":
		f.put(w, r, bucketName, key)
	case r.Method == http.MethodGet && key != "":
		f.get(w, bucketName, key)
	case r.Method == http.MethodGet && r.URL.Query().Get("list-type") == "2":
		f.list(w, r, bucketName)
	default:
		fail(w, http.StatusNotImplemented, "NotImplemented")
	}
}

func (f *Fake) check(bucket, key, ifNoneMatch, ifMatch string) (int, string) {
	objects, ok := f.buckets[bucket]
	if !ok {
		return http.StatusNotFound, "NoSuchBucket" // taken away between the request's arrival and its write
	}
	old, exists := objects[key]
	switch {
	case ifNoneMatch == "*" && exists:
		return http.StatusPreconditionFailed, "PreconditionFailed"
	case ifNoneMatch != "" && ifNoneMatch != "*":
		return http.StatusNotImplemented, "NotImplemented"
	case ifMatch != "" && !exists:
		return http.StatusNotFound, "NoSuchKey"
	case ifMatch != "" && old.etag != ifMatch:
		return http.StatusPreconditionFailed, "PreconditionFailed"
	}
	return 0, ""
}

func (f *Fake) put(w http.ResponseWriter, r *http.Request, bucket, key string) {
	data, err := io.ReadAll(r.Body)
	if err != nil {
		fail(w, http.StatusBadRequest, "IncompleteBody")
		return
	}
	if r.Header.Get("Content-Encoding") == "aws-chunked" || strings.HasPrefix(r.Header.Get("X-Amz-Content-Sha256"), "STREAMING-") {
		fail(w, http.StatusNotImplemented, "NotImplemented") // the client must send the body plain (checksums when required)
		return
	}
	o := object{data: data, etag: etag(data), sse: r.Header.Get(HeaderSSE), kmsKey: r.Header.Get(HeaderSSEKMSKey)}
	switch {
	case o.sse == "aws:kms":
		o.etag = kmsETag(data, o.kmsKey)
	case o.sse != "" && o.sse != "AES256", o.kmsKey != "":
		fail(w, http.StatusBadRequest, "InvalidArgument") // S3 refuses an unknown algorithm, and a KMS key without aws:kms
		return
	}
	ifNoneMatch, ifMatch := r.Header.Get("If-None-Match"), r.Header.Get("If-Match")
	f.mu.Lock()
	f.putRequests++
	status, code := f.check(bucket, key, ifNoneMatch, ifMatch)
	hook := f.BeforePut
	f.mu.Unlock()
	if status != 0 {
		fail(w, status, code)
		return
	}
	if hook != nil {
		hook(bucket, key)
	}
	f.mu.Lock()
	// The conditions hold again at the write: S3 makes the check and the write one step.
	if status, code := f.check(bucket, key, ifNoneMatch, ifMatch); status != 0 {
		f.mu.Unlock()
		fail(w, status, code)
		return
	}
	f.buckets[bucket][key] = o
	f.puts++
	after := f.AfterPut
	f.mu.Unlock()
	loss := Answered
	if after != nil {
		loss = after(bucket, key)
	}
	switch loss {
	case Failed:
		fail(w, http.StatusInternalServerError, "InternalError")
	case Dropped:
		// Nothing was written to the response: the server closes the connection, and the client reads no answer.
		panic(http.ErrAbortHandler)
	default:
		o.answer(w)
		w.WriteHeader(http.StatusOK)
	}
}

func (f *Fake) get(w http.ResponseWriter, bucket, key string) {
	f.mu.Lock()
	o, ok := f.buckets[bucket][key]
	f.mu.Unlock()
	if !ok {
		fail(w, http.StatusNotFound, "NoSuchKey")
		return
	}
	o.answer(w)
	w.Header().Set("Content-Length", strconv.Itoa(len(o.data)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(o.data)
}

// answer sets the headers S3 answers about an object: its ETag and its encryption.
func (o object) answer(w http.ResponseWriter) {
	w.Header().Set("ETag", o.etag)
	if o.sse != "" {
		w.Header().Set(HeaderSSE, o.sse)
	}
	if o.kmsKey != "" {
		w.Header().Set(HeaderSSEKMSKey, o.kmsKey)
	}
}

type listResult struct {
	XMLName               xml.Name  `xml:"ListBucketResult"`
	Name                  string    `xml:"Name"`
	Prefix                string    `xml:"Prefix"`
	KeyCount              int       `xml:"KeyCount"`
	MaxKeys               int       `xml:"MaxKeys"`
	IsTruncated           bool      `xml:"IsTruncated"`
	Contents              []content `xml:"Contents"`
	NextContinuationToken string    `xml:"NextContinuationToken,omitempty"`
}

type content struct {
	Key  string `xml:"Key"`
	ETag string `xml:"ETag"`
	Size int    `xml:"Size"`
}

func (f *Fake) list(w http.ResponseWriter, r *http.Request, bucket string) {
	q := r.URL.Query()
	prefix, after := q.Get("prefix"), q.Get("start-after")
	if t := q.Get("continuation-token"); t != "" {
		after = t
	}
	maxKeys := 1000
	if m := q.Get("max-keys"); m != "" {
		n, err := strconv.Atoi(m)
		if err != nil || n < 0 {
			fail(w, http.StatusBadRequest, "InvalidArgument")
			return
		}
		maxKeys = min(n, 1000)
	}
	f.mu.Lock()
	var keys []string
	for k := range f.buckets[bucket] {
		if strings.HasPrefix(k, prefix) && k > after {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	res := listResult{Name: bucket, Prefix: prefix, MaxKeys: maxKeys}
	switch {
	case maxKeys == 0:
		res.IsTruncated = len(keys) > 0
		res.NextContinuationToken = after
		keys = nil
	case len(keys) > maxKeys:
		res.IsTruncated = true
		keys = keys[:maxKeys]
		res.NextContinuationToken = keys[len(keys)-1]
	}
	for _, k := range keys {
		o := f.buckets[bucket][k]
		res.Contents = append(res.Contents, content{Key: k, ETag: o.etag, Size: len(o.data)})
	}
	f.mu.Unlock()
	res.KeyCount = len(res.Contents)
	w.Header().Set("Content-Type", "application/xml")
	_, _ = io.WriteString(w, xml.Header)
	_ = xml.NewEncoder(w).Encode(res)
}
