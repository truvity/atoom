package dynamodb_test

// The tests of this file need no DynamoDB Local. A fake of DynamoDB's JSON protocol (awsJson1_0, X-Amz-Target
// DynamoDB_20120810.<Operation>), scripted by each test, stands behind a client of the real AWS SDK with its standard retryer (three
// attempts, no wait between them), as a host builds one. The fake can apply a write and lose its answer, as a connection that drops after
// DynamoDB applied a request does, so that the SDK sends the request again on its own. Whatever the SDK did, the driver must never answer a
// write it cannot know the outcome of as refused (aborted/version, resource_exhausted/ceiling): such an answer says nothing was written.

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"log/slog"
	"math"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/ratelimit"
	"github.com/aws/aws-sdk-go-v2/aws/retry"
	awsdynamodb "github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/truvity/atoom/store/dynamodb"
	storev1alpha1 "github.com/truvity/atoom/store/gen/atoom/store/v1alpha1"
	"github.com/truvity/atoom/store/gen/atoom/store/v1alpha1/storev1alpha1connect"
)

const fakeTable = "atoom-fake"

// reply is what the fake answers to one request: an HTTP status and a JSON body.
type reply struct {
	status int
	body   any
}

// ddbFake answers each request with what the test's handler says, one request at a time, and counts the requests by operation.
type ddbFake struct {
	mu     sync.Mutex
	handle func(op string, in map[string]json.RawMessage) reply
	calls  map[string]int
}

func (f *ddbFake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	op := strings.TrimPrefix(r.Header.Get("X-Amz-Target"), "DynamoDB_20120810.")
	var in map[string]json.RawMessage
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	f.mu.Lock()
	f.calls[op]++
	out := f.handle(op, in)
	f.mu.Unlock()
	w.Header().Set("Content-Type", "application/x-amz-json-1.0")
	w.WriteHeader(out.status)
	_ = json.NewEncoder(w).Encode(out.body)
}

func (f *ddbFake) count(op string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls[op]
}

// ok is a success with a body; failure is an error of DynamoDB with its code and the members the error carries.
func ok(body any) reply { return reply{http.StatusOK, body} }

func failure(status int, code string, members map[string]any) reply {
	body := map[string]any{"__type": "com.amazonaws.dynamodb.v20120810#" + code, "message": code}
	for k, v := range members {
		body[k] = v
	}
	return reply{status, body}
}

// lostAnswer is what a client sees when DynamoDB applied a request and the answer did not come back: an error the SDK retries.
func lostAnswer() reply { return failure(http.StatusInternalServerError, "InternalServerError", nil) }

// fakeItem is an item of the table in DynamoDB's JSON: the key, the version, an empty value and, when not 0, the counter.
func fakeItem(key string, version, counter int64) json.RawMessage {
	m := map[string]any{
		"pk":  map[string]string{"B": base64.StdEncoding.EncodeToString([]byte{0x01})},
		"sk":  map[string]string{"B": base64.StdEncoding.EncodeToString([]byte(key))},
		"v":   map[string]string{"N": strconv.FormatInt(version, 10)},
		"val": map[string]string{"B": ""},
	}
	if counter != 0 {
		m["c"] = map[string]string{"N": strconv.FormatInt(counter, 10)}
	}
	b, _ := json.Marshal(m)
	return b
}

// batchGet answers a BatchGetItem with the items given (none when nil).
func batchGet(items ...json.RawMessage) reply {
	found := []json.RawMessage{}
	for _, it := range items {
		if it != nil {
			found = append(found, it)
		}
	}
	return ok(map[string]any{"Responses": map[string]any{fakeTable: found}, "UnprocessedKeys": map[string]any{}})
}

// number reads a number of an attribute map in DynamoDB's JSON, such as ExpressionAttributeValues or an Item.
func number(t *testing.T, raw json.RawMessage, name string) string {
	t.Helper()
	var m map[string]map[string]string
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("decode %s: %v", raw, err)
	}
	return m[name]["N"]
}

// fakeDriver serves the driver over a client of the real SDK that talks to the fake, and returns the fake and a client of the driver.
func fakeDriver(t *testing.T, handle func(op string, in map[string]json.RawMessage) reply) (*ddbFake, storev1alpha1connect.ItemServiceClient) {
	t.Helper()
	f := &ddbFake{handle: handle, calls: map[string]int{}}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	api := awsdynamodb.New(awsdynamodb.Options{
		Region:       "us-east-1",
		BaseEndpoint: aws.String(srv.URL),
		HTTPClient:   srv.Client(),
		Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
			return aws.Credentials{AccessKeyID: "placeholder", SecretAccessKey: "placeholder"}, nil
		}),
		Retryer: retry.NewStandard(func(o *retry.StandardOptions) {
			o.MaxAttempts = 3
			o.Backoff = retry.BackoffDelayerFunc(func(int, error) (time.Duration, error) { return 0, nil })
			o.RateLimiter = ratelimit.None
		}),
	})
	svc, err := dynamodb.New(dynamodb.Options{DynamoDB: api, Table: fakeTable, Logger: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.Handle(svc.Handler())
	front := httptest.NewServer(mux)
	t.Cleanup(front.Close)
	return f, storev1alpha1connect.NewItemServiceClient(front.Client(), front.URL)
}

// A single conditional write that DynamoDB applied and whose answer was lost: the SDK sends it again and the second attempt fails its
// condition on the item the first one wrote. The driver used to take that failure for a lost race, read its own write, and answer the
// caller's condition as failed (aborted/version), which says nothing was written. It must answer unavailable, and send the write once.
func TestASingleWriteWhoseAnswerIsLostIsUnavailableNotRefused(t *testing.T) {
	for _, tc := range []struct {
		name string
		op   string
		held json.RawMessage // the item the fake holds at the start
		req  *storev1alpha1.TransactRequest
	}{
		{
			name: "a create",
			op:   "PutItem",
			req:  &storev1alpha1.TransactRequest{Conditions: []*storev1alpha1.Condition{absent("a/1")}, Puts: []*storev1alpha1.Put{put("a/1", "v")}},
		},
		{
			name: "a delete at a version",
			op:   "DeleteItem",
			held: fakeItem("a/1", 1, 0),
			req: &storev1alpha1.TransactRequest{
				Conditions: []*storev1alpha1.Condition{atVersion("a/1", 1)},
				Deletes:    []*storev1alpha1.Delete{{Key: []byte("a/1")}},
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			held := tc.held
			f, c := fakeDriver(t, func(op string, in map[string]json.RawMessage) reply {
				switch op {
				case "BatchGetItem":
					return batchGet(held)
				case "PutItem":
					if held != nil {
						return failure(http.StatusBadRequest, "ConditionalCheckFailedException", nil)
					}
					held = in["Item"]
					return lostAnswer()
				case "DeleteItem":
					if held == nil {
						return failure(http.StatusBadRequest, "ConditionalCheckFailedException", nil)
					}
					held = nil
					return lostAnswer()
				}
				t.Errorf("unexpected %s", op)
				return failure(http.StatusBadRequest, "ValidationException", nil)
			})
			_, err := c.Transact(context.Background(), connect.NewRequest(tc.req))
			wantRefusal(t, err, connect.CodeUnavailable, "engine")
			if n := f.count(tc.op); n != 1 {
				t.Fatalf("%s was sent %d times; a write whose answer may be lost is sent once", tc.op, n)
			}
		})
	}
}

// A throttled single write was not applied, so the SDK may send it again: the fix above must not cost a host its retries of a throttle.
func TestAThrottledSingleWriteIsStillRetried(t *testing.T) {
	var held json.RawMessage
	throttled := false
	f, c := fakeDriver(t, func(op string, in map[string]json.RawMessage) reply {
		switch op {
		case "BatchGetItem":
			return batchGet(held)
		case "PutItem":
			if !throttled {
				throttled = true
				return failure(http.StatusBadRequest, "ProvisionedThroughputExceededException", nil)
			}
			held = in["Item"]
			return ok(map[string]any{})
		}
		return failure(http.StatusBadRequest, "ValidationException", nil)
	})
	res, err := c.Transact(context.Background(), connect.NewRequest(&storev1alpha1.TransactRequest{
		Conditions: []*storev1alpha1.Condition{absent("a/1")}, Puts: []*storev1alpha1.Put{put("a/1", "v")},
	}))
	if err != nil {
		t.Fatalf("a throttle and then a success: %v", err)
	}
	if v := res.Msg.GetItems()[0].GetVersion(); v != 1 {
		t.Fatalf("version %d, want 1", v)
	}
	if n := f.count("PutItem"); n != 2 {
		t.Fatalf("PutItem was sent %d times, want 2 (the throttled one and its retry)", n)
	}
}

// transactToken is the ClientRequestToken of a TransactWriteItems request, and the item its first put writes.
func transactToken(t *testing.T, in map[string]json.RawMessage) (string, json.RawMessage) {
	t.Helper()
	var token string
	if err := json.Unmarshal(in["ClientRequestToken"], &token); err != nil {
		t.Errorf("a TransactWriteItems without a ClientRequestToken: %v", err)
	}
	var items []struct {
		Put *struct {
			Item json.RawMessage
		}
	}
	if err := json.Unmarshal(in["TransactItems"], &items); err != nil || len(items) == 0 || items[0].Put == nil {
		t.Errorf("a TransactWriteItems that does not start with a put: %v", err)
		return token, nil
	}
	return token, items[0].Put.Item
}

// A transaction that DynamoDB still has in progress has an outcome no one knows yet. The driver used to take it for a lost race, read
// before it committed, and plan the request again under a new token; the first transaction then committed, the new one failed its
// condition on it, and the driver answered aborted/version for a write it had made. It must send the same transaction again, under the
// same token, and answer what DynamoDB says of it.
func TestATransactionInProgressIsSentAgainWithItsToken(t *testing.T) {
	var held, firstItem json.RawMessage
	var first string
	sends := 0
	tokens := map[string]bool{}
	f, c := fakeDriver(t, func(op string, in map[string]json.RawMessage) reply {
		switch op {
		case "BatchGetItem":
			return batchGet(held)
		case "TransactWriteItems":
			token, item := transactToken(t, in)
			tokens[token] = true
			switch {
			case first == "":
				first, firstItem, sends = token, item, 1
				return failure(http.StatusBadRequest, "TransactionInProgressException", nil)
			case token == first && held != nil:
				return ok(map[string]any{}) // the token's transaction committed: a repeat of it succeeds and writes nothing
			case token == first:
				sends++
				if sends <= 3 {
					return failure(http.StatusBadRequest, "TransactionInProgressException", nil)
				}
				held = firstItem
				return ok(map[string]any{})
			default:
				// Another transaction of the same writes: the first commits meanwhile, and this one fails its condition on it.
				held = firstItem
				return failure(http.StatusBadRequest, "TransactionCanceledException", map[string]any{
					"CancellationReasons": []map[string]string{{"Code": "ConditionalCheckFailed"}, {"Code": "None"}},
				})
			}
		}
		t.Errorf("unexpected %s", op)
		return failure(http.StatusBadRequest, "ValidationException", nil)
	})
	res, err := c.Transact(context.Background(), connect.NewRequest(&storev1alpha1.TransactRequest{
		Conditions: []*storev1alpha1.Condition{absent("a/1")}, Puts: []*storev1alpha1.Put{put("a/1", "v", [2]string{"by", "x"})},
	}))
	if err != nil {
		t.Fatalf("the transaction committed; got %v", err)
	}
	if v := res.Msg.GetItems()[0].GetVersion(); v != 1 {
		t.Fatalf("version %d, want 1", v)
	}
	if len(tokens) != 1 {
		t.Fatalf("%d tokens were sent; a transaction in progress is sent again with its own", len(tokens))
	}
	if n := f.count("TransactWriteItems"); n < 4 {
		t.Fatalf("TransactWriteItems was sent %d times, want at least 4", n)
	}
}

// A transaction that stays in progress has an outcome the driver cannot know: unavailable, and never a plan under another token.
func TestATransactionThatStaysInProgressIsUnavailable(t *testing.T) {
	tokens := map[string]bool{}
	_, c := fakeDriver(t, func(op string, in map[string]json.RawMessage) reply {
		switch op {
		case "BatchGetItem":
			return batchGet()
		case "TransactWriteItems":
			token, _ := transactToken(t, in)
			tokens[token] = true
			return failure(http.StatusBadRequest, "TransactionInProgressException", nil)
		}
		return failure(http.StatusBadRequest, "ValidationException", nil)
	})
	_, err := c.Transact(context.Background(), connect.NewRequest(&storev1alpha1.TransactRequest{
		Conditions: []*storev1alpha1.Condition{absent("a/1")}, Puts: []*storev1alpha1.Put{put("a/1", "v", [2]string{"by", "x"})},
	}))
	wantRefusal(t, err, connect.CodeUnavailable, "engine")
	if len(tokens) != 1 {
		t.Fatalf("%d tokens were sent; the outcome of the first is unknown, so no other may be planned", len(tokens))
	}
}

// An add with no idempotency key that DynamoDB applied and whose answer was lost: the SDK used to send it again, and the second attempt
// either counted it twice or failed the ceiling on the first one's count and was answered resource_exhausted/ceiling, which says nothing
// was written. The driver must answer unavailable, and the add is applied once.
func TestAnAddWhoseAnswerIsLostIsUnavailableAndCountedOnce(t *testing.T) {
	for _, tc := range []struct {
		name    string
		ceiling int64
	}{
		{"the retry would fail the ceiling", 1},
		{"the retry would count again", 10},
	} {
		t.Run(tc.name, func(t *testing.T) {
			counter, version, applied := int64(0), int64(1), 0
			f, c := fakeDriver(t, func(op string, in map[string]json.RawMessage) reply {
				if op != "UpdateItem" {
					t.Errorf("unexpected %s", op)
					return failure(http.StatusBadRequest, "ValidationException", nil)
				}
				values := in["ExpressionAttributeValues"]
				most, _ := strconv.ParseInt(number(t, values, ":most"), 10, 64)
				delta, _ := strconv.ParseInt(number(t, values, ":d"), 10, 64)
				if counter > most {
					return failure(http.StatusBadRequest, "ConditionalCheckFailedException", map[string]any{"Item": fakeItem("c/1", version, counter)})
				}
				counter, version = counter+delta, version+1
				applied++
				if applied == 1 {
					return lostAnswer()
				}
				return ok(map[string]any{"Attributes": map[string]any{
					"c": map[string]string{"N": strconv.FormatInt(counter, 10)}, "v": map[string]string{"N": strconv.FormatInt(version, 10)},
				}})
			})
			_, err := c.Add(context.Background(), connect.NewRequest(&storev1alpha1.AddRequest{Key: []byte("c/1"), Delta: 1, Ceiling: tc.ceiling}))
			wantRefusal(t, err, connect.CodeUnavailable, "engine")
			if applied != 1 || counter != 1 {
				t.Fatalf("the add was applied %d times, counter %d; want once, 1", applied, counter)
			}
			if n := f.count("UpdateItem"); n != 1 {
				t.Fatalf("UpdateItem was sent %d times, want once", n)
			}
		})
	}
}

// An expiry beyond what milliseconds in 64 bits hold saturates, as rules::ts_to_ms of the Rust engines does, and the answer is the
// expiry the table keeps. The driver used to wrap: a far-future expiry was stored in the past, so the item was absent at once, and the
// answer echoed an expiry the table did not hold.
func TestAnExpiryOutOfRangeSaturatesAndIsAnsweredAsStored(t *testing.T) {
	for _, tc := range []struct {
		name     string
		in       *timestamppb.Timestamp
		exp, ttl string
		seconds  int64
		nanos    int32
	}{
		{"far future", &timestamppb.Timestamp{Seconds: math.MaxInt64/1000 + 1}, "9223372036854775807", "9223372036854776", math.MaxInt64 / 1000, 807_000_000},
		{"far past", &timestamppb.Timestamp{Seconds: math.MinInt64/1000 - 1}, "-9223372036854775808", "0", math.MinInt64/1000 - 1, 192_000_000},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var held json.RawMessage
			_, c := fakeDriver(t, func(op string, in map[string]json.RawMessage) reply {
				switch op {
				case "BatchGetItem":
					return batchGet()
				case "PutItem":
					held = in["Item"]
					return ok(map[string]any{})
				}
				return failure(http.StatusBadRequest, "ValidationException", nil)
			})
			p := put("e/1", "v")
			p.ExpiresAt = tc.in
			res, err := c.Transact(context.Background(), connect.NewRequest(&storev1alpha1.TransactRequest{Puts: []*storev1alpha1.Put{p}}))
			if err != nil {
				t.Fatal(err)
			}
			if got := number(t, held, "exp"); got != tc.exp {
				t.Errorf("stored expiry %s ms, want %s", got, tc.exp)
			}
			if got := number(t, held, "ttl"); got != tc.ttl {
				t.Errorf("stored time to live %s s, want %s", got, tc.ttl)
			}
			got := res.Msg.GetItems()[0].GetExpiresAt()
			if got.GetSeconds() != tc.seconds || got.GetNanos() != tc.nanos {
				t.Errorf("answered expiry %d s %d ns, want %d s %d ns (the stored one)", got.GetSeconds(), got.GetNanos(), tc.seconds, tc.nanos)
			}
		})
	}
}
