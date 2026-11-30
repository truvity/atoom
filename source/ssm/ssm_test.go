package ssm_test

// The tests of the driver run through the real AWS SDK client of Parameter Store, talking to a fake of it over HTTP (internal/ssmfake), and
// through the driver's Connect handler on an in-memory transport, as a Go consumer links it. No AWS account and no network are used. The
// conformance kit of the source port runs against the thin main over the same fake (tools/scripts/conformance-source.sh).

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	awsssm "github.com/aws/aws-sdk-go-v2/service/ssm"

	"github.com/truvity/atoom/common/call"
	"github.com/truvity/atoom/common/refusal"
	sourcev1alpha1 "github.com/truvity/atoom/source/gen/atoom/source/v1alpha1"
	"github.com/truvity/atoom/source/gen/atoom/source/v1alpha1/sourcev1alpha1connect"
	"github.com/truvity/atoom/source/ssm"
	"github.com/truvity/atoom/source/ssm/internal/ssmfake"
)

const path = "/example/devel"

type rig struct {
	fake   *ssmfake.Fake
	client sourcev1alpha1connect.SourceServiceClient
	svc    *ssm.Service
}

// start serves the driver over a fake with the options opts (the client is filled in) on an in-memory transport.
func start(t *testing.T, opts ssm.Options) *rig {
	t.Helper()
	f := ssmfake.New()
	api, stop := f.Serve()
	t.Cleanup(stop)
	opts.SSM = api
	svc, err := ssm.New(opts)
	if err != nil {
		t.Fatal(err)
	}
	p, h := svc.Handler()
	return &rig{fake: f, svc: svc, client: sourcev1alpha1connect.NewSourceServiceClient(inMemory(t, p, h), "http://source", call.ClientOptions()...)}
}

func (r *rig) read(name, held string) (*sourcev1alpha1.ReadResponse, error) {
	res, err := r.client.Read(context.Background(), connect.NewRequest(&sourcev1alpha1.ReadRequest{Name: name, IfNoneMatch: held}))
	if err != nil {
		return nil, err
	}
	return res.Msg, nil
}

func wantRefusal(t *testing.T, err error, code connect.Code, reason string) {
	t.Helper()
	if connect.CodeOf(err) != code {
		t.Fatalf("code %v (%v), want %v", connect.CodeOf(err), err, code)
	}
	if got, _ := refusal.Reason(err); got != reason {
		t.Fatalf("reason %q, want %q", got, reason)
	}
	if reason != "engine" {
		if field, _ := refusal.FieldPath(err); field != "name" {
			t.Fatalf("field %q, want name", field)
		}
	}
}

func TestCapabilitiesSaysNoneAndWatchIsUnimplemented(t *testing.T) {
	r := start(t, ssm.Options{Path: path})
	res, err := r.client.Capabilities(context.Background(), connect.NewRequest(&sourcev1alpha1.CapabilitiesRequest{}))
	if err != nil || res.Msg.GetWatch() != sourcev1alpha1.Watch_NONE {
		t.Fatalf("capabilities: %v %v, want NONE", res, err)
	}
	stream, err := r.client.Watch(context.Background(), connect.NewRequest(&sourcev1alpha1.SourceWatchRequest{Name: "site"}))
	if err == nil {
		for stream.Receive() {
			t.Fatal("a watch said something")
		}
		err = stream.Err()
	}
	wantRefusal(t, err, connect.CodeUnimplemented, "rule")
}

// A SecureString is read decrypted, below the path; the label is the version and the time, never the value; a read at the label held is
// unchanged.
func TestASecureStringIsReadDecryptedWithItsLabel(t *testing.T) {
	r := start(t, ssm.Options{Path: path + "/"}) // a "/" at the end of the path is dropped
	secret := "client-secret-0001"
	r.fake.Put(path+"/upstream-workforce", ssmfake.SecureString, secret)

	first, err := r.read("upstream-workforce", "")
	if err != nil || string(first.GetData()) != secret || first.GetUnchanged() {
		t.Fatalf("first read: %v %v", first, err)
	}
	if r.fake.Undecrypted() != 0 {
		t.Fatal("the driver asked for a SecureString without decryption")
	}
	if v := first.GetVersion(); !strings.HasPrefix(v, "1.") || strings.Contains(v, secret) {
		t.Fatalf("label %q, want 1.<time>", v)
	}
	if first.GetPollAfter() != nil {
		t.Fatalf("poll_after %v from a source that is not polled", first.GetPollAfter())
	}
	again, err := r.read("upstream-workforce", "")
	if err != nil || again.GetVersion() != first.GetVersion() {
		t.Fatalf("second read: %v %v, want the same label", again, err)
	}
	held, err := r.read("upstream-workforce", first.GetVersion())
	if err != nil || !held.GetUnchanged() || len(held.GetData()) != 0 || held.GetVersion() != first.GetVersion() {
		t.Fatalf("read at the label held: %v %v", held, err)
	}
	other, err := r.read("upstream-workforce", "another")
	if err != nil || other.GetUnchanged() || string(other.GetData()) != secret {
		t.Fatalf("read at another label: %v %v", other, err)
	}
}

// A String and a StringList are read as they are.
func TestPlainParametersAreReadAsTheyAre(t *testing.T) {
	r := start(t, ssm.Options{Path: path})
	r.fake.Put(path+"/region", ssmfake.String, "eu-central-1")
	r.fake.Put(path+"/zones", ssmfake.StringList, "a,b,c")
	for name, want := range map[string]string{"region": "eu-central-1", "zones": "a,b,c"} {
		res, err := r.read(name, "")
		if err != nil || string(res.GetData()) != want {
			t.Fatalf("%s: %v %v", name, res, err)
		}
	}
}

// Every read asks Parameter Store; a new write moves the label, and so does a parameter that is deleted and made anew at version 1 again.
func TestTheLabelMovesWithEveryWrite(t *testing.T) {
	r := start(t, ssm.Options{Path: path})
	r.fake.Put(path+"/site", ssmfake.String, "one")
	first, err := r.read("site", "")
	if err != nil {
		t.Fatal(err)
	}
	r.fake.Put(path+"/site", ssmfake.String, "two")
	second, err := r.read("site", first.GetVersion())
	if err != nil || second.GetUnchanged() || string(second.GetData()) != "two" || !strings.HasPrefix(second.GetVersion(), "2.") {
		t.Fatalf("read after a write: %v %v", second, err)
	}
	r.fake.Delete(path + "/site")
	_, err = r.read("site", "")
	wantRefusal(t, err, connect.CodeNotFound, "absent")
	r.fake.Put(path+"/site", ssmfake.String, "one")
	third, err := r.read("site", first.GetVersion())
	if err != nil || third.GetUnchanged() || !strings.HasPrefix(third.GetVersion(), "1.") || third.GetVersion() == first.GetVersion() {
		t.Fatalf("read of a parameter made anew: %v %v, want version 1 with a label of its own", third, err)
	}
	if n := r.fake.Calls(); n != 4 {
		t.Fatalf("%d calls, want one for each read", n)
	}
}

// Without a path a name is a top-level parameter; a mapped name reads its own parameter.
func TestANameMapsToAParameter(t *testing.T) {
	r := start(t, ssm.Options{Parameters: map[string]string{"site": "/other/hierarchy/Site_File"}})
	r.fake.Put("token", ssmfake.SecureString, "top")
	r.fake.Put("/other/hierarchy/Site_File", ssmfake.String, "mapped")
	r.fake.Put("site", ssmfake.String, "not this one")
	if res, err := r.read("token", ""); err != nil || string(res.GetData()) != "top" {
		t.Fatalf("token: %v %v", res, err)
	}
	if res, err := r.read("site", ""); err != nil || string(res.GetData()) != "mapped" {
		t.Fatalf("site: %v %v, want the mapped parameter", res, err)
	}
	if got := r.svc.Parameter("token"); got != "token" {
		t.Fatalf("Parameter(token) = %q", got)
	}
	withPath := start(t, ssm.Options{Path: path})
	if got := withPath.svc.Parameter("token"); got != path+"/token" {
		t.Fatalf("Parameter(token) below %s = %q", path, got)
	}
}

func TestEveryRefusalNamesAReason(t *testing.T) {
	r := start(t, ssm.Options{Path: path})
	for _, bad := range []string{"", "../x", "a/b", "a\x00b", "Upper", "1st", strings.Repeat("a", 64), "a.b", "a_b"} {
		_, err := r.read(bad, "")
		wantRefusal(t, err, connect.CodeInvalidArgument, "schema")
	}
	if n := r.fake.Calls(); n != 0 {
		t.Fatalf("a malformed name reached Parameter Store (%d calls)", n)
	}
	_, err := r.read("nothing", "")
	wantRefusal(t, err, connect.CodeNotFound, "absent")

	// Over the limit (only a fake holds such a value), and at it.
	r.fake.Put(path+"/large", ssmfake.String, strings.Repeat("x", ssm.ValueMax+1))
	_, err = r.read("large", "")
	wantRefusal(t, err, connect.CodeFailedPrecondition, "bound")
	r.fake.Put(path+"/limit", ssmfake.String, strings.Repeat("x", ssm.ValueMax))
	if res, err := r.read("limit", ""); err != nil || len(res.GetData()) != ssm.ValueMax {
		t.Fatalf("a value at the limit: %v", err)
	}
}

// A failure of Parameter Store (or of KMS behind it, or of IAM) is unavailable/engine, and its text stays out of the answer; the next read
// recovers.
func TestAFailureOfParameterStoreIsEngineAndTheNextReadRecovers(t *testing.T) {
	for _, errType := range []string{"InternalServerError", "ThrottlingException", "AccessDeniedException", "InvalidKeyId"} {
		t.Run(errType, func(t *testing.T) {
			r := start(t, ssm.Options{Path: path})
			r.fake.Put(path+"/site", ssmfake.SecureString, "one")
			r.fake.Fail(errType)
			_, err := r.read("site", "")
			wantRefusal(t, err, connect.CodeUnavailable, "engine")
			if strings.Contains(err.Error(), "fake") || strings.Contains(err.Error(), errType) {
				t.Fatalf("the text of Parameter Store reached the caller: %v", err)
			}
			r.fake.Fail("")
			res, err := r.read("site", "")
			if err != nil || string(res.GetData()) != "one" {
				t.Fatalf("read after the failure: %v %v", res, err)
			}
		})
	}
}

func TestTheOptionsAreChecked(t *testing.T) {
	f := ssmfake.New()
	api, stop := f.Serve()
	defer stop()
	for name, opts := range map[string]ssm.Options{
		"no client":               {Path: path},
		"a relative path":         {SSM: api, Path: "example/devel"},
		"only a slash":            {SSM: api, Path: "/"},
		"an empty segment":        {SSM: api, Path: "/example//devel"},
		"a character not allowed": {SSM: api, Path: "/example/dev el"},
		"a path too long":         {SSM: api, Path: "/" + strings.Repeat("a", 900)},
		"a bad mapped name":       {SSM: api, Parameters: map[string]string{"Bad": "/x"}},
		"an empty mapped one":     {SSM: api, Parameters: map[string]string{"site": ""}},
	} {
		if _, err := ssm.New(opts); !errors.Is(err, ssm.ErrOptions) {
			t.Errorf("%s: %v, want ErrOptions", name, err)
		}
	}
	for _, ok := range []string{"", "/a", "/Example/dev_el/x.y-z"} {
		if _, err := ssm.New(ssm.Options{SSM: api, Path: ok}); err != nil {
			t.Errorf("path %q: %v", ok, err)
		}
	}
}

// seen wraps the client and keeps the correlation id of the context of each call, as the driver passes it on.
type seen struct {
	ssm.API
	mu  sync.Mutex
	ids []string
}

func (s *seen) GetParameter(ctx context.Context, in *awsssm.GetParameterInput, opts ...func(*awsssm.Options)) (*awsssm.GetParameterOutput, error) {
	s.mu.Lock()
	s.ids = append(s.ids, call.CorrelationID(ctx))
	s.mu.Unlock()
	return s.API.GetParameter(ctx, in, opts...)
}

// The deadline and the correlation id of the caller reach the driver in process, and the calls it makes to Parameter Store.
func TestTheCallContextReachesTheDriver(t *testing.T) {
	f := ssmfake.New()
	api, stop := f.Serve()
	t.Cleanup(stop)
	f.Put(path+"/site", ssmfake.String, "one")
	w := &seen{API: api}
	svc, err := ssm.New(ssm.Options{SSM: w, Path: path})
	if err != nil {
		t.Fatal(err)
	}
	p, h := svc.Handler()
	c := sourcev1alpha1connect.NewSourceServiceClient(inMemory(t, p, h), "http://source", call.ClientOptions()...)
	ctx, cancel := context.WithTimeout(call.WithCorrelationID(context.Background(), "corr-0001"), 5*time.Second)
	defer cancel()
	res, err := c.Read(ctx, connect.NewRequest(&sourcev1alpha1.ReadRequest{Name: "site"}))
	if err != nil || string(res.Msg.GetData()) != "one" {
		t.Fatalf("read with a deadline and an id: %v %v", res, err)
	}
	if len(w.ids) != 1 || w.ids[0] != "corr-0001" {
		t.Fatalf("the ids Parameter Store was called under: %q, want corr-0001", w.ids)
	}
	ctx, cancel = context.WithTimeout(context.Background(), time.Nanosecond)
	defer cancel()
	<-ctx.Done()
	if _, err := c.Read(ctx, connect.NewRequest(&sourcev1alpha1.ReadRequest{Name: "site"})); connect.CodeOf(err) != connect.CodeDeadlineExceeded {
		t.Fatalf("a read past its deadline: %v", err)
	}
}
