package awskms_test

import (
	"context"
	"net/http"
	"sync/atomic"
	"testing"

	"connectrpc.com/connect"
	"github.com/aws/aws-sdk-go-v2/aws"
	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/smithy-go"
	smithyhttp "github.com/aws/smithy-go/transport/http"

	"github.com/truvity/atoom/key/awskms"
	"github.com/truvity/atoom/key/awskms/internal/kmsfake"
	keyv1alpha1 "github.com/truvity/atoom/key/gen/atoom/key/v1alpha1"
	"github.com/truvity/atoom/key/requestid"
)

// STS refusing to refresh the credentials, inside a KMS call, is not KMS denying the call: it is not reported as denied, and the request id
// of STS's answer is not given as KMS's.
func TestAnAccessDenialOfSTSIsNotReportedAsKMSs(t *testing.T) {
	f := kmsfake.New()
	var refuse atomic.Bool
	o := kmsClient(t, f).Options()
	good := o.Credentials
	o.Credentials = aws.CredentialsProviderFunc(func(ctx context.Context) (aws.Credentials, error) {
		if !refuse.Load() {
			return good.Retrieve(ctx)
		}
		return aws.Credentials{}, &smithy.OperationError{
			ServiceID:     "STS",
			OperationName: "AssumeRoleWithWebIdentity",
			Err: &awshttp.ResponseError{
				RequestID: "sts-request",
				ResponseError: &smithyhttp.ResponseError{
					Response: &smithyhttp.Response{Response: &http.Response{StatusCode: http.StatusForbidden}},
					Err:      &smithy.GenericAPIError{Code: "AccessDenied", Message: "not authorized to assume the role"},
				},
			},
		}
	})
	c, _ := start(t, f, awskms.Options{CreateKeys: true, KMS: kms.New(o)})
	ensure(t, c, "token-signing", "ES384")
	refuse.Store(true)
	_, err := c.Sign(context.Background(), connect.NewRequest(&keyv1alpha1.SignRequest{Purpose: "token-signing", Digest: digest384(), Algorithm: "ES384"}))
	want(t, err, connect.CodeInternal, "store")
	if id, ok := requestid.Of(err); ok {
		t.Errorf("the refusal names the request %q, which is not KMS's", id)
	}
}
