package dynamodb

import (
	"context"
	"errors"
	"net"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsdynamodb "github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/smithy-go"
)

// The driver reads every failed condition of its writes as an answer: a write whose condition failed wrote nothing, so the driver reads
// again (a Transact) or names the bound that held (an Add). That reading is right only if the failure answers the one request that was
// applied or not. The SDK sends a request again on its own after an error it deems retryable, and some of those errors (a 5xx, a timeout,
// a connection that dropped) come after DynamoDB may have applied the request; the condition of the request sent again then fails on the
// driver's own write. So:
//
//   - A single-item write (PutItem, DeleteItem, UpdateItem) carries no idempotency token. The driver lets the SDK send it again only after
//     an answer that says it was not applied (a throttle, a conflict with a transaction, a connection that was never made): see
//     retryUnappliedOnly. Any other error is an outcome the driver cannot know, and it answers unavailable.
//   - A transaction (TransactWriteItems) carries a ClientRequestToken that the driver draws for the plan and keeps across every send of it,
//     the SDK's and its own: DynamoDB answers a repeat of a token whose transaction committed with success and applies it once. See write.

// retryUnappliedOnly is the option of every single-item conditional write: the client's retryer, which may send the write again only after
// an error that says it was not applied.
func retryUnappliedOnly(o *awsdynamodb.Options) {
	if o.Retryer != nil {
		o.Retryer = unappliedOnly{o.Retryer}
	}
}

// unappliedOnly is a retryer that retries what the retryer it wraps retries, and of that only the errors of a request that was not applied.
type unappliedOnly struct{ aws.Retryer }

func (r unappliedOnly) IsErrorRetryable(err error) bool {
	return notApplied(err) && r.Retryer.IsErrorRetryable(err)
}

// GetAttemptToken is the wrapped retryer's (aws.RetryerV2), so that a retryer that limits the rate of attempts still does.
func (r unappliedOnly) GetAttemptToken(ctx context.Context) (func(error) error, error) {
	if v2, ok := r.Retryer.(aws.RetryerV2); ok {
		return v2.GetAttemptToken(ctx)
	}
	return r.GetInitialToken(), nil
}

// notApplied reports an error that DynamoDB answers before it applies a write, or a request that never left: a throttle, a write that
// conflicts with a transaction in progress, a connection that could not be made.
func notApplied(err error) bool {
	var api smithy.APIError
	if errors.As(err, &api) {
		switch api.ErrorCode() {
		case "ProvisionedThroughputExceededException", "RequestLimitExceeded", "ThrottlingException", "TransactionConflictException",
			"ReplicatedWriteConflictException":
			return true
		}
		return false
	}
	var op *net.OpError
	return errors.As(err, &op) && op.Op == "dial"
}
