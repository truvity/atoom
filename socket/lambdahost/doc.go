// Package lambdahost is the Lambda entry point of a Go host (record 0054): the host's own http.Handler for HTTP, and named jobs for its
// scheduled work, behind one Lambda handler that tells them apart by the shape of the event. Standard library only.
//
// The host builds what it builds on every shape (its drivers and blocks in process, its handler), calls
// [github.com/truvity/atoom/common/harden.Process] first when the function holds opened keys, and hands the result to [New]:
//
//	h, err := lambdahost.New(lambdahost.Options{
//		Handler: mux,
//		Jobs: map[string]lambdahost.Job{
//			"token.reconcile": func(ctx context.Context) error {
//				_, err := tokens.Reconcile(ctx, connect.NewRequest(&tokenv1alpha1.ReconcileRequest{}))
//				return err
//			},
//		},
//	})
//	if err != nil { ... }
//	lambda.StartHandler(h) // github.com/aws/aws-lambda-go/lambda: *Handler is its lambda.Handler
//
// # The events
//
//   - **HTTP**: the payload format 2.0 of a Lambda function URL, which an API Gateway HTTP API sends in the same form. The request is
//     served by Options.Handler, and its answer is the response of that format: the status, the headers (several values of one name
//     joined by a comma), each Set-Cookie in cookies, and the body, base64 when it is not UTF-8. The path is rawPath as Lambda gives it
//     (an HTTP API on a named stage keeps the stage in it), the query is rawQueryString, the cookies array is joined into one Cookie
//     header, the host is the Host header or else requestContext.domainName, and the remote address is requestContext.http.sourceIp with
//     port 0. A REST API (payload 1.0) or an Application Load Balancer event is not an HTTP event here.
//   - **A job**: the JSON object {"type": "atoom.job", "job": "<name>"} ([JobEventType]), with no other member, as an EventBridge
//     Scheduler schedule sends it as the input of its Lambda target. The job of that name runs once with the invocation's context; its
//     error is the invocation's error, so the scheduler's and Lambda's retries apply. A name that is not in Options.Jobs is refused.
//   - **Anything else** is refused with an error and runs nothing.
//
// The two are told apart by the top level of the event, never by its body: a caller of the function URL sends an HTTP event, whatever its
// body holds, and can never run a job. Only a principal allowed to invoke the function directly (the scheduler's role) can.
//
// # What a job must be
//
// A job is delivered at least once: a scheduler, and Lambda's retry of an asynchronous invocation, may deliver it twice, late, or two at
// once on two environments. A job is idempotent under that: it reads the clock and the store, does what is due now, and finds done what
// a first delivery did. The token block's Reconcile is such a step (a generation is numbered by the clock, and two minters that race make
// one pair).
//
// Nothing runs between invocations: Lambda freezes the environment, so a goroutine timer of the host does not fire. A host's periodic work
// is a schedule and a job, at the period the work needs.
package lambdahost
