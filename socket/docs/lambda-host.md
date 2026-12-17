# A Go host on Lambda

`socket/lambdahost` is the Lambda entry point of a Go host ([record 0054](../../docs/decisions/0054-a-lambda-entry-point-for-a-go-host-http-and-scheduled-jobs.md)). The host is the function: it links its drivers and blocks in its process ([in process](in-process.md)), serves its own `http.Handler`, and runs its periodic work as named jobs that a schedule invokes. The package is standard library only and does not import aws-lambda-go; its `*Handler` has the method of aws-lambda-go's `lambda.Handler`, so the host starts it with `lambda.StartHandler`.

## The shape of a main

```go
func main() {
	// A function that holds opened keys (a seal block in process, a minter) is hardened first, before any key is opened (record 0049).
	if _, err := harden.Process(); err != nil {
		log.Fatal(err)
	}
	app := build() // the drivers, the blocks and the handler, as on every shape
	h, err := lambdahost.New(lambdahost.Options{
		Handler: app.Handler,
		Jobs: map[string]lambdahost.Job{
			"token.reconcile": func(ctx context.Context) error {
				_, err := app.Tokens.Reconcile(ctx, connect.NewRequest(&tokenv1alpha1.ReconcileRequest{}))
				return err
			},
		},
	})
	if err != nil {
		log.Fatal(err)
	}
	lambda.StartHandler(h) // github.com/aws/aws-lambda-go/lambda
}
```

Everything before `lambda.StartHandler` runs once, at the function's init; the handler then serves one invocation at a time. `New` runs `harden.CheckNoDebug` on the handler (two probing GETs, which must be answered 404), refuses a job name that is not of the form `[a-z0-9][a-z0-9._-]*[a-z0-9]` (at most 64), and refuses options with no handler and no job.

## The events

| Event | How it is recognised | What runs |
| --- | --- | --- |
| HTTP | `"version": "2.0"` and `requestContext.http.method`: a function URL, or an API Gateway HTTP API with payload format 2.0 | `Options.Handler`; refused with `ErrNoHTTP` when it is nil |
| Job | `"type": "atoom.job"`; the event is exactly `{"type": "atoom.job", "job": "<name>"}` | the job of that name, once; `ErrUnknownJob` when the function has none |
| Anything else | | nothing: `ErrUnknownEvent` |

The events are told apart by their top level only. A request to the function URL always arrives as an HTTP event, whatever its body, so a caller of the URL cannot run a job: only a principal that may invoke the function (the scheduler's role) can.

**HTTP.** The request's path is `rawPath`, its query `rawQueryString`, the `cookies` array becomes one `Cookie` header, the host is the `Host` header or `requestContext.domainName`, a base64 body is decoded, and `RemoteAddr` is `requestContext.http.sourceIp` with port 0. The response carries the status (200 when the handler sets none), the headers (several values of one name joined by a comma; `Content-Type` sniffed when the handler sets none, as net/http does), each `Set-Cookie` in `cookies`, and the body, in base64 when it is not UTF-8. An event that is not a request (a body that is not base64, a path or method that is not one) is answered 400 without calling the handler. An HTTP API on a named stage keeps the stage in `rawPath`. The response is sent whole, within Lambda's 6 MB; there is no streaming. A REST API (payload 1.0), an Application Load Balancer and an API Gateway authorizer are not served.

**Jobs.** A job runs with the invocation's context and deadline. Its error is the invocation's error: the schedule's retry policy and Lambda's retry of an asynchronous invocation apply, and a job that keeps failing ends in the schedule's dead-letter queue. An answer is `{"job": "<name>", "ok": true}`.

## Schedules

An EventBridge Scheduler schedule per job, with the function as its target and the input:

```json
{"type": "atoom.job", "job": "token.mint"}
```

**Every job is idempotent.** Delivery is at least once: a job comes twice, late, or twice at once on two environments. It reads the clock and the store, does what is due now, and finds done what an earlier delivery did. The token block's `Reconcile` is such a step: a generation is numbered by the clock, and two minters that race make one pair.

**The token block.** Its minter and its server are two functions, because record 0049 gives them different rights on the root:

| Function | `Handler` | Jobs | Schedule |
| --- | --- | --- | --- |
| The server | the host's handler | `token.reconcile`: `Reconcile` on the server, so that an idle server retires and drops keys and learns of a revocation made elsewhere | at the period within which an idle server must learn of a revocation |
| The minter | none | `token.mint`: `Reconcile` on the minter | at least every `MintAhead - Lead` (every `Lead` with the default), [the wrapped-pair ring](../../blocks/token/docs/token-block.md#the-wrapped-pair-ring) |

Between invocations the environment is frozen: a goroutine timer of the host does not fire, and an environment that gets no request does not run. The token block applies the ring's rules at every call that reads the ring, so a busy server is current without its schedule; the schedule is for the idle one and for the minter.

## Not here

- The Lambda runtime library: the host chooses it (aws-lambda-go's `lambda.StartHandler` takes the handler as it is).
- The function's configuration: its role, its function URL and who may call it, the schedules and their role, the dead-letter queue. They are the deployment's ([record 0021](../../docs/decisions/0021-drivers-know-no-deployment-shapes.md)).
- **A run on real Lambda.** The package is tested in process against the events' documented form; the run on a real function is a step of its own, with an owner go.
