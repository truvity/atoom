# 0054. A Lambda entry point for a Go host: HTTP through the host's handler, scheduled work as named jobs

Status: proposed, 2026-12-17. Builds on [0021](0021-drivers-know-no-deployment-shapes.md) (hosts decide the shape), [0023](0023-session-to-done-first.md) (a Go function links its Go drivers in process), [0038](0038-how-a-driver-runs-as-a-lambda-extension.md) (a driver of another language as a Lambda extension), [0049](0049-keys-that-never-leave-a-store-and-the-rules-for-processes-that-hold-opened-keys.md) (the minter and the server are apart; hardening) and [0050](0050-working-keys-are-wrapped-and-the-token-blocks-ring-mints-its-own-generations.md) (the ring mints a generation daily). It changes none of their decisions.

## Context

A Go host, session first, is to run serverless on AWS Lambda in production, with its drivers and blocks linked in its process. atoom has the pieces for a driver on Lambda: `socket.InProcess` links a driver's handler with no socket, and record 0038 runs a driver of another language as a Lambda extension. It has nothing for the host itself:

- **No entry point.** A host serves an `http.Handler` on every other shape. On Lambda each request arrives as an event, and the answer is an event too.
- **No timer.** The token block runs no loop: the host calls `Reconcile` ([the wrapped-pair ring](../../blocks/token/docs/token-block.md#the-wrapped-pair-ring)). A minter needs it at least every `MintAhead - Lead`, or a generation is made late, and an idle server needs it to retire and drop keys and to learn of a revocation made elsewhere. On a long-running host a goroutine with a ticker does it. Lambda freezes the environment between invocations, so a goroutine timer does not fire, and an environment that receives no request never runs at all.

Record 0049 also fixes that a minter and a server are apart: the minter's process holds the root's `encrypt` and not `decrypt`, the server's the reverse, and `token.New` refuses a process that holds both. On Lambda the right is the function's execution role, so the minter and the server are two functions whatever this record says.

## Decision

### One entry point, in `socket/lambdahost`

**A package of the `socket` module, `socket/lambdahost`, standard library only.** It takes the host's `http.Handler` and a map of named jobs (`func(ctx) error`), and returns a handler whose `Invoke(ctx, payload) ([]byte, error)` is the method of aws-lambda-go's `lambda.Handler`: a host starts it with `lambda.StartHandler(h)`. The package does not import aws-lambda-go; the host already chooses its Lambda runtime library. The `socket` module is listed in [tools/isolation/shared.txt](../../tools/isolation/shared.txt), so the package needs no new module, no new tag and no new dependency.

**The handler tells the events apart by the top level of the event**, never by a body:

| Event | Recognised by | What runs |
| --- | --- | --- |
| HTTP, payload format 2.0 | `version` is `"2.0"` and `requestContext.http.method` is set | the host's `http.Handler`, with the invocation's context |
| A job | `type` is `"atoom.job"` | the job that `job` names |
| Anything else | | nothing: the invocation fails |

### HTTP: a function URL first, an HTTP API by the same code

- **The primary way in is a Lambda function URL** (buffered). It needs no API resource in front of the function, and the function's own resource policy says who may call it.
- **An API Gateway HTTP API with payload format 2.0 is supported** because its request and its response have the same form: the same code serves both. On a named stage the path keeps the stage, as Lambda gives it; a host mounts under it or uses the `$default` stage.
- **Not supported:** the REST API (payload 1.0), an Application Load Balancer, and an API Gateway authorizer event. A host that needs one of them (session's authorizer) keeps its own handler for it.
- **The adapter is atoom's own, of about a hundred lines:** the request's path is `rawPath`, its query `rawQueryString`, the `cookies` array is joined into one `Cookie` header, the host is the `Host` header or else `requestContext.domainName`, the body is decoded from base64 when the event says so, and the remote address is `requestContext.http.sourceIp`. The answer is the status, the headers (several values of one name joined by a comma), each `Set-Cookie` in `cookies`, and the body, in base64 when it is not UTF-8. An event that is not a request (a body that is not base64, a path or a method that is not one) is answered 400 and never reaches the handler. The response is sent whole: Lambda's limit of 6 MB applies, and there is no streaming.

### Scheduled work: an EventBridge Scheduler event that names a typed job

- **A schedule of EventBridge Scheduler invokes the function with the input `{"type": "atoom.job", "job": "<name>"}`**, and nothing else: another member is refused, so a typing error in a schedule fails loudly. The name is the host's: lower-case letters, digits, `.`, `_` and `-`, at most 64 characters. The names atoom's blocks suggest are `token.mint` (`Reconcile` on a minter) and `token.reconcile` (`Reconcile` on a server).
- **A job runs once per invocation**, with the invocation's context and deadline. Its error is the invocation's error, so the retries of the scheduler and of Lambda apply, and a job that keeps failing reaches the schedule's dead-letter queue. **A job name that the function does not have is refused** and runs nothing.
- **A caller of the function URL can never run a job.** Lambda wraps every request to the URL in an HTTP event, so a job event in a request's body is only a body. Only a principal allowed to invoke the function directly (the scheduler's role) sends a job event.

### Every job is idempotent under duplicate delivery

A schedule's delivery is at least once, and an asynchronous invocation is retried by Lambda: a job comes twice, late, or twice at once on two environments. Each job must leave the same state whether it ran once or more, and must not assume that it runs at the scheduled time: it reads the clock. The token block's `Reconcile` is such a step: a generation is numbered by the clock, a second run finds it made, and two minters that race make one pair (the loser reads the ring again). The tests show a mint job delivered twice in one period, and once more late, making one generation.

**The period of a schedule is the period the work needs:** the minter's schedule at least every `MintAhead - Lead` (every `Lead` with the default), and the server's `token.reconcile` at the period within which an idle server must learn of a revocation (its bound, [the limits](../../blocks/token/docs/token-block.md#the-wrapped-pair-ring)).

### Two functions where record 0049 splits the roles, one otherwise

- **The server function** serves HTTP and runs the server's jobs (`token.reconcile`, and a store's sweep when its store has one).
- **The minter function** has no handler (`Options.Handler` nil, so an HTTP event is refused) and one job, `token.mint`. It holds the root's `encrypt` and nothing that serves.

Both are the same executable and the same entry point; the host's start-up flags or environment choose the role, as on every other shape.

### Hardening at init, drivers in process

- **A function that holds opened keys calls `harden.Process` first, at init, before `New` and before any key is opened**, and does not start when it fails (record 0049). That is the server function, whose seal block opens the wrapped pairs in process, and the minter function. `lambdahost.New` also runs `harden.CheckNoDebug` on the handler, since a function URL is reachable from outside. Lambda has no swap, so the memory step is expected to take the no-swap path; that is not yet seen on a real function, and a function that cannot be hardened does not start.
- **Drivers and blocks stay in the process**, linked through `socket.InProcess` ([0023](0023-session-to-done-first.md)). An extension (record 0038) is only for a driver whose language differs from the host's.

## Consequences

- A Go host runs on Lambda with the handler it serves on every other shape, and its periodic work becomes schedules and jobs. Nothing of the token block changes: its `Reconcile` is already one step a job calls once.
- A host adds two things to its deployment: the schedules (their input, the role that invokes, a dead-letter queue) and, for the token block, the minter as its own function.
- **Untested on real Lambda.** No step of this record calls AWS. The run on a real function (an HTTP request through a function URL, a schedule's job, the hardening's memory path) is a step of its own and needs an owner go and an account for it, as for 0038.

## Roads not taken

| Road | Why not |
| --- | --- |
| A long-lived goroutine with a ticker, as on a cluster | Lambda freezes the environment between invocations, and an environment with no request never runs. The ring would mint late or not at all |
| A second function for the server's scheduled work | Twice the configuration of one installation (the site, the store, the keys) for a step that is one call. The minter is apart only because record 0049 separates the rights |
| Step Functions | A state machine and its role for one call on a schedule: too heavy. A schedule needs no state between runs, because each job reads its state from the store |
| An EventBridge rule (`rate()` or `cron()`) in place of Scheduler | Its event is an envelope of `aws.events` with the schedule in `detail-type`, not a typed job; Scheduler sends the input as it is written, with a retry policy and a dead-letter queue per schedule |
| The Lambda Web Adapter in front of the host's HTTP server | A layer, a server on a local port and a readiness check for each start, and non-HTTP events reach the server as a POST to a pass-through path, which an outside request could also reach. The adapter here is a hundred lines in the host's own process |
| aws-lambda-go's or a third-party HTTP adapter, as a dependency of atoom | The `socket` module would gain a dependency for one struct of each side. The host already depends on its Lambda runtime library, and `Invoke` has its method set |
| A job named in the HTTP path (a private route) | A function URL is reachable from outside: a route that runs a job needs its own authentication. The event's shape is checked by Lambda's invoke permission |
