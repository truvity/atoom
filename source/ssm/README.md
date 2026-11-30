# source/ssm

The AWS Systems Manager Parameter Store driver of the [source port](../docs/source-port.md): the secret source contract, and the source of small values, over the parameters below one path. A value is asked for by a kebab-case name (`upstream-workforce`, `site`), which is the last segment of its parameter below the path the host gives; the driver returns the value Parameter Store holds, a SecureString decrypted, and never parses it. It passes the [conformance suite](../conformance/docs/suite.md) through the socket of its thin main.

| | |
| --- | --- |
| Go module | `github.com/truvity/atoom/source/ssm` (requires the port, the common types, [`socket`](../../socket/README.md) and the AWS SDK for Go v2; no other driver) |
| Library | package `ssm`: `New(Options)` takes a Parameter Store client (`API`; `*ssm.Client` of the SDK is one) and the path, and returns a `Service`; `Service.Handler()` is the Connect handler to mount in-process or on a server; `Service.Value(ctx, name)` reads one value without the port; `Run(ctx, opts, host)` serves it on a server the host provides |
| Thin main | `cmd/ssm`: `ssm serve --socket PATH [--path /HIERARCHY] [--parameter NAME=PARAMETER]...` (a socket of mode 0600 that admits this process's uid), `ssm check --name NAME [--path /HIERARCHY]` (prints the size and the label, never the value; exit 3 when the value cannot be served), `ssm version` (and `--version`) |
| Guard flags | `--allow-uid UID` (repeatable; without it only this process's uid may call), `--allow-any-uid`, `--socket-gid GID`, `--socket-mode MODE`: the [socket guard](../../docs/socket-guard.md) |
| Watch | `NONE`: Parameter Store tells a running process of no change; a host reads again on its own clock. `Watch` is `unimplemented` |
| Documentation | [docs/ssm.md](docs/ssm.md): how the contract maps to Parameter Store, the size limit, the IAM actions, what the fake cannot judge |
| Where it came from | [provenance](../../docs/provenance.md#source-ssm) |

## In process (a Lambda function)

There are no sidecars on Lambda, so the function links the library and mounts it on an in-memory transport ([in process](../../socket/docs/in-process.md)). No socket, no second process, no extension.

```go
cfg, _ := config.LoadDefaultConfig(ctx)
svc, err := ssm.New(ssm.Options{
    SSM:  awsssm.NewFromConfig(cfg), // github.com/aws/aws-sdk-go-v2/service/ssm
    Path: "/example/devel",          // the name upstream-workforce reads /example/devel/upstream-workforce
    // Parameters: map[string]string{"site": "/shared/Site_File"}, // optional: a parameter that is not <Path>/<name>
})
path, h := svc.Handler()
// Mount (path, h) on an in-memory transport and call it through the generated sourcev1alpha1connect client.
```

The role of the function needs `ssm:GetParameter` on the parameters it reads (`arn:aws:ssm:<region>:<account>:parameter/example/devel/*`), and `kms:Decrypt` on the key of a SecureString that a customer managed key encrypts. Nothing else.

## What it keeps

- **Nothing.** Every read is one `GetParameter` with decryption; no value is kept in memory between two reads, and none is written to disk, a log line or an error.
- **The parameter's version and modification time as the label** (`<version>.<milliseconds since the epoch>`), never a hash of the value: a secret's label tells nothing about the secret. The time tells a parameter that was deleted and made anew (its version starts at 1 again) from the first one.
- **What Parameter Store said stays in the journal.** A refusal carries a code and the reason `engine`, never the service's text.

## Tests

`go test ./...` runs the driver through the real AWS SDK client talking to a fake of Parameter Store (`internal/ssmfake`, an HTTP server that speaks the AWS JSON 1.1 protocol of `GetParameter`, and answers a SecureString in clear only when decryption is asked for), through the Connect handler on an in-memory transport and again through the UNIX socket of the thin main. `just conformance` runs the source kit through the socket of the thin main over the same fake, served on a loopback port by `internal/ssmfake/cmd/ssmfake`. No AWS account and no network are used; what the fake cannot judge is in [docs/ssm.md](docs/ssm.md#what-the-fake-cannot-judge).
