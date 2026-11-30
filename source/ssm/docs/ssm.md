# The Parameter Store driver

How the [source port](../../docs/source-port.md) maps to AWS Systems Manager Parameter Store. The driver calls one read action, `GetParameter`, always with decryption; it never writes, labels or deletes a parameter.

## The mapping

| Port | Parameter Store |
| --- | --- |
| The source | the parameters below one path that the host names (`Options.Path`, `--path`: `/example/devel`), in the account and region of the client. The driver gives the words of the path no meaning ([record 0021](../../../docs/decisions/0021-drivers-know-no-deployment-shapes.md)). Without a path, the top-level parameters |
| A name | a parameter: `<path>/<name>`, or the parameter that `Options.Parameters` maps the name to (a full name or an ARN, for a parameter in another hierarchy or whose last segment is not kebab-case). A name is kebab-case, 1 to 63 characters, as for the file and AppConfig drivers, so one name reads the same value from any of them |
| `Read` | one `GetParameter` with `WithDecryption`; nothing is kept between two reads |
| The bytes | the parameter's value, exactly as Parameter Store returns it: a SecureString decrypted, a String or a StringList as it is |
| The version label | `<version>.<ms>`: the parameter's version and its `LastModifiedDate` in milliseconds since the epoch. Never a hash of the value (the rule of a secret source). The version moves at each write; the time tells apart a parameter deleted and made anew, whose version starts at 1 again |
| `if_none_match` | compared with the label of the read, as for every driver |
| `Capabilities` | `NONE` |
| `poll_after` | not set |
| `Watch` | `unimplemented`, reason `rule` |

## Why `NONE`, and not `POLL`

Parameter Store has no change notification that reaches a running process (EventBridge sees a change; a function does not, unless something calls it), and it says nothing about how often to ask. The port's `POLL` is a driver that knows when its backend will have news (AppConfig answers its own poll interval); this driver would only invent a clock. So it says `NONE`, as the credential driver does: a secret is read at start, and a host that wants a newer value reads again on a clock of its own, with `if_none_match` so that an unchanged value costs no bytes. Each read is one `GetParameter`, priced for an advanced parameter and throttled by the account's quota, so the host's clock is the host's cost. This is the choice the [AppConfig page](../../appconfig/docs/appconfig.md#why-appconfig-first-and-ssm-after) had named for this driver ("`NONE` (or `POLL` on its own clock), and its label is the parameter's version").

## The size limit

`ValueMax` is 4 MiB, the file and AppConfig drivers' limit, and a value over it is refused `failed_precondition`/`bound`. Parameter Store itself holds at most 4 KB in a standard parameter and 8 KB in an advanced one, so a real parameter never reaches the limit: it is there so that a driver of the port has one bound whatever answers it. The backend's own limit is why this driver is a secret source and a source of small values, and why a signed document (a JWS of up to 3 MiB, [record 0019](../../../docs/decisions/0019-the-policy-bundle-and-its-loader.md)) belongs in AppConfig ([record 0023](../../../docs/decisions/0023-session-to-done-first.md)).

## Refusals

The field is always the request's `name`.

| Code | Reason | When |
| --- | --- | --- |
| `invalid_argument` | `schema` | a name that is not kebab-case; Parameter Store is not called |
| `not_found` | `absent` | Parameter Store answers `ParameterNotFound` (or `ParameterVersionNotFound`, for a mapped parameter with a version selector) |
| `failed_precondition` | `bound` | a value over `ValueMax` |
| `unavailable` | `engine` | any other answer (throttling, a server error, `AccessDeniedException`, a KMS key that is disabled or not allowed), or none; the message is the reason only, and the service's text goes to the operator's log. No value is ever in it: a failed call brought none |

A role that may not read a parameter is `engine`, not `permission_denied`/`rule`: the port keeps `rule` for a value that the backend's own rule refuses to serve (the credential driver's file open to others), and a missing IAM grant is the operator's fault, which the log names.

## IAM

`ssm:GetParameter` on the parameters read (`arn:aws:ssm:<region>:<account>:parameter<path>/*`, and each mapped one), and `kms:Decrypt` on the key of every SecureString encrypted with a customer managed key. The driver calls nothing else: not `GetParametersByPath`, which would need a grant on the whole hierarchy.

## What the fake cannot judge

The tests run against `internal/ssmfake`, an HTTP server that speaks the AWS JSON 1.1 protocol of `GetParameter`, keeps a version and a modification time for each parameter, and answers a SecureString in clear only when decryption is asked for. It is not Parameter Store. Not checked by it, and so to be confirmed in a real account before a service depends on it:

- the error types of a KMS failure behind a SecureString (a disabled key, a missing `kms:Decrypt`): the driver takes every one as `engine`;
- the precision of `LastModifiedDate` (the label uses milliseconds; two writes of one parameter within one millisecond have different versions anyway);
- the throttling of `GetParameter` at the cold start of many function instances at once (each instance reads each name it needs once);
- the latency of a read from a function.
