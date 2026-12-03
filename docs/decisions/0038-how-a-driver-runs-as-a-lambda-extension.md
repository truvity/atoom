# 0038. How a driver runs as a Lambda extension: an extension mode in the thin main, one file in the zip, arm64 only

Status: accepted, 2026-12-03 (owner decision Q61 B; step B9 of the [plan](../plan.md)). Partly supersedes [0010](0010-distribution-per-driver-and-lambda.md): its "a Lambda extension zip, for amd64 and arm64", now arm64 only, and its consequence "tested on real Lambda", now a later step of its own.

## Context

[0010](0010-distribution-per-driver-and-lambda.md) gives every driver that can run on Lambda an extension zip, and [0023](0023-session-to-done-first.md) narrows it to a driver whose language differs from its function's: the Lambda column of [packages](../packages.md) names nine (`key/software`, `key/awskms`, `store/dynamodb`, `store/memory`, `source/file`, `source/appconfig`, `source/ssm`, `blob/s3`, `transport/nats`). Neither says how a driver runs there.

Lambda unpacks a layer into `/opt` and starts every file of `/opt/extensions` with **no argument**; the address of the Extensions API is in `AWS_LAMBDA_RUNTIME_API`. Each extension must register (`POST /2020-01-01/extension/register`, with `Lambda-Extension-Name` set to its file name), and the init of the environment ends only when each registered extension asks for its next event; a `SHUTDOWN` comes as that event, with two seconds before SIGKILL. Every thin main took its settings from flags alone and spoke no Extensions API: started bare, it printed its usage and exited, and the function's init failed. A zip of the executable alone could not work.

The group's artifact rules say how a Lambda artifact is shaped: the shape is called `lambda-extension`; built by goreleaser or as plain zips with no wrapping directory and no other file; an extension zip holds only `extensions/<name>`; functions are arm64 only; the zips are reproducible, the file times from the commit; the asset is `<project>-<component>_<version>_linux_<arch>.zip`; and the zip is covered by the release's sums, SBOM and provenance like every other file. Those rules and record [0021](0021-drivers-know-no-deployment-shapes.md) (drivers know no deployment shapes) pulled two ways: a launcher beside the driver keeps the thin mains as they are but puts a second file in the zip; a mode in the thin main keeps the zip to one file. The owner chose the second (Q61 B).

## Decision

- **The thin main has an extension mode.** One shared helper in each language: `socket.LambdaMain` in Go, `atoom_socket::lambda` in Rust (feature `cli`), used by the nine thin mains of the Lambda column. The switch is the Extensions API itself: a program started with **no argument and `AWS_LAMBDA_RUNTIME_API` set** is an extension; with arguments, or without the API, it runs as it always did. This is a switch that names what the program does (it speaks the API Lambda gives it), not where it runs: the mode knows no function, account, region or stage, and 0021 stands.
- **The settings come from `ATOOM_<ID>_ARGS`.** A JSON array of strings: the flags the driver serves with (the flags of `serve` for a main that has that subcommand), in the environment of the function, which Lambda passes to its extensions. The id is in capitals with its dashes turned into underscores: `ATOOM_KEY_AWSKMS_ARGS` for `atoom-key-awskms`. No shell splitting; unset or empty is no flag; anything else that is not an array of strings is a usage error (exit 2). The environment carries start-up settings only, as 0010 says; a signed document or a secret still comes through the `source` port.
- **The socket is `/tmp/atoom/<id>.sock`** unless the array names `--socket`: `/tmp` is the one writable directory that a function and its extensions share. The extension makes `/tmp/atoom` with mode 0700. The guard's default, the uid of the process, admits the function: Lambda runs the runtime and the extensions as one user.
- **It registers once the socket answers**, for `SHUTDOWN` only. Lambda starts the runtime's init after every extension has registered, so the function never calls a driver that is not yet listening. A driver that fails before its socket is up exits with its status and never registers; Lambda reports the extension's failure with its log.
- **On `SHUTDOWN` it stops as on SIGTERM**: the helper sends the process SIGTERM, and the thin main shuts its socket down as it does under systemd. An Extensions API that refuses or cannot be reached stops the program with status 1.
- **The zip holds one file**, `extensions/atoom-<id>`: the linux/arm64 executable of the driver's tarball, **byte for byte**, mode 0755, made on Unix, deflated, with no directory entry, no other file and no comment. Lambda's name of the extension is its file name, `atoom-<id>`, and the mode finds its id in that name.
- **arm64 only.** Functions are arm64 only, so no amd64 zip is built. The asset is `atoom-<id>_<version>_linux_arm64.zip`: the name of the driver's linux/arm64 tarball with `.zip` for `.tar.gz`, so the two never take one name.
- **Plain zips, reproducible.** `tools/lambdazip` (Go, the pinned toolchain) writes them with the time of the commit (`SOURCE_DATE_EPOCH`). `tools/release/package.sh` makes every zip twice, the second time in another time zone, and fails unless the two are the same bytes.
- **Covered like every file of the release**: a `.sha256`, a line of `SHA256SUMS`, an SPDX SBOM (`<zip>.sbom.spdx.json`), the evidence of the candidate by digest, the provenance attestation of `SHA256SUMS`, and the draft that must hold exactly the assets. `tools/release/check-dist.sh` holds every zip to its row and to its layout (`tools/release/check-lambda-zip.sh`): exactly the one entry, mode 0755 made on Unix, the executable of the tarball byte for byte. The table [`drivers.tsv`](../../tools/release/drivers.tsv) has a `lambda` column, `extension` or `-`, and `release-check-table` refuses an extension on a native build or a block.
- **No layer tool.** Merging the extensions one function needs into one layer is the consumer's (0021): it unpacks the zips it chose into one tree and zips that, which works because each zip holds one file under `extensions/`.

## Consequences

- The nine thin mains link the helper; their behaviour with arguments is unchanged. The Go and Rust helpers are tested against a stand-in for the Extensions API (registration only after the socket answers, the name, the `SHUTDOWN` event, a refused registration).
- The release gains nine assets, each with its `.sha256` and SBOM.
- **Untested on real Lambda.** No step of this record calls AWS. A test on a real function (a layer of the zips, a function that calls a driver, the `SHUTDOWN` path) is a later step and needs an owner go and an account for it.
- A consumer that runs a driver as an extension sets `ATOOM_<ID>_ARGS` on its function and dials `/tmp/atoom/<id>.sock`.

## Roads not taken

- **A shared launcher beside the driver** (`extensions/atoom-<id>` the launcher, the driver at `atoom/bin/atoom-<id>`). It keeps the thin mains unchanged, but the zip holds two files, against the group's rule that an extension zip holds only `extensions/<name>`; and a driver cannot sit under `extensions/` too, since Lambda starts every file there.
- **A second main per driver for Lambda.** Twice the executables, and the zip's file would not be the tarball's.
- **A shell wrapper.** No HTTP client and no reliable shell on the OS-only runtimes.
- **A file of flags in the function's config layer.** A new value would need a new layer version; the environment of the function is where Lambda passes settings to its extensions, and 0010 allows start-up settings there.
- **amd64 zips as 0010 first said.** Functions are arm64 only; an amd64 zip would be an asset nobody can use.
- **goreleaser for the zips.** The rules allow plain zips, and the release builds everything else with plain scripts from one table (packages, "Why not GoReleaser").
