# atoom

> **atoom has moved to [github.com/opwerm/atoom](https://github.com/opwerm/atoom).** This repository is archived: no new versions, issues or fixes here. Versions already published keep working; new ones are imported as `atoom.id/...`.

> **The name.** *atoom* is Dutch for "atom" (plural *atomen*): the small building block each library here is. Pronounced /aːˈtoːm/, roughly "ah-TOHM". [Hear it](https://commons.wikimedia.org/wiki/File:Nl-atoom.ogg) · [Wiktionary](https://en.wiktionary.org/wiki/atoom)

Ports, drivers, blocks and kits shared by the products in [Built on atoom](#built-on-atoom).

- **Ports** are abstract interfaces. A port is a Protobuf contract, its ConnectRPC stubs (Go, Rust), its documentation and a conformance kit.
- **Drivers** are implementations of one port. A driver is a library (the ConnectRPC handler and its logic) plus a thin main that serves it on a socket. A release carries each driver in every form it can run in: library, tarball, `.deb` and `.rpm` package, OCI image and, where Lambda can run it, an extension zip.
- **Blocks** are contracts built from other ports and blocks. A block has no backend code, declares its dependencies and gets them passed in, has no cycles, and takes its rules from its host. There is one implementation per block, in the language of its main host. A block moves into atoom at its second consumer. The blocks are `seal`, `token`, `state` and `export`; [`seal`](blocks/seal/README.md), [`token`](blocks/token/README.md) and [`state`](blocks/state/README.md) are built, and `export` is designed. [quota](https://github.com/truvity/quota) is a block that still lives in its own repository and moves here at its second consumer; it is built over atoom's store port, and url-shortener is its first consumer.
- **Kits** are the tests every driver of a port, and every block, must pass. A kit runs through the ConnectRPC endpoint, in any language.

A consumer calls a port or a block through its generated client, always, also when the driver runs in the same process. The one exception is Cedar, which is used as a library; atoom's [policy](policy/README.md) loads the policy bundle. Anyone can write a driver, inside or outside this repository, and prove it with the port's kit. Each library has its own thin dependencies and its own documentation, and the whole repository has one version.

## What atoom is not

atoom owns the contracts and the implementations of the parts. It does not own a product:

- **sluis** (identity) keeps its actors, its registry, its grants and its release train. In v2, built on atoom, its store actor hosts the `state` block, and its key actor is to host `seal`.
- **session** (browser sessions) keeps its session contract, and builds its core as a block inside session first.
- **audit** keeps its model, its records, its classes and its operations. atoom's blob, transport and index ports serve it, and name none of it: the host declares what it needs ([record 0025](docs/decisions/0025-generic-blob-transport-and-index.md)).
- **ritueel** keeps its ceremonies and its OpenPGP keyring.

What atoom proves, and what each consumer proves, is [record 0014](docs/decisions/0014-what-atoom-proves.md).

## Built on atoom

Each product keeps its own repository and pins the atoom version it uses. The table was checked against the products' `go.mod` and `Cargo.toml` files on 2026-12-18 (the session row on 2026-12-24); the pins move with each product's own releases.

| Product | What it uses from atoom | Status |
| --- | --- | --- |
| [session](https://github.com/truvity/session) | 16 Go modules at 0.22.2: the `seal` and `token` blocks, the key, store, source and transport ports with their drivers, [policy](policy/README.md) and [socket](socket/README.md). It runs a `seal` block, mints tokens and hardens its process. | In use, on 0.22.2. |
| [audit](https://github.com/truvity/audit) | The `seal` block, with its key and store drivers, in its seal service; blob, store and transport drivers in its writer; the source driver in its config reader; the transport port in its emitter. | In use, on 0.21.0 in Go. The Rust crates at the repository root are on 0.13.0. |
| [quota](https://github.com/truvity/quota) | The store port, [common](common/README.md), [socket](socket/README.md) and the transport port. quota is a block that lives in its own repository and moves here at its second consumer. | In use, on 0.21.0. |
| [url-shortener](https://github.com/truvity/url-shortener) | quota, and from atoom the store port with its postgres driver, the transport port with its NATS driver, [common](common/README.md) and [socket](socket/README.md). It is quota's first consumer. | In use, on older pins (0.17 and 0.18). |
| [ritueel](https://github.com/truvity/ritueel) | The key port and its [software](key/software/README.md) driver, in process, for the keys of a test root. | In use, pinned at 0.10.0 on purpose. |
| [sluis](https://github.com/truvity/sluis) | v1 does not use atoom. v2, on the `main` branch, uses the store, key, source, blob, transport, index and destination ports with drivers, and its store actor hosts the `state` block. | In development, pinned at 0.20.0. |

## Status

The current version is the latest tag on the [releases page](https://github.com/truvity/atoom/releases); the [changelog](CHANGELOG.md) says what each release holds and what is on `master` since. Eight ports with kits and their drivers are built, one version for the whole repository:

| Port | What it abstracts | Drivers built |
| --- | --- | --- |
| [key](key/README.md) | private keys: sign, agree, attest | [software](key/software/README.md), [yubikeypiv](key/yubikeypiv/README.md), [awskms](key/awskms/README.md), [yubikey](key/yubikey/README.md) (a library, first slice, unreleased) |
| [store](store/README.md) | items with versions, expiry, indexes and a change log | [rqlite](store/rqlite/README.md), [memory](store/memory/README.md), [dynamodb](store/dynamodb/README.md), [postgres](store/postgres/README.md) |
| [source](source/README.md) | named values and their bytes | [file](source/file/README.md), [credential](source/credential/README.md), [appconfig](source/appconfig/README.md), [ssm](source/ssm/README.md) |
| [blob](blob/README.md) | write-once objects and conditional pointers | [fs](blob/fs/README.md), [fsreadonly](blob/fsreadonly/README.md), [s3](blob/s3/README.md) |
| [transport](transport/README.md) | a durable ordered queue | [spool](transport/spool/README.md), [nats](transport/nats/README.md), [sqs](transport/sqs/README.md) |
| [index](index/README.md) | a search index of an append-only log | [sqlite](index/sqlite/README.md) |
| [destination](destination/README.md) | where a published document goes | [dir](destination/dir/README.md) |
| [directory](directory/README.md) | a company directory, read only | [google](directory/google/README.md), [entra](directory/entra/README.md), [memory](directory/memory/README.md) ([record 0062](docs/decisions/0062-the-directory-is-a-connectrpc-port.md)) |

Three blocks are built: [seal](blocks/seal/README.md), data keys per purpose and scope, sealing, keyed hashes and signing by purpose, over the key and store ports; [token](blocks/token/README.md), compact JWS signed by purpose through `seal`, with a rotation ring of keys kept in the store; and [state](blocks/state/README.md), in Rust, a registry of kinds that each product declares over the store and source ports (items, config and secrets, counters, with a thin main `block-state`). The block `export` is designed ([record 0035](docs/decisions/0035-the-export-block.md)) and is built when a second consumer is named.

The Cedar loader is [policy](policy/README.md): the policy bundle, its loading rules and the decision test set, in Go and Rust ([record 0019](docs/decisions/0019-the-policy-bundle-and-its-loader.md)). No configuration is signed ([record 0052](docs/decisions/0052-configuration-is-never-signed-and-the-signed-mode-is-removed.md)): the loader and the state block read the plain document their source serves, trusted by who may write that source.

The shared libraries are [common](common/README.md) (the types every port speaks), [socket](socket/README.md) (the socket host and its guard), [strictjson](strictjson/README.md) (the strict JSON reader of a config document, which `policy` and the state block share) and, for the card driver, [key/slotplan](key/slotplan/README.md), [key/pinrelease](key/pinrelease/README.md) and, for a card over direct USB, [key/usbccid](key/usbccid/README.md) (discovery, the claimed interface and, in its package `ccid`, the CCID reader; [record 0026](docs/decisions/0026-one-yubikey-driver-over-direct-usb.md)) and [key/pivattest](key/pivattest/README.md) (the check of a YubiKey PIV attestation, with no card and no cgo).

A Go host binds drivers by name through the registry [driver](driver/README.md): it adds the entries of the drivers it links and one socket entry, and each binding is checked against the driver's `Capabilities` at start ([record 0037](docs/decisions/0037-driver-selection-and-registration.md)).

Planned: the block `export`, the rest of the block `state`, the rest of the YubiKey driver (its card contract, the PIN release and a thin main) and more drivers (rqlite and PostgreSQL indexes). The Lambda extension zips are released since 0.15.0, untested on real Lambda. The order is the [plan](docs/plan.md).

## Documents

- [Documentation index](docs/README.md): every document, the port, block and driver pages included.
- [Architecture](docs/architecture.md): the layout of the repository, the kinds of thing in it and the dependency rules.
- [Decision records](docs/decisions/README.md): what was decided and why; the two newest are what atoom proves and versioning and consumption.
- [The plan](docs/plan.md): what is built, and the steps that come next; [session as a consumer](docs/plan.md#session-as-a-consumer) lists what truvity/session asks of atoom.
- [The call context](docs/call-context.md): the deadline and the correlation id that every client of a port sends and every thin main hands down.
- [The socket guard](docs/socket-guard.md): how every thin main guards its UNIX socket.
- [Packages, images and tarballs](docs/packages.md): every driver in every form it is released in, Lambda included.
- [Releasing](docs/release.md): how a release is made, step by step.
- [Provenance](docs/provenance.md): where the code and the documents came from.
- [Archive](docs/archive/README.md): the extraction plan, as history.

Each port has a page, `<port>/docs/<port>-port.md`, linked from its README and from [architecture](docs/architecture.md#ports), and each block a page, `blocks/<name>/docs/<name>-block.md`.

## Development

The environment is [devbox](https://www.jetify.com/devbox) (`devbox shell`, or direnv through `.envrc`); every command below is a [Justfile](Justfile) recipe, run as `devbox run -- just <recipe>`.

| Recipe | What it does |
| --- | --- |
| `just check` | everything CI runs |
| `just go-card` | the card driver built, vetted, linted and tested with its build tag `atoom_card` (cgo, libpcsclite or the PC/SC framework) |
| `just build`, `just test` | every Go module (from `go.work`) and the Cargo workspace |
| `just lint` | golangci-lint, rustfmt and Clippy, `buf lint`, shellcheck, actionlint |
| `just conformance` | build each conformance kit once and run it against every driver built on this machine, through the driver's socket |
| `just gen`, `just gen-check` | generate the code of every port from its proto files; fail when it is not current |
| `just check-isolation` | the dependency rules: no driver requires another driver, a port requires only the runtimes, a library around an engine requires no driver or block, no program imports test support |
| `just check-versions` | every pinned runtime agrees with [versions.yaml](versions.yaml) |
| `just release-prepare X.Y.Z`, `just release-rehearsal` | `just release-prepare X.Y.Z` opens the release PR; after it merges, the release bot tags ([record 0045](docs/decisions/0045-release-tags-are-cut-by-the-release-bot.md)). `just release-tag X.Y.Z --dry-run` and `just release-tag X.Y.Z` are break-glass only. See [docs/release.md](docs/release.md) |
| `just release-packages`, `just release-smoke`, `just release-images-rehearsal` | build every driver's tarball, packages and image on this machine (docker needed), install and run them in containers, push the images to a throw-away registry; see [docs/packages.md](docs/packages.md) |
| `just release-check-table`, `just release-candidate-test` | the table of the drivers against the tree; the candidate scripts on fixtures |

CI runs on GitHub-hosted runners for linux/amd64, linux/arm64 and macOS (arm64); the one required check is `check`.

Code of a pull request runs on GitHub-hosted runners only. A self-hosted runner (a board with a card, a machine on a private network) runs
the code it is given, and a fork's pull request is code anyone can write, so a self-hosted runner is used only in a workflow of its own that
nothing but a push to `master`, a tag, a schedule or `workflow_dispatch` starts.

`just check-runners` (part of `just lint`) keeps a workflow that would hand code of a pull request to a self-hosted runner from being
merged. A workflow is trusted only when every trigger it has is `push`, `schedule` or `workflow_dispatch` (or `workflow_call` from trusted
workflows only); every other workflow, and every workflow it calls through `uses: ./.github/workflows/...`, must name in `runs-on` only
labels of the exact list of GitHub-hosted runners, directly or through a matrix value, must not say `self-hosted`, and must call no
reusable workflow of another repository. The check reads the YAML line by line and fails closed: what it cannot read (flow style, quoted
keys, anchors, a runner group, an expression, a matrix made by an expression) is refused.

The check cannot stop the run of a fork's pull request from asking for a self-hosted runner: that run uses the workflow files of the pull
request, not those of `master`. The runner side has to hold that line: a self-hosted runner sits in a runner group that only selected
workflows, pinned to `master`, may use; the group is not open to public repositories; and workflows of pull requests from forks need an
approval before they run. A workflow that a push to `master` starts runs whatever `master` holds, the dependency updates that merge
themselves included, so a self-hosted runner trusts every change that can reach `master`.

`.github/workflows/hardware.yaml` is that workflow of its own: the `key/yubikey` test against a real card (`TestRealCard`), on an
external arm64 test board, started by hand from `master` with `gh workflow run hardware.yaml -f runner=<label> -f serial=<serial>`.
`runner` is the one-time label of the board's runner and `serial` the serial number of its test card, which must be in the state that
[the driver's page](key/yubikey/README.md#tests) says. The binary is built on a hosted runner; the board only runs it.

## Licence

MIT. See [LICENSE](LICENSE).
