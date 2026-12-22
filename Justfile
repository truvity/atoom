# Recipes for atoom: what CI and people run. Run them inside the devbox shell (`devbox shell`, or `devbox run -- just <recipe>`).
# docs/archive/extraction-plan.md, section 6 "Step 0", says what each part is for.

set shell := ["bash", "-euo", "pipefail", "-c"]

default:
    @just --list

# Everything CI runs, in one go: format and lint, build and test every library, the generated code, the dependency rules, the pinned
# versions, licences, advisories, the breaking-change check, the conformance kits and the release rehearsal.
check: lint test go-card gen-check check-isolation check-versions check-vocabulary check-licenses check-advisories proto-breaking conformance release-rehearsal release-check-table release-candidate-test musl-alloc-check

# Build every library, Go and Rust.
build: go-build rust-build

# Test every library, Go and Rust.
test: go-test rust-test

# Format check and lint of everything: Go, Rust, the proto files, the shell scripts and the workflows.
lint: go-lint rust-lint proto-lint shell-lint workflow-lint

# The Go modules of the workspace (go.work), one directory per line.
[private]
go-modules:
    @go work edit -json | jq -r '.Use[].DiskPath'

# Build every Go module.
go-build:
    #!/usr/bin/env bash
    set -euo pipefail
    for d in $(just go-modules); do
        echo "go build: $d"
        (cd "$d" && go build -o /dev/null ./...)
    done

# Test every Go module with the race detector, uncached. The run is verbose so that a skipped test shows its reason in the log (a
# skip is not a pass); the lines of passing tests are dropped, and the exit status is that of go test.
go-test:
    #!/usr/bin/env bash
    set -euo pipefail
    for d in $(just go-modules); do
        echo "go test: $d"
        (cd "$d" && go test -race -count=1 -v ./... 2>&1 \
          | awk '!/^=== (RUN|PAUSE|CONT|NAME)/ && !/^[[:space:]]*--- PASS/ && !/^PASS$/ && !/^no test files$/' ; test "${PIPESTATUS[0]}" -eq 0)
    done

# Lint every Go module with the one configuration of the root.
go-lint:
    #!/usr/bin/env bash
    set -euo pipefail
    root=$PWD
    for d in $(just go-modules); do
        echo "golangci-lint: $d"
        (cd "$d" && golangci-lint run --config "$root/.golangci.yaml" ./...)
    done

# The card driver with its build tag atoom_card (key/yubikeypiv; docs/archive/extraction-plan.md, section 5): cgo over libpcsclite on Linux (pkg-config and
# libpcsclite-dev) or the PC/SC framework on macOS. The default recipes above build it without the tag, with no C code; this one builds,
# vets, lints and tests it with the tag, on the architecture it runs on (nothing is cross-compiled). The tests use the fake card; the run
# against a real card is `just card-bench`, by hand on a bench. tools/scripts/card-env.sh says what a machine without the C library does.
go-card:
    #!/usr/bin/env bash
    set -euo pipefail
    . tools/scripts/card-env.sh
    card_ready || exit 0
    root=$PWD
    cd key/yubikeypiv
    echo "go build, vet, lint and test with the tag atoom_card: key/yubikeypiv"
    go build -tags atoom_card -o /dev/null ./...
    go vet -tags atoom_card ./...
    golangci-lint run --config "$root/.golangci.yaml" --build-tags atoom_card ./...
    # With the host's compiler the linker must be the host's too: gcc finds `ld` on the PATH, and devbox's wrapper would put its own glibc in
    # the RUNPATH of the test binaries, which the host's loader cannot use (symbol lookup error at run time). So the host's directory comes first.
    test_path=$PATH
    if [ -n "${ATOOM_CARD_CC:-}" ]; then test_path="$(dirname "$ATOOM_CARD_CC"):$PATH"; fi
    PATH=$test_path go test -tags atoom_card -race -count=1 -v ./... 2>&1 \
      | awk '!/^=== (RUN|PAUSE|CONT|NAME)/ && !/^[[:space:]]*--- PASS/ && !/^PASS$/ && !/^no test files$/' ; test "${PIPESTATUS[0]}" -eq 0

# The card driver (key/yubikeypiv) against a REAL YubiKey in factory state, by hand: `just card-bench READER="<exact PC/SC reader name>" SERIAL=<serial>`.
# Both are required, and it refuses to run when CI is set. It builds the thin main with the tag atoom_card, checks the card (read only), makes the
# negative checks, serves on UNIX sockets in a short temp dir, unlocks with the FACTORY PIN and runs the key conformance kit, runs the
# several-readers and busy-reader cases, and ends with a `check` without factory defaults. It writes keys to the card's slots (docs/bench.md),
# never changes a PIN, a PUK or a management key and never resets a card. Read key/yubikeypiv/docs/bench.md before the first run.
[positional-arguments]
card-bench *args:
    tools/scripts/card-bench.sh "$@"

# The test binary of key/yubikey with the real-card tests in it, static, for this machine's Linux architecture, as <dir>/yubikey.test. It
# only compiles: no test runs and no card is opened. .github/workflows/hardware.yaml runs it on an external test board.
hardware-test-build dir="dist/hardware":
    #!/usr/bin/env bash
    set -euo pipefail
    mkdir -p "{{ dir }}"
    out=$(cd "{{ dir }}" && pwd)
    cd key/yubikey
    CGO_ENABLED=0 go test -c -trimpath -tags atoom_card -o "$out/yubikey.test" .

# The load test of store/dynamodb, about 40 seconds, against DynamoDB Local in a container, by hand (store/dynamodb/docs/research/dynamodb-load-2026-12-22.md). Never against AWS.
dynamodb-load:
    tools/scripts/load-store-dynamodb.sh

# Build the Cargo workspace. A crate that builds only on Linux (the manifest says so: `[package.metadata.atoom] os`) is left out on any
# other system, and the run says which (tools/scripts/rust-skip.sh).
rust-build: rust-toolchain
    cargo build --workspace --locked $(tools/scripts/rust-skip.sh)

# Test the Cargo workspace. The tests of the rqlite driver start a real rqlited (`rqlite-fetch`); on Linux they must run, so a missing
# binary fails them. rqlite publishes no macOS build, so on macOS they skip, and say so.
rust-test: rust-toolchain rqlite-fetch
    #!/usr/bin/env bash
    set -euo pipefail
    if [ "$(uname -s)" = Linux ]; then export ATOOM_REQUIRE_RQLITED=1; fi
    cargo test --workspace --locked $(tools/scripts/rust-skip.sh)

# Format check and Clippy over the Cargo workspace.
rust-lint: rust-toolchain
    cargo fmt --all --check
    cargo clippy --workspace --all-targets --locked $(tools/scripts/rust-skip.sh) -- -D warnings

# Lint the proto files of every port.
proto-lint:
    buf lint

# Compare the contracts with the last release (`buf breaking`). Before the first release there is nothing to compare with, and it says
# so. While the contracts are v1alpha1 a break is allowed; the pull request then carries the `breaking:<library>` label and the
# release raises the minor version (docs/archive/extraction-plan.md, section 8).
proto-breaking:
    #!/usr/bin/env bash
    set -euo pipefail
    prev=$(git tag --list 'v[0-9]*' --sort=-v:refname | head -n 1)
    if [ -z "$prev" ]; then
        echo "proto-breaking: SKIP: there is no release yet, nothing to compare with"
        exit 0
    fi
    buf breaking --against ".git#tag=$prev"

# Generate the code of every port: each <port>/buf.gen.yaml makes <port>/gen from <port>/proto.
gen:
    #!/usr/bin/env bash
    set -euo pipefail
    for t in $(git ls-files -- '*/buf.gen.yaml' | sort); do
        port=${t%/buf.gen.yaml}
        echo "buf generate: $port"
        buf generate "$port/proto" --template "$t"
    done

# gen must leave no difference: the committed <port>/gen is what the generators make. The ports are the directories that
# hold a buf.gen.yaml, as for gen, at any depth (blocks/seal, blocks/state and blocks/token are two deep): a glob such as
# '*/gen/**' does not cross a '/' and would miss them.
gen-check: gen
    #!/usr/bin/env bash
    set -euo pipefail
    gens=() protos=()
    for t in $(git ls-files -- '*/buf.gen.yaml' | sort); do
        port=${t%/buf.gen.yaml}
        gens+=("$port/gen") protos+=("$port/proto")
    done
    test "${#gens[@]}" -gt 0 || { echo "gen-check: no buf.gen.yaml found" >&2; exit 1; }
    git diff --exit-code -- "${gens[@]}" "${protos[@]}" || { echo "gen-check: the generated code is not current: run just gen" >&2; exit 1; }
    test -z "$(git ls-files --others --exclude-standard -- "${gens[@]}")" || { echo "gen-check: untracked generated files: run just gen and add them" >&2; exit 1; }

# The conformance kits (a directory <port>/conformance each; a Go module or, for the Rust ports, a crate with the binary
# <port>-conformance). Each kit is built once and run against every driver built on this architecture, through the driver's socket:
# `conformance-store` for the item port, `conformance-source` for the source port, `conformance-blob`, `conformance-transport`,
# `conformance-index` and `conformance-destination` for the audit ports, `conformance-seal` for the seal block, `conformance-token` for the token block, `conformance-state` for the state block. The Go kits (key) run through the loop below: a driver directory
# that has a conformance.sh gets the path of the kit binary, serves its own thin main and runs the kit against it. A driver that needs hardware
# (key/yubikeypiv, a real card) runs the same kit in-process over a fake card in its own tests instead.
conformance: conformance-store conformance-source conformance-blob conformance-transport conformance-index conformance-destination conformance-seal conformance-token conformance-state
    #!/usr/bin/env bash
    set -euo pipefail
    kits=$(git ls-files -- '*/conformance/go.mod' | sed 's#/go.mod$##')
    if [ -z "$kits" ]; then
        echo "conformance: no Go conformance kit yet"
        exit 0
    fi
    bin=$(mktemp -d)
    trap 'rm -rf "$bin"' EXIT
    root=$PWD
    for k in $kits; do
        port=${k%/conformance}
        echo "conformance: build the kit $k"
        (cd "$k" && go build -o "$bin/$port-conformance" "./cmd/$port-conformance")
        ran=0
        for s in $(git ls-files -- "$port/*/conformance.sh" | sort); do
            echo "conformance: the kit $port-conformance against ${s%/conformance.sh}"
            "$root/$s" "$bin/$port-conformance"
            ran=$((ran + 1))
        done
        [ "$ran" -gt 0 ] || { echo "conformance: no driver of $port runs the kit through a socket" >&2; exit 1; }
    done

# The item-port kit against the memory driver, the DynamoDB driver (against DynamoDB Local in a container; Linux, where there is a runtime),
# the PostgreSQL driver (against PostgreSQL in a container, two schemas; Linux) and the rqlite driver (both namespaces), each through the
# socket of its thin main (tools/scripts/conformance-store.sh).
[private]
conformance-store: rust-toolchain rqlite-fetch
    #!/usr/bin/env bash
    set -euo pipefail
    if [ "$(uname -s)" = Linux ]; then export ATOOM_REQUIRE_RQLITED=1 ATOOM_REQUIRE_DYNAMODB_LOCAL=1 ATOOM_REQUIRE_POSTGRES=1; fi
    tools/scripts/conformance-store.sh

# The source-port kit against the file driver (Rust and Go) and the credential driver, each through the socket of its thin main
# (tools/scripts/conformance-source.sh). The Rust drivers are Linux only, so elsewhere it says so and does nothing.
[private]
conformance-source: rust-toolchain
    tools/scripts/conformance-source.sh

# The blob-port kit against the fs driver, the read-only fs driver and the S3 driver (over the in-memory S3 fake of its tests, run as a
# process), each through the socket of its thin main (tools/scripts/conformance-blob.sh). The fs drivers are Linux only, so elsewhere only
# the S3 driver runs.
[private]
conformance-blob: rust-toolchain
    tools/scripts/conformance-blob.sh

# The kit of the seal block over the memory drivers of its ports, key/software and store/memory, each through the socket of its thin main;
# the block is hosted in the process of the kit and called in-process (tools/scripts/conformance-seal.sh).
[private]
conformance-seal: rust-toolchain
    tools/scripts/conformance-seal.sh

# The kit of the token block over a seal block on the memory drivers of its ports, key/software and store/memory, each through the socket
# of its thin main: once with both blocks in the process of the kit, once behind the thin main of the token block (tools/scripts/conformance-token.sh).
[private]
conformance-token: rust-toolchain
    tools/scripts/conformance-token.sh

# The kit of the state block over the memory driver of the store port, through the socket of its thin main; the block is hosted in the
# process of the kit and called in-process; then the kit's cases of the block's thin main, block-state, against its socket over the same
# driver (tools/scripts/conformance-state.sh).
[private]
conformance-state: rust-toolchain
    tools/scripts/conformance-state.sh

# Build the descriptor set of the state kit's typed config kinds (blocks/state/testdata/kit/kit.binpb, record 0032) from its proto, which
# imports protovalidate from the Buf Schema Registry (pinned in its buf.lock). Needs the network; run it after changing kit.proto and
# commit the result. The kit and the block's tests read the committed file.
state-kit-descriptors:
    cd blocks/state/testdata/kit && buf build --exclude-source-info -o kit.binpb

# The transport-port kit against the spool driver, the NATS JetStream driver (over an embedded NATS server run as a process) and the SQS
# driver (against ElasticMQ in a container; Linux, where there is a runtime), each through the socket of its thin main
# (tools/scripts/conformance-transport.sh).
[private]
conformance-transport: rust-toolchain
    #!/usr/bin/env bash
    set -euo pipefail
    if [ "$(uname -s)" = Linux ]; then export ATOOM_REQUIRE_ELASTICMQ=1; fi
    tools/scripts/conformance-transport.sh

# The index-port kit against the sqlite driver, through the sockets of its thin main (tools/scripts/conformance-index.sh).
[private]
conformance-index: rust-toolchain
    tools/scripts/conformance-index.sh

# The destination-port kit against the dir driver and the in-memory reference driver (three shapes), each through the socket of its thin
# main (tools/scripts/conformance-destination.sh).
[private]
conformance-destination: rust-toolchain
    tools/scripts/conformance-destination.sh

# The pinned rqlite release (v10.6.6) for the tests and the conformance run of the rqlite driver: the archive of this machine from the
# GitHub release, verified against the SHA-256 written here, unpacked to .cache/rqlite/linux-<arch>/ (rqlited and rqlite). Only
# linux-amd64 and linux-arm64: rqlite publishes no macOS build, so there it fetches nothing and says so. Idempotent: an archive that is
# there and verifies is not downloaded again. rqlite runs as a plain process, never in a container.
#
# The digests are the ones GitHub publishes for the release assets (`gh release view v10.6.6 -R rqlite/rqlite --json assets`, measured
# 2026-11-18). The release has no checksum file of its own.
[private]
rqlite-fetch:
    #!/usr/bin/env bash
    set -euo pipefail
    version=v10.6.6
    if [ "$(uname -s)" != Linux ]; then
        echo "rqlite-fetch: SKIP: rqlite publishes no build for $(uname -s); its driver's integration tests and conformance run skip here"
        exit 0
    fi
    declare -A sums=(
        [amd64]=b0fdc2d526b03c0d933e27bf84f53d447791d1a6e331e74fa2013750bf621aba
        [arm64]=8da274ea338e156522c00ec63650c1a3cdd1db1c3dd127b43fe955f221009c21
    )
    case "$(uname -m)" in
        x86_64) arch=amd64 ;;
        aarch64 | arm64) arch=arm64 ;;
        *) echo "rqlite-fetch: SKIP: no rqlite release for $(uname -m)"; exit 0 ;;
    esac
    dir=.cache/rqlite
    mkdir -p "$dir"
    name="rqlite-$version-linux-$arch"
    archive="$dir/$name.tar.gz"
    if [ -x "$dir/linux-$arch/rqlited" ] && [ -f "$archive" ] \
        && echo "${sums[$arch]}  $archive" | sha256sum --check --status; then
        echo "rqlite-fetch: $arch is there"
        exit 0
    fi
    curl --fail --silent --show-error --location --retry 3 --output "$archive.part" \
        "https://github.com/rqlite/rqlite/releases/download/$version/$name.tar.gz"
    echo "${sums[$arch]}  $archive.part" | sha256sum --check --status \
        || { echo "::error::$name.tar.gz does not match its SHA-256" >&2; rm -f "$archive.part"; exit 1; }
    mv "$archive.part" "$archive"
    rm -rf "$dir/linux-$arch" "$dir/$name"
    tar -xzf "$archive" -C "$dir"
    mv "$dir/$name" "$dir/linux-$arch"
    [ -x "$dir/linux-$arch/rqlited" ] || { echo "::error::$name.tar.gz holds no rqlited" >&2; exit 1; }
    echo "rqlite-fetch: $arch fetched"

# The dependency rules (docs/archive/extraction-plan.md, section 5; decision 0003): no driver requires another driver, a port requires only the ConnectRPC
# and Protobuf runtimes, every go.mod is in go.work and every crate in the workspace. It fails on a deliberately wrong dependency
# (the rehearsal proves it).
check-isolation: rust-toolchain
    go run ./tools/isolation

# The blob, transport and index contracts name no product (step B12, record 0025): no message, field or call of their proto files carries
# audit's vocabulary, and no source names a retired type (tools/scripts/check-vocabulary.sh).
check-vocabulary:
    tools/scripts/check-vocabulary.sh

# Every file that spells a pinned runtime agrees with versions.yaml.
check-versions:
    tools/scripts/check-versions.sh

# The licence rule and the sources rule for Rust: `cargo deny check licenses sources` over Cargo.lock, with the allow list of deny.toml
# and its `[sources]` (crates.io only: no other registry, no git dependency). No network.
check-licenses: rust-toolchain
    cargo deny --locked check licenses sources

# The advisory gate: govulncheck over every Go module (and again with the tag atoom_card over the card driver) and cargo audit over
# Cargo.lock. Needs the network (vuln.go.dev, the RustSec database).
check-advisories: rust-toolchain
    #!/usr/bin/env bash
    set -euo pipefail
    for d in $(just go-modules); do
        echo "govulncheck: $d"
        (cd "$d" && govulncheck ./...)
    done
    # A module with files behind the build tag atoom_card is scanned a second time with the tag (the card driver is cgo; a scan without the
    # tag does not see its code).
    . tools/scripts/card-env.sh
    for d in $(git grep -l -E '^//go:build .*atoom_card' -- '*.go' | xargs -n1 dirname | sed -E 's#(/internal.*|/cmd.*)$##' | sort -u); do
        if card_ready; then
            echo "govulncheck (tag atoom_card): $d"
            (cd "$d" && govulncheck -tags atoom_card ./...)
        fi
    done
    cargo audit --deny warnings

# shellcheck over every tracked shell script.
shell-lint:
    git ls-files -z -- '*.sh' | xargs -0 --no-run-if-empty shellcheck -x

# actionlint over the workflows, and the runner guard.
workflow-lint: check-runners
    actionlint

# No workflow that code of a pull request can reach (any trigger but push, schedule and workflow_dispatch, and every workflow it calls) runs on
# a runner that is not GitHub-hosted, and what the check cannot read is refused; the guard is first held to its fixtures
# (tools/scripts/check-runners.sh, README "Development").
check-runners:
    bash tools/scripts/check-runners-test.sh
    bash tools/scripts/check-runners.sh

# The release (docs/archive/extraction-plan.md, "Library release flow", decision 0045). The maintainer chooses X.Y.Z, runs `release-prepare` on a branch
# and opens the PR, titled `chore: release vX.Y.Z`; after the rebase merge the release bot cuts the tag (.github/workflows/auto-release.yaml) and the
# release workflow makes the module tags. `release-tag` is the break-glass way: an owner makes the signed tags by hand. Nothing here pushes.
#
# Set the version of the Rust workspace and the requires between Go libraries, remove their replace lines, and write the changelog
# section. It makes no commit and no tag.
release-prepare version *flags:
    tools/release/prepare.sh {{ flags }} {{ version }}

# Break-glass: the tags of one release, vX.Y.Z and <dir>/vX.Y.Z for every Go library, all or none, signed by hand (the release bot makes them
# otherwise, decision 0045). `just release-tag X.Y.Z --dry-run` runs every check and prints the tags without making one.
release-tag version *flags:
    tools/release/tag.sh {{ flags }} {{ version }}

# The rehearsal of the release flow on a throw-away copy of the repository with fixture libraries: release-prepare, release-tag as a
# dry run (and its refusals), the module tags that the release workflow makes (tag-modules.sh), the post-tag consumption check as a listing, and the isolation check on a deliberately wrong dependency.
# It makes no tag in this repository and pushes nothing.
release-rehearsal: rust-toolchain
    tools/release/rehearse.sh

# The release of the drivers (docs/packages.md, docs/release.md): every driver as a tarball, a .deb and an .rpm package and an OCI image, from
# the table tools/release/drivers.tsv. The candidate workflow (.github/workflows/candidate.yaml) runs these steps once, on both architectures,
# and the tag run publishes the bytes it made; nothing here pushes, tags or needs a credential. `version` is X.Y.Z.
#
# The executables of the drivers that are built anywhere: Go with CGO off and Rust through cargo-zigbuild to static musl, cross-compiled for
# the architectures given (both by default), into dist/bin/<os>_<arch>/.
release-build version arches="amd64 arm64": rust-toolchain musl-alloc-check
    tools/release/build.sh {{ version }} {{ arches }}

# The musl malloc of the zig that links the Rust executables (devbox.json) must reuse memory that another thread freed: with zig
# 0.16.0 and later they grew until the system killed them. It checks the zig that cargo-zigbuild uses, on the architecture of this
# machine, before a release is built and in CI. Linux only: it runs the program it builds. See the head of the C file.
musl-alloc-check: rust-toolchain
    #!/usr/bin/env bash
    set -euo pipefail
    if [ "$(uname -s)" != Linux ]; then echo "musl-alloc-check: skipped: it needs Linux"; exit 0; fi
    out=$(mktemp -d)
    trap 'rm -rf "$out"' EXIT
    cargo-zigbuild zig cc -- -target "$(uname -m)-linux-musl" -O2 -static tools/musl-alloc/cross_thread_free.c -o "$out/check"
    "$out/check"

# The card driver (it links libpcsclite), built natively for the architecture of this machine in an Ubuntu 22.04 userland (needs docker).
release-native version:
    tools/release/native.sh {{ version }}

# The tarballs, the packages, the SBOMs and the sums into dist/release from the executables in dist/bin, checked against the table.
release-assemble version:
    tools/release/package.sh {{ version }}
    tools/release/check-dist.sh dist/release {{ version }}

# Builds on THIS machine what the candidate builds, for its architecture alone (arch amd64 or arm64; the default is this machine's), into
# dist/: the executables, then tarballs and packages in dist/release. Needs docker, for the card driver. `just release-smoke` then installs
# and runs them. The version defaults to 0.0.0, which no release is.
release-packages version="0.0.0" arch="":
    #!/usr/bin/env bash
    set -euo pipefail
    arch={{ arch }}
    if [ -z "$arch" ]; then case "$(uname -m)" in x86_64) arch=amd64 ;; *) arch=arm64 ;; esac; fi
    rm -rf dist/bin dist/release
    export ATOOM_ARCHES=$arch
    just release-build {{ version }} "$arch"
    just release-native {{ version }}
    just release-assemble {{ version }}

# Installs every package of dist/release in containers (Ubuntu 24.04 with apt, Rocky Linux 10 and Amazon Linux 2023 with dnf) and runs the
# executables with --version, then builds every image for this machine's architecture and runs it. Needs docker. Run `release-packages` first
# (with the same version, and the architecture of this machine).
release-smoke version="0.0.0":
    #!/usr/bin/env bash
    set -euo pipefail
    case "$(uname -m)" in x86_64) export ATOOM_ARCHES=amd64 ;; *) export ATOOM_ARCHES=arm64 ;; esac
    tools/release/smoke.sh {{ version }}
    tools/release/images.sh smoke {{ version }}

# Pushes every image of dist/release to a throw-away registry on a loopback port and pulls, keeps and describes them, as the tag run will do
# at ghcr.io (needs docker and syft; run `release-packages` first, and with both architectures the images hold both).
release-images-rehearsal version="0.0.0":
    tools/release/rehearse-images.sh {{ version }}

# The table of the drivers (tools/release/drivers.tsv) against the tree: every thin main is a row or an exception.
release-check-table:
    tools/release/check-table.sh

# The candidate scripts on fixtures (the scope of a push, the evidence gate and its mutants); no build, no network.
release-candidate-test:
    tools/release/test-candidate.sh

# Install and check the pinned Rust toolchain (`devbox run -- just rust-toolchain`). It is safe to run at any time and in parallel: a
# complete toolchain is a check of a fraction of a second; an incomplete one is installed under a lock, by one process at a time. The
# recipes that run cargo depend on it.
[private]
rust-toolchain:
    #!/usr/bin/env bash
    set -euo pipefail
    home=${RUSTUP_HOME:?RUSTUP_HOME is not set (run it as: devbox run -- just rust-toolchain)}
    channel=$(sed -n 's/^channel *= *"\(.*\)"/\1/p' rust-toolchain.toml)
    [ -n "$channel" ] || { echo "::error::rust-toolchain.toml names no channel" >&2; exit 1; }
    targets=$(grep -o '[a-z0-9_]*-[a-z0-9_]*-[a-z0-9_-]*' <<<"$(sed -n 's/^targets *= *//p' rust-toolchain.toml)")
    [ -n "$targets" ] || { echo "::error::rust-toolchain.toml names no target; the check below would check nothing" >&2; exit 1; }
    export RUSTUP_AUTO_INSTALL=0
    # What a complete toolchain lacks, on one line; nothing when it is complete.
    missing() {
        local m="" installed t
        cargo --version >/dev/null 2>&1 || m="$m cargo"
        rustc --version >/dev/null 2>&1 || m="$m rustc"
        cargo clippy --version >/dev/null 2>&1 || m="$m clippy"
        cargo fmt --version >/dev/null 2>&1 || m="$m rustfmt"
        installed=$(rustup target list --installed 2>/dev/null || true)
        for t in $targets; do grep -qx "$t" <<<"$installed" || m="$m target:$t"; done
        echo "${m# }"
    }
    done_line() { echo "rust-toolchain: $(rustc --version), targets: $(echo $targets)"; }
    if [ -z "$(missing)" ]; then done_line; exit 0; fi
    # One installer at a time (mkdir is atomic and portable); a lock whose process is gone is stale.
    mkdir -p "$home"
    lock="$home/.install.lock"
    waited=0
    until mkdir "$lock" 2>/dev/null; do
        holder=$(cat "$lock/pid" 2>/dev/null || true)
        if [ -n "$holder" ] && ! kill -0 "$holder" 2>/dev/null; then rm -rf "$lock"; continue; fi
        [ "$waited" -lt 600 ] || { echo "::error::rust-toolchain: $lock has been held by pid ${holder:-?} for ten minutes; if no rust-toolchain runs, remove it" >&2; exit 1; }
        [ "$waited" -ne 0 ] || echo "rust-toolchain: waiting for the install that pid ${holder:-?} runs" >&2
        sleep 1
        waited=$((waited + 1))
    done
    echo $$ >"$lock/pid"
    trap 'rm -rf "$lock"' EXIT
    # The install we waited for may have finished the job.
    if [ -z "$(missing)" ]; then done_line; exit 0; fi
    for attempt in 1 2 3; do
        if ls -d "$home/toolchains/$channel"-* >/dev/null 2>&1; then
            echo "::warning::rust-toolchain: the toolchain $channel in $home is not complete (missing: $(missing)); a killed or interrupted install leaves it so. Removing it and installing again." >&2
            rm -rf "$home/toolchains/$channel"-* "$home/downloads" "$home/tmp" "$home/update-hashes"
        fi
        if rustup toolchain install && [ -z "$(missing)" ]; then
            done_line
            exit 0
        fi
        echo "::warning::rust-toolchain: attempt $attempt failed; the rustup, cargo and rustc processes now:" >&2
        ps -eo pid,etimes,args | grep -E '[r]ustup|[c]argo|[r]ustc' >&2 || echo "(none)" >&2
        sleep $((attempt * 3))
    done
    echo "::error::rust-toolchain: the toolchain $channel could not be installed in three attempts (still missing: $(missing)); remove $home and run it again" >&2
    exit 1

