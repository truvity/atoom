#!/usr/bin/env bash
# The post-tag proof of consumption (docs/archive/extraction-plan.md, "Library release flow", step 4): in clean temporary projects, `go get` every Go
# library at vX.Y.Z through the public proxy and build it, and build a smoke Rust crate against the git tag.
#
#   tools/release/consume.sh X.Y.Z            run it (needs the tags pushed; the proxy may lag, so each `go get` is retried)
#   tools/release/consume.sh --list X.Y.Z     print what it would fetch, and fetch nothing
#
# Run in a clone checked out at the tag: the libraries are the tracked go.mod and Cargo.toml files of that tree.
set -euo pipefail
cd "$(dirname "$0")/../.."
root=$PWD
# shellcheck source=tools/release/common.sh
. tools/release/common.sh

list=0
if [ "${1:-}" = "--list" ]; then
    list=1
    shift
fi
version=${1:-}
valid_version "$version" || die "usage: consume.sh [--list] X.Y.Z"

libs=$(go_libraries)
crates=$(cargo metadata --no-deps --format-version 1 | jq -r '.packages[].name')

if [ "$list" -eq 1 ]; then
    for dir in $libs; do echo "go get $(module_path "$dir")@v$version"; done
    for c in $crates; do echo "cargo: $c = { git = \"https://atoom.id/git\", tag = \"v$version\" }"; done
    exit 0
fi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# Go: one clean module, a `go get` per library with retries, then a build of each. The proxy remembers for about half an hour that a
# version is missing, so a question that comes too early after the tag blocks the release for that long. So wait before the first one,
# and keep asking for longer than the proxy remembers.
mkdir "$work/gosmoke"
(
    cd "$work/gosmoke"
    export GOFLAGS=-mod=mod GOWORK=off CGO_ENABLED=0 GOPROXY=${ATOOM_CONSUME_GOPROXY:-https://proxy.golang.org}
    go mod init example.invalid/atoom-smoke >/dev/null 2>&1
    echo "consume: waiting before the proxy is asked for the first time"
    sleep "${ATOOM_CONSUME_WAIT:-180}"
    deadline=$((SECONDS + 2400)) # for all the libraries together
    for dir in $libs; do
        mod=$(module_path "$dir")
        until go get "$mod@v$version" >"$work/go-get.log" 2>&1; do
            [ "$SECONDS" -lt "$deadline" ] || { cat "$work/go-get.log" >&2; die "go get $mod@v$version failed through the proxy"; }
            echo "consume: $mod@v$version is not on the proxy yet; waiting" >&2
            sleep 60
        done
        echo "consume: go get $mod@v$version ok"
    done
    for dir in $libs; do
        mod=$(module_path "$dir")
        go build "$mod/..." || die "go build $mod/... failed"
    done
)

# Rust: one clean crate that depends on every crate of the workspace at the tag.
mkdir -p "$work/rustsmoke/src"
{
    printf '[package]\nname = "atoom-smoke"\nversion = "0.0.0"\nedition = "2024"\npublish = false\n\n[dependencies]\n'
    for c in $crates; do
        printf '%s = { git = "https://atoom.id/git", tag = "v%s" }\n' "$c" "$version"
    done
} >"$work/rustsmoke/Cargo.toml"
echo 'fn main() {}' >"$work/rustsmoke/src/main.rs"
cp "$root/rust-toolchain.toml" "$work/rustsmoke/"
(cd "$work/rustsmoke" && cargo build) || die "the smoke crate did not build against the tag v$version"
echo "consume: every library of v$version builds from the public proxy and the git tag"
