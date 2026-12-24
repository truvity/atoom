#!/usr/bin/env bash
# Runs the conformance kit of the directory port against this driver served on a UNIX socket (just conformance).
#
#   directory/memory/conformance.sh PATH-TO-directory-conformance
set -euo pipefail
kit=${1:?usage: conformance.sh PATH-TO-directory-conformance}
cd "$(dirname "$0")"
# A UNIX socket path holds about 108 bytes: the temporary directory is a short one.
tmp=$(mktemp -d /tmp/atoom-directory-memory.XXXXXX)
pid=""
cleanup() {
    if [ -n "$pid" ]; then kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; fi
    rm -rf "$tmp"
}
trap cleanup EXIT
go build -o "$tmp/memory" ./internal/serve
"$kit" --print-document >"$tmp/document.json"
"$tmp/memory" --socket "$tmp/s" --document "$tmp/document.json" &
pid=$!
for _ in $(seq 1 200); do
    [ -S "$tmp/s" ] && break
    kill -0 "$pid" 2>/dev/null || { echo "conformance: the driver exited before it served" >&2; exit 1; }
    sleep 0.05
done
[ -S "$tmp/s" ] || { echo "conformance: the socket did not appear" >&2; exit 1; }
"$kit" --socket "$tmp/s"
