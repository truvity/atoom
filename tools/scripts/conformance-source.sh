#!/usr/bin/env bash
# Runs the conformance kit of the source port (the binary source-conformance) against every source driver, each through the socket of
# its own thin main: the file driver over a directory holding one signed-config document, in Rust and in Go (the same directory, the same
# kit, two thin mains), the credential driver over a directory holding one credential (mode 0400), and the AppConfig driver over the
# fake AppConfig data plane of its tests (source/appconfig/internal/appconfigfake), served on a loopback port, and the Parameter Store driver
# over the fake Parameter Store of its tests (source/ssm/internal/ssmfake) holding one SecureString, the same way. The Rust drivers are Linux only,
# so on any other system the run says so and does nothing (the Go driver's own tests run everywhere: `just go-test`).
#
#   tools/scripts/conformance-source.sh
set -euo pipefail
cd "$(dirname "$0")/../.."

if [ "$(uname -s)" != Linux ]; then
    echo "conformance-source: SKIP: the file and credential drivers are Linux only; this is $(uname -s)"
    exit 0
fi

cargo build --locked -p atoom-source-conformance -p atoom-source-file -p atoom-source-credential
bin=${CARGO_TARGET_DIR:-$PWD/target}/debug

tmp=$(mktemp -d "${TMPDIR:-/tmp}/atoom-conf-source.XXXXXX")
pids=()
cleanup() {
    for p in "${pids[@]}"; do kill "$p" 2>/dev/null || true; done
    for p in "${pids[@]}"; do wait "$p" 2>/dev/null || true; done
    rm -rf "$tmp"
}
trap cleanup EXIT

wait_for() { # description command...
    local what=$1
    shift
    for _ in $(seq 1 150); do
        if "$@" >/dev/null 2>&1; then return 0; fi
        sleep 0.2
    done
    echo "::error::conformance-source: $what did not come up in 30 seconds" >&2
    return 1
}

printf '{"payload":"conformance"}\n' >"$tmp/bytes"

# The file driver: a directory of <name>.jws.
mkdir "$tmp/docs"
cp "$tmp/bytes" "$tmp/docs/boundary.jws"
"$bin/source-file" serve --socket "$tmp/file.sock" --dir "$tmp/docs" &
pids+=($!)
wait_for "the file driver" test -S "$tmp/file.sock"
echo "conformance-source: source-conformance against source-file"
"$bin/source-conformance" --socket "$tmp/file.sock" --present boundary --bytes "$tmp/bytes"

# The Go file driver, over the same kind of directory: its thin main is built here, as the release builds it (CGO off).
mkdir "$tmp/docs-go"
cp "$tmp/bytes" "$tmp/docs-go/boundary.jws"
(cd source/file && CGO_ENABLED=0 go build -o "$tmp/source-file-go" ./cmd/file)
"$tmp/source-file-go" serve --socket "$tmp/file-go.sock" --dir "$tmp/docs-go" &
pids+=($!)
wait_for "the Go file driver" test -S "$tmp/file-go.sock"
echo "conformance-source: source-conformance against the Go source/file (cmd/file)"
"$bin/source-conformance" --socket "$tmp/file-go.sock" --present boundary --bytes "$tmp/bytes"

# The credential driver: a directory that only its owner can write, and a credential that only its owner can read.
mkdir -m 0700 "$tmp/creds"
install -m 0400 "$tmp/bytes" "$tmp/creds/upstream-workforce"
"$bin/source-credential" serve --socket "$tmp/credential.sock" --dir "$tmp/creds" &
pids+=($!)
wait_for "the credential driver" test -S "$tmp/credential.sock"
echo "conformance-source: source-conformance against source-credential"
"$bin/source-conformance" --socket "$tmp/credential.sock" --present upstream-workforce --bytes "$tmp/bytes"

# The AppConfig driver, over the fake data plane of its tests on a loopback port. The thin main reaches it through the SDK's endpoint
# variable; the credentials are placeholders that the fake does not check.
(cd source/appconfig && CGO_ENABLED=0 go build -o "$tmp/source-appconfig" ./cmd/appconfig && go build -o "$tmp/appconfigfake" ./internal/appconfigfake/cmd/appconfigfake)
"$tmp/appconfigfake" --url-file "$tmp/appconfig.url" --application conformance --environment conformance --deploy "boundary=$tmp/bytes" &
pids+=($!)
wait_for "the fake AppConfig" test -s "$tmp/appconfig.url"
AWS_ENDPOINT_URL_APPCONFIGDATA=$(cat "$tmp/appconfig.url") AWS_ACCESS_KEY_ID=placeholder AWS_SECRET_ACCESS_KEY=placeholder AWS_REGION=us-east-1 \
    "$tmp/source-appconfig" serve --socket "$tmp/appconfig.sock" --application conformance --environment conformance &
pids+=($!)
wait_for "the AppConfig driver" test -S "$tmp/appconfig.sock"
echo "conformance-source: source-conformance against source/appconfig (cmd/appconfig, over the fake data plane)"
"$bin/source-conformance" --socket "$tmp/appconfig.sock" --present boundary --bytes "$tmp/bytes"

# The Parameter Store driver, over the fake Parameter Store of its tests on a loopback port, holding the bytes as a SecureString below a
# path. The thin main reaches it through the SDK's endpoint variable; the credentials are placeholders that the fake does not check.
(cd source/ssm && CGO_ENABLED=0 go build -o "$tmp/source-ssm" ./cmd/ssm && go build -o "$tmp/ssmfake" ./internal/ssmfake/cmd/ssmfake)
"$tmp/ssmfake" --url-file "$tmp/ssm.url" --type SecureString --put "/conformance/boundary=$tmp/bytes" &
pids+=($!)
wait_for "the fake Parameter Store" test -s "$tmp/ssm.url"
AWS_ENDPOINT_URL_SSM=$(cat "$tmp/ssm.url") AWS_ACCESS_KEY_ID=placeholder AWS_SECRET_ACCESS_KEY=placeholder AWS_REGION=us-east-1 \
    "$tmp/source-ssm" serve --socket "$tmp/ssm.sock" --path /conformance &
pids+=($!)
wait_for "the Parameter Store driver" test -S "$tmp/ssm.sock"
echo "conformance-source: source-conformance against source/ssm (cmd/ssm, over the fake Parameter Store)"
"$bin/source-conformance" --socket "$tmp/ssm.sock" --present boundary --bytes "$tmp/bytes"

echo "conformance-source: done"
