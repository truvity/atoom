#!/usr/bin/env bash
# Runs the conformance kit of the item port (the binary store-conformance) against every item driver that is built on this machine, each
# through the socket of its own thin main: the memory driver; the DynamoDB driver (a Go thin main) against DynamoDB Local, which runs in a
# container (one at a time, removed at the end), when a container runtime is there; and the rqlite driver (both namespaces) when an rqlited
# is fetched (`just rqlite-fetch`; rqlite publishes no macOS build, so there the rqlite driver is skipped and the run says so). The Go tests of
# the DynamoDB driver that need DynamoDB Local run against the same container; the PostgreSQL driver (a Go thin main) against PostgreSQL in a
# container, on two schemas, then its Go tests against the same server, the last of which kills the container and starts it again (the crash
# test of strict); and the end-to-end test of the registry `driver` (record 0037), a host that binds this driver and the software key driver by
# name over the sockets of their thin mains with no AWS setting. Each run holds the driver to the durability its documentation gives it (record 0012): lossy for the memory driver
# (record 0017), strict for the DynamoDB, PostgreSQL and rqlite drivers.
#
#   tools/scripts/conformance-store.sh
#
# ATOOM_REQUIRE_RQLITED=1 turns a missing rqlited into a failure, and ATOOM_REQUIRE_DYNAMODB_LOCAL=1 and ATOOM_REQUIRE_POSTGRES=1 a missing
# container runtime (CI sets them on Linux; the macOS runners have no container runtime, so there the DynamoDB and PostgreSQL drivers are
# skipped and the run says so).
set -euo pipefail
cd "$(dirname "$0")/../.."

cargo build --locked -p atoom-store-conformance -p atoom-store-memory -p atoom-store-rqlite
bin=${CARGO_TARGET_DIR:-$PWD/target}/debug

tmp=$(mktemp -d "${TMPDIR:-/tmp}/atoom-conf.XXXXXX")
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
    echo "::error::conformance-store: $what did not come up in 30 seconds" >&2
    return 1
}

free_port() { # a loopback port that nothing listens on now
    local p
    while :; do
        p=$((20000 + RANDOM % 20000))
        if ! (exec 3<>"/dev/tcp/127.0.0.1/$p") 2>/dev/null; then echo "$p"; return; fi
    done
}

pull_image() { # image: pulled before docker run, three tries, because a public registry refuses an anonymous runner now and then
    local i
    for i in 1 2 3; do
        if docker pull --quiet "$1" >/dev/null; then return 0; fi
        if [ "$i" -lt 3 ]; then
            echo "conformance-store: the pull of $1 failed (try $i of 3); trying again in $((i * 10)) seconds" >&2
            sleep $((i * 10))
        fi
    done
    echo "::error::conformance-store: the pull of $1 failed three times" >&2
    return 1
}

run_kit() { # name socket durability
    echo "conformance-store: store-conformance against $1 (durability: $3)"
    "$bin/store-conformance" --socket "$2" --durability "$3" --counter-idempotent
}

# The memory driver. Its sweeper runs once at the start and then not again during the run: a sweep that frees an item between its expiry
# and the create over it starts the item's version at 1 again, which version_never_decreases allows only now and then, and a sweeper
# on a short timer keeps the same phase against the kit's whole-second expiries on every run.
"$bin/store-memory" --socket "$tmp/memory.sock" --sweep-interval 1h &
pids+=($!)
wait_for "the memory driver" test -S "$tmp/memory.sock"
run_kit "store-memory" "$tmp/memory.sock" lossy

# The DynamoDB driver, against DynamoDB Local. The image is the multi-arch index of amazon/dynamodb-local 3.3.2, pinned by digest (it has
# linux/amd64 and linux/arm64 manifests, so each native runner pulls its own); it runs in memory, with no data volume, on a random loopback
# port, and is removed when the script ends. The credentials are placeholders that DynamoDB Local does not check. It is pulled from Amazon
# ECR Public, where AWS publishes the same index under the same digest: Docker Hub refuses shared runner addresses now and then.
ddb_image=public.ecr.aws/aws-dynamodb-local/aws-dynamodb-local@sha256:6ada631ec7aa5fc83446855eb17233e3dad184fec47477e8140c6c569cfe0c86
if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
    ddb_name=atoom-dynamodb-local-$$
    pull_image "$ddb_image"
    docker run --detach --rm --name "$ddb_name" --publish 127.0.0.1::8000 "$ddb_image" -jar DynamoDBLocal.jar -inMemory -port 8000 >/dev/null
    ddb_cleanup() { docker rm --force "$ddb_name" >/dev/null 2>&1 || true; }
    trap 'ddb_cleanup; cleanup' EXIT
    ddb_addr=$(docker port "$ddb_name" 8000/tcp | head -n 1)
    export ATOOM_DYNAMODB_ENDPOINT="http://${ddb_addr/0.0.0.0/127.0.0.1}"
    export AWS_ACCESS_KEY_ID=local AWS_SECRET_ACCESS_KEY=local AWS_REGION=us-east-1 AWS_ENDPOINT_URL_DYNAMODB=$ATOOM_DYNAMODB_ENDPOINT
    (cd store/dynamodb && go build -o "$tmp/store-dynamodb" ./cmd/dynamodb)
    # The container is up when the thin main can make its table.
    ddb_ready() { "$tmp/store-dynamodb" create-table --table atoom-ready; }
    wait_for "DynamoDB Local" ddb_ready
    "$tmp/store-dynamodb" serve --socket "$tmp/dynamodb.sock" --table atoom-conformance --create-table &
    pids+=($!)
    wait_for "the DynamoDB driver" test -S "$tmp/dynamodb.sock"
    # The cases version_never_decreases and expiry are retried once on DynamoDB Local, which sweeps expired items in the background (issue #14); the kit
    # reads this variable, and it is set for this run and no other.
    ATOOM_CONFORMANCE_DYNAMODB_LOCAL=1 run_kit "store-dynamodb (DynamoDB Local)" "$tmp/dynamodb.sock" strict
    echo "conformance-store: the Go tests of the DynamoDB driver against DynamoDB Local"
    (cd store/dynamodb && ATOOM_REQUIRE_DYNAMODB_LOCAL=1 go test -count=1 ./...)
    ddb_cleanup
    trap cleanup EXIT
elif [ -n "${ATOOM_REQUIRE_DYNAMODB_LOCAL:-}" ]; then
    echo "::error::conformance-store: there is no container runtime and the run is required to use DynamoDB Local" >&2
    exit 1
else
    echo "conformance-store: SKIP: the DynamoDB driver (no container runtime for DynamoDB Local)"
fi

# The PostgreSQL driver, against PostgreSQL in a container. The image is the multi-arch index of postgres 18.4-alpine, pinned by digest (it
# has linux/amd64 and linux/arm64 manifests); it runs on a loopback port chosen here, which stays the same when the crash test starts the
# container again, and is removed with its volume when the script ends. The password is a placeholder for this throwaway server. It is
# pulled from the Docker official images' mirror on Amazon ECR Public, which serves the same index under the same digest.
pg_image=public.ecr.aws/docker/library/postgres:18.4-alpine@sha256:9a8afca54e7861fd90fab5fdf4c42477a6b1cb7d293595148e674e0a3181de15
if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
    pg_name=atoom-postgres-$$
    pull_image "$pg_image"
    pg_port=$(free_port)
    docker run --detach --name "$pg_name" --env POSTGRES_PASSWORD=local --publish "127.0.0.1:$pg_port:5432" "$pg_image" >/dev/null
    pg_pids=()
    pg_cleanup() {
        for p in "${pg_pids[@]}"; do kill "$p" 2>/dev/null || true; done
        for p in "${pg_pids[@]}"; do wait "$p" 2>/dev/null || true; done
        docker rm --force --volumes "$pg_name" >/dev/null 2>&1 || true
    }
    trap 'pg_cleanup; cleanup' EXIT
    export ATOOM_POSTGRES_DSN="postgres://postgres:local@127.0.0.1:$pg_port/postgres?sslmode=disable"
    (cd store/postgres && go build -o "$tmp/store-postgres" ./cmd/postgres)
    # The server is up when the thin main can make the tables of a store.
    pg_ready() { "$tmp/store-postgres" create-schema --dsn "$ATOOM_POSTGRES_DSN" --schema atoom_ready; }
    wait_for "PostgreSQL" pg_ready
    for schema in atoom_store_a atoom_store_b; do
        "$tmp/store-postgres" serve --socket "$tmp/postgres-$schema.sock" --dsn "$ATOOM_POSTGRES_DSN" --schema "$schema" &
        pg_pids+=($!)
        wait_for "store-postgres ($schema)" test -S "$tmp/postgres-$schema.sock"
        run_kit "store-postgres ($schema)" "$tmp/postgres-$schema.sock" strict
    done
    echo "conformance-store: the Go tests of the PostgreSQL driver against PostgreSQL"
    (cd store/postgres && ATOOM_REQUIRE_POSTGRES=1 go test -count=1 ./...)
    echo "conformance-store: a host that binds the PostgreSQL driver and the software key driver by name, over the sockets of their thin mains (driver, record 0037)"
    (cd driver && ATOOM_REQUIRE_POSTGRES=1 go test -count=1 -run '^TestAHostStartsOnPostgreSQL' .)
    echo "conformance-store: the crash test of the PostgreSQL driver (the container is killed and started again)"
    (cd store/postgres && ATOOM_REQUIRE_POSTGRES=1 ATOOM_POSTGRES_CONTAINER=$pg_name go test -count=1 -run '^TestACrashKeepsEveryAcknowledgedWrite$' .)
    pg_cleanup
    trap cleanup EXIT
elif [ -n "${ATOOM_REQUIRE_POSTGRES:-}" ]; then
    echo "::error::conformance-store: there is no container runtime and the run is required to use PostgreSQL" >&2
    exit 1
else
    echo "conformance-store: SKIP: the PostgreSQL driver (no container runtime for PostgreSQL)"
fi

# The rqlite driver.
case "$(uname -m)" in
    x86_64) arch=amd64 ;;
    aarch64 | arm64) arch=arm64 ;;
    *) arch=unknown ;;
esac
rqlited=.cache/rqlite/linux-$arch/rqlited
if [ "$(uname -s)" != Linux ] || [ ! -x "$rqlited" ]; then
    if [ -n "${ATOOM_REQUIRE_RQLITED:-}" ]; then
        echo "::error::conformance-store: $rqlited is not there and the run is required to use it: run just rqlite-fetch" >&2
        exit 1
    fi
    echo "conformance-store: SKIP: the rqlite driver (no rqlited for this machine; run just rqlite-fetch on Linux)"
    exit 0
fi

http=$(free_port)
raft=$(free_port)
"$rqlited" -node-id n1 -http-addr "127.0.0.1:$http" -raft-addr "127.0.0.1:$raft" "$tmp/data" >"$tmp/rqlited.log" 2>&1 &
pids+=($!)
wait_for "rqlited (a leader)" curl --silent --fail "http://127.0.0.1:$http/readyz"
# As for the memory driver, the leader's sweeper does not run again during the run, so it cannot free an item between its expiry and the
# create over it in version_never_decreases.
for ns in durable temp; do
    "$bin/store-rqlite" serve --socket "$tmp/rqlite-$ns.sock" --rqlite-url "http://127.0.0.1:$http" --namespace "$ns" --sweep-interval 1h &
    pids+=($!)
    wait_for "store-rqlite ($ns)" test -S "$tmp/rqlite-$ns.sock"
    run_kit "store-rqlite ($ns)" "$tmp/rqlite-$ns.sock" strict
done
echo "conformance-store: done"
