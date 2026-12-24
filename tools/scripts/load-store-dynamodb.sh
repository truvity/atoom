#!/usr/bin/env bash
# The load test of store/dynamodb (store/dynamodb/docs/research/dynamodb-load-2026-12-22.md) against DynamoDB Local in a container of its own, removed at the end.
# It runs by hand only (`just dynamodb-load`), never in CI, and never against AWS: the endpoint and the credentials are set here.
# About a minute with the defaults; ATOOM_LOAD_SECONDS, ATOOM_LOAD_RATE and the rest are in store/dynamodb/load_test.go.
set -euo pipefail
cd "$(dirname "$0")/../.."

# The image of tools/scripts/conformance-store.sh.
ddb_image=public.ecr.aws/aws-dynamodb-local/aws-dynamodb-local@sha256:6ada631ec7aa5fc83446855eb17233e3dad184fec47477e8140c6c569cfe0c86
if ! { command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; }; then
    echo "load-store-dynamodb: there is no container runtime" >&2
    exit 1
fi

name=atoom-dynamodb-load-$$
trap 'docker rm --force "$name" >/dev/null 2>&1 || true' EXIT
docker run --detach --rm --cpus 2 --name "$name" --publish 127.0.0.1::8000 "$ddb_image" -jar DynamoDBLocal.jar -inMemory -port 8000 >/dev/null
addr=$(docker port "$name" 8000/tcp | head -n 1)
export ATOOM_DYNAMODB_ENDPOINT="http://${addr/0.0.0.0/127.0.0.1}"
for _ in $(seq 1 150); do
    if curl -s -o /dev/null "$ATOOM_DYNAMODB_ENDPOINT"; then break; fi
    sleep 0.2
done

cd store/dynamodb
ATOOM_REQUIRE_DYNAMODB_LOCAL=1 ATOOM_LOAD_SECONDS="${ATOOM_LOAD_SECONDS:-15}" GOMAXPROCS="${GOMAXPROCS:-4}" \
    go test -count=1 -run '^TestLoad' -v ./...
