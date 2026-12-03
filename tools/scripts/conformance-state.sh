#!/usr/bin/env bash
# Runs the kit of the state block (blocks/state/src/conformance; docs/state-block.md, "The kit") over the memory driver of the store port:
# store/memory serves on a UNIX socket of its own, and the kit hosts the block in its own process over it, bound to the durable class
# (on purpose: memory is lossy, record 0017) and to the temp class, and calls it through an in-memory transport. The kit runs twice
# against the same driver: each run serves a scope of its own. Then the thin main of the block, block-state, is started over the same
# driver and a source the kit serves, with the kit's declaration, publishers and rules as files, and the kit's cases of the thin main
# run against its socket (blocks/state/tests/thin_main.rs).
#
#   tools/scripts/conformance-state.sh
set -euo pipefail
cd "$(dirname "$0")/../.."

cargo build --locked -p atoom-store-memory
cargo test --locked -p atoom-blocks-state --test kit --test thin_main --no-run
# A UNIX socket path holds about 108 bytes: the temporary directory is a short one.
tmp=$(mktemp -d /tmp/atoom-state.XXXXXX)
pids=()
cleanup() {
    for p in "${pids[@]}"; do kill "$p" 2>/dev/null || true; done
    for p in "${pids[@]}"; do wait "$p" 2>/dev/null || true; done
    rm -rf "$tmp"
}
trap cleanup EXIT

"${CARGO_TARGET_DIR:-$PWD/target}/debug/store-memory" --socket "$tmp/s" &
store_pid=$!
pids+=("$store_pid")
for _ in $(seq 1 200); do
    [ -S "$tmp/s" ] && break
    kill -0 "$store_pid" 2>/dev/null || { echo "::error::conformance-state: store/memory exited before it served" >&2; exit 1; }
    sleep 0.05
done
[ -S "$tmp/s" ] || { echo "::error::conformance-state: store/memory did not serve in 10 seconds" >&2; exit 1; }

export ATOOM_STATE_KIT_STORE="$tmp/s" ATOOM_REQUIRE_STATE_KIT=1
echo "conformance-state: the state kit over store/memory"
cargo test --locked -p atoom-blocks-state --test kit -- --nocapture
echo "conformance-state: a second run against the same driver"
cargo test --locked -p atoom-blocks-state --test kit -- --nocapture
echo "conformance-state: the thin main block-state over the same driver"
cargo test --locked -p atoom-blocks-state --test thin_main -- --nocapture
echo "conformance-state: done"
