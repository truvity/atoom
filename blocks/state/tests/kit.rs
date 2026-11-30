//! Runs the block's kit over the store driver on the socket that `ATOOM_STATE_KIT_STORE` names: `just conformance-state` serves
//! `store/memory` there and runs this test (tools/scripts/conformance-state.sh). Without the variable the test says that it did not run
//! and why; `ATOOM_REQUIRE_STATE_KIT=1` makes that a failure.

use std::path::PathBuf;

#[tokio::test(flavor = "multi_thread")]
async fn the_kit_over_a_store_socket() {
    let Some(socket) = std::env::var_os("ATOOM_STATE_KIT_STORE").map(PathBuf::from) else {
        assert!(
            std::env::var_os("ATOOM_REQUIRE_STATE_KIT").is_none(),
            "ATOOM_REQUIRE_STATE_KIT is set and ATOOM_STATE_KIT_STORE is not"
        );
        eprintln!(
            "SKIP: ATOOM_STATE_KIT_STORE names no store socket; `just conformance-state` runs the kit"
        );
        return;
    };
    let cases = atoom_blocks_state::conformance::suite(atoom_socket::dial(&socket)).await;
    let mut out = Vec::new();
    let r = atoom_blocks_state::conformance::report(&cases, &mut out);
    print!("{}", String::from_utf8_lossy(&out));
    if let Err(e) = r {
        panic!("the state kit: {e:#}");
    }
}
