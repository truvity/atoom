//! Runs the kit's cases of the thin main (`conformance::thin_main`): the executable `block-state` this crate builds, over the store driver
//! on the socket that `ATOOM_STATE_KIT_STORE` names. `just conformance-state` serves `store/memory` there and runs this test
//! (tools/scripts/conformance-state.sh). Without the variable the test says that it did not run and why; `ATOOM_REQUIRE_STATE_KIT=1`
//! makes that a failure.

use std::path::{Path, PathBuf};

#[tokio::test(flavor = "multi_thread")]
async fn the_thin_main_over_a_store_socket() {
    let Some(socket) = std::env::var_os("ATOOM_STATE_KIT_STORE").map(PathBuf::from) else {
        assert!(
            std::env::var_os("ATOOM_REQUIRE_STATE_KIT").is_none(),
            "ATOOM_REQUIRE_STATE_KIT is set and ATOOM_STATE_KIT_STORE is not"
        );
        eprintln!(
            "SKIP: ATOOM_STATE_KIT_STORE names no store socket; `just conformance-state` runs the thin main's cases"
        );
        return;
    };
    let binary = Path::new(env!("CARGO_BIN_EXE_block-state"));
    let cases = atoom_blocks_state::conformance::thin_main(binary, &socket).await;
    let mut out = Vec::new();
    let r = atoom_blocks_state::conformance::report(&cases, &mut out);
    print!("{}", String::from_utf8_lossy(&out));
    if let Err(e) = r {
        panic!("the thin main's cases: {e:#}");
    }
}
