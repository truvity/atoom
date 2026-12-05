//! The kit of the state block (record 0028, "The kit"; docs/state-block.md, "The kit"): the cases every host of the block passes, taken
//! from sluis store@'s tests and made generic.
//!
//! [`suite`] hosts the block in this process, over the store driver it is given (bound to both the durable and the temp class), with
//! the kit's own declaration of test kinds ([`declaration`]) and a rules hook of its own, and calls it through an in-memory transport,
//! so that every hop is a ConnectRPC call. Each run serves a scope of its own (`kit-<time>-<n>`), so it can run twice against one store.
//! `just conformance-state` runs it over `store/memory` on a socket (tools/scripts/conformance-state.sh).
//!
//! The kit is a module of the block's crate, not a crate of its own: a crate at `blocks/state/conformance` would be a library three
//! levels below the root, which the dependency rules refuse.

mod cases;
mod config_secrets;
mod counters;
mod lease;
mod list_watch;
mod thin_main;

use std::future::Future;
use std::io::Write;
use std::time::Duration;

pub use cases::{declaration, suite};
pub use thin_main::thin_main;

/// The result of one case.
#[derive(Clone, Debug)]
pub struct Case {
    /// The name of the case.
    pub name: &'static str,
    /// Whether it passed.
    pub passed: bool,
    /// Why it failed; empty when it passed.
    pub detail: String,
}

/// How long one case may take.
const CASE_TIMEOUT: Duration = Duration::from_secs(30);

async fn run_case(name: &'static str, fut: impl Future<Output = anyhow::Result<()>>) -> Case {
    let r = match tokio::time::timeout(CASE_TIMEOUT, fut).await {
        Ok(r) => r,
        Err(_) => Err(anyhow::anyhow!("the case did not end in {CASE_TIMEOUT:?}")),
    };
    match r {
        Ok(()) => Case {
            name,
            passed: true,
            detail: String::new(),
        },
        Err(e) => Case {
            name,
            passed: false,
            detail: format!("{e:#}"),
        },
    }
}

/// Prints each case (name and result) and fails when a case failed, and when no case ran: a suite that ran nothing proved nothing.
///
/// # Errors
///
/// A failed case, or no case at all.
pub fn report(cases: &[Case], out: &mut impl Write) -> anyhow::Result<()> {
    anyhow::ensure!(!cases.is_empty(), "no case ran");
    let mut failed = 0usize;
    for c in cases {
        if c.passed {
            writeln!(out, "PASS {}", c.name)?;
        } else {
            failed += 1;
            writeln!(out, "FAIL {}: {}", c.name, c.detail)?;
        }
    }
    writeln!(
        out,
        "{} cases, {} passed, {failed} failed",
        cases.len(),
        cases.len() - failed
    )?;
    anyhow::ensure!(failed == 0, "{failed} of {} cases failed", cases.len());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_suite_that_ran_nothing_fails() {
        assert!(report(&[], &mut Vec::new()).is_err());
    }

    #[test]
    fn a_failed_case_fails_the_report_and_is_named() {
        let cases = [
            Case {
                name: "a",
                passed: true,
                detail: String::new(),
            },
            Case {
                name: "b",
                passed: false,
                detail: "because".into(),
            },
        ];
        let mut out = Vec::new();
        assert!(report(&cases, &mut out).is_err());
        let out = String::from_utf8(out).expect("utf-8");
        assert!(
            out.contains("PASS a") && out.contains("FAIL b: because"),
            "{out}"
        );
    }

    #[test]
    fn the_declaration_of_the_kit_merges() {
        crate::registry::Registry::merge(&[declaration()]).expect("the kit's declaration");
    }
}
