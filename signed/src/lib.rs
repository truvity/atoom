//! The signed document (record 0019, "The signed document"; record 0032): a JWS in the general JSON serialisation, ES384, whose
//! protected header names `kid`, `seq` and `kind`, verified under the keys a host pins ([`Publisher`]). Nothing here reads a payload or
//! links an engine, so that a reader of signed config without Cedar (the state block) verifies exactly as the policy loader does.
//!
//! - [`verify`]: steps 1 to 4, the structure, the headers, the keys and the signatures; [`sequence`]: step 5.
//! - [`json`]: JSON read with the two rules `serde_json` lacks (a duplicate member and a nesting deeper than 64 are refused), for a
//!   payload reader that holds the same profile.
//!
//! `atoom-policy` re-exports every name, so its callers do not change. The Go twin is the module `github.com/truvity/atoom/signed`;
//! both run the vectors in `testdata/`.

mod document;
pub mod json;

pub use document::{
    MAX_DOCUMENT, NotP384, Publisher, Refused, Sequence, Verified, hex, sequence, verify,
};
