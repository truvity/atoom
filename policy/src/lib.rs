//! The Cedar policy loader (record 0019, as record 0052 left it): a policy bundle read through the source port as the plain document its
//! source serves, validated against its schema in strict mode and swapped in atomically, and decisions with `cedar-policy` that carry the
//! digest of their set. There is no signature, no publisher and no `seq`: trust in a document is who may write its source and which
//! workload may read it.
//!
//! The layers, each usable alone:
//!
//! - [`Bundle::parse`] and [`Set::compile`]: the payload (schema, policies, templates, links), read under the strict profile of
//!   `atoom-strictjson` and validated in strict mode.
//! - [`Set::decide`]: one decision over the entities the caller gives, checked against the schema by the set first
//!   ([`CheckedEntities`]), with no I/O, carrying the digest of the set.
//! - [`Loader::start`], [`Loader::reload`] and [`Loader::run`]: the cold start, the atomic swap, the last good set and the refresh. A
//!   signed document (a JWS) is refused ([`LoadError::NotPlain`]), and a document with the digest in force is the same, while any other
//!   valid one replaces the set.
//!
//! Cedar is used as a library (record 0011): the request, the context and the entities are `cedar-policy`'s own types. The Go twin is
//! the module `github.com/truvity/atoom/policy`; both run the decision test set in `testdata/`.

mod bundle;
mod loader;
mod set;

pub use bundle::{Bundle, Class, EntityRef, Fault, Link};
pub use loader::{
    DEFAULT_MIN_INTERVAL, DEFAULT_NAME, DEFAULT_POLL_EVERY, LoadError, Loader, MAX_DOCUMENT,
    OnReload, Options, Outcome, Pass,
};
pub use set::{CheckedEntities, Decision, Misfit, Set, uid};

/// The engine itself, for the types a caller builds a request with.
pub use cedar_policy;
