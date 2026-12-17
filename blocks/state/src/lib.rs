//! The state block (record 0028; docs/state-block.md): items of declared kinds, addressed by tenant, kind and id, kept in the store port
//! per storage class, with the registry of kinds that each consumer declares and the host merges. Moved from sluis store@, which becomes
//! its host.
//!
//! - The contract is the proto package `atoom.state.v1alpha1` (`StateService`); the generated messages, the client
//!   (`StateServiceClient`) and the service trait (`StateService`, `StateServiceExt`) are in [`atoom::state::v1alpha1`]. The index
//!   entries an item carries are `atoom.common.v1alpha1.IndexEntry`, which this crate generates as a wire-identical copy of its own.
//! - [`start`] checks the [`Options`] (the scope, the declarations, the rules hook, the bindings of the storage classes) and gives the
//!   [`StateBlock`], whose [`StateBlock::router`] a host serves on a socket or calls in its own process ([`atoom_socket::in_process`]).
//! - [`registry`] merges the declarations; [`hooks`] is what the host plugs in; [`address`] is the address and the key a driver sees.
//! - [`client::State`] is the typed client of one kind.
//! - [`conformance`] is the kit: the cases every host of the block passes, over a store driver it is given.
//! - [`files`] is what the thin main `block-state` reads: the declarations and the rules file, and its hooks.
//!
//! The first three slices of the block are built: `Get`, `Write` and `Describe`, then `List` and `Watch`, over the store port; then the
//! config and the secrets over the source port ([`config`], [`secret`]; record 0032, as record 0052 left it): each config document the
//! plain payload its source serves, read under the strict profile of `atoom-strictjson`, its items typed and validated by each kind's
//! Protobuf message, and secrets read by the name derived from their kind and id. Then the counters (record 0041): a counter kind kept
//! in the temp or the durable store by its TTL, and `Count`, one conditional `Add` of the store per call. Then the lease form (record
//! 0042): a temp kind whose version only grows, kept after the lease ends for the time its declaration names.

#[allow(clippy::all, missing_docs, unreachable_pub, unused_qualifications)]
mod generated {
    connectrpc::include_generated!();
}
pub use generated::*;

pub mod address;
pub mod client;
pub mod config;
pub mod conformance;
pub mod files;
pub mod hooks;
mod lease;
pub mod registry;
pub mod secret;
mod service;
mod store;
mod watch;

/// Kept for one minor release with [`ConfigBinding::trusted_source`] and [`config::check_dir_with_trust`] (record 0052).
#[allow(deprecated)]
pub use config::Trust;
pub use config::{ConfigBinding, ConfigError, Reloaded, Reloader};
pub use service::{Clock, Options, StartError, StateBlock, start};
pub use store::Binding;
pub use watch::{BOOKMARK_EVERY, MAX_WATCHES_PER_CALLER};
