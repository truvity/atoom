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
//!
//! The first two slices of the block are built: `Get`, `Write` and `Describe`, then `List` and `Watch`, over the store port.
//! `GetSignedConfig` and the reads of the config and secret classes answer `unimplemented` until their slice (record 0028, "The order of
//! the pull requests").

#[allow(clippy::all, missing_docs, unreachable_pub, unused_qualifications)]
mod generated {
    connectrpc::include_generated!();
}
pub use generated::*;

pub mod address;
pub mod client;
pub mod conformance;
pub mod hooks;
pub mod registry;
mod service;
mod store;
mod watch;

pub use service::{Clock, Options, StartError, StateBlock, start};
pub use store::Binding;
pub use watch::{BOOKMARK_EVERY, MAX_WATCHES_PER_CALLER};
