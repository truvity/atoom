//! Test support (feature `testing`): TEST ONLY, never for a program.
//!
//! - [`Recorder`]: a server on a socket that records the deadline and the correlation id each call carried, for the tests of a port's
//!   client.
//! - [`pki`]: a certificate authority that writes CA files and certificate pairs, for a host of the network listener and its clients.
//! - [`issuer`]: a fake issuer of projected Kubernetes ServiceAccount tokens on an https server of the loopback (the discovery document
//!   and the key set) with a minter whose every header field and claim is settable, so that a consumer tests its host over the network
//!   with no cluster.
//!
//! The Rust counterpart of the Go `socket/sockettest`. Its functions panic on a failure, as a test helper does.

pub mod issuer;
pub mod pki;
mod recorder;

pub use recorder::{Recorder, Sent};
