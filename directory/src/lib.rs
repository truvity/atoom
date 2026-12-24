//! The directory port: the contract for reading a company directory (Google Workspace, Microsoft Entra): the tenant, accounts,
//! groups and their direct members, read only.
//!
//! The contract is the proto package `atoom.directory.v1alpha1` (`DirectoryService`); the generated messages, the client
//! (`DirectoryServiceClient`) and the service trait are in [`atoom::directory::v1alpha1`]. The drivers are Go. The Go twin is the
//! module `atoom.id/directory`.

#[allow(clippy::all, missing_docs, unreachable_pub, unused_qualifications)]
mod generated {
    connectrpc::include_generated!();
}
pub use generated::atoom;
