// Package state is the Go side of the state block of atoom (docs/state-block.md, record 0028): the generated stubs of its contract
// (atoom.state.v1alpha1.StateService, in gen/) and the typed client of one kind, Client[T], moved from sluis's Go kit.
//
// The block itself is Rust, the crate atoom-blocks-state in this directory (record 0008: one implementation, in the language of its main
// host). A Go consumer reaches it over a socket. The client binds a kind by its segment and its Protobuf message; the declaration of the
// kind describes it. A call names no caller (the host learns it from the transport) and no scope (the instance's).
//
// This first slice of the block serves Get, Write and Describe; the client has Get and the writes. List and Watch follow with their
// slice.
package state
