// Package state is the Go side of the state block of atoom (docs/state-block.md, record 0028): the generated stubs of its contract
// (atoom.state.v1alpha1.StateService, in gen/) and the typed client of one kind, Client[T], moved from sluis's Go kit.
//
// The block itself is Rust, the crate atoom-blocks-state in this directory (record 0008: one implementation, in the language of its main
// host). A Go consumer reaches it over a socket. The client binds a kind by its segment and its Protobuf message; the declaration of the
// kind describes it. A call names no caller (the host learns it from the transport) and no scope (the instance's).
//
// The client has Get, List, the writes and, for a counter kind, Count (record 0041). It has no Watch: a Go consumer that follows a kind lists it again, and the list-watch loop
// is the Rust client's (atoom_blocks_state::client::watch).
package state
