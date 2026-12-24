# 0062. The directory is a Go library with drivers, not a port

Status: proposed, 2026-12-24

## Context

Two services need the same answers from a company's directory: who the people are, who is suspended, and who is directly in a group. One of them already has a Google Workspace reader of its own. A second copy of such a reader is where two services start to disagree about who has access.

[Record 0002](0002-ports-and-drivers-over-connectrpc.md) makes a shared abstraction a port: a Protobuf contract, stubs, a kit over ConnectRPC, and drivers that each have a thin main. [Record 0009](0009-connectrpc-in-process.md) has a consumer call it through the generated client.

## Decision

`directory` is a Go interface with drivers as libraries: no Protobuf contract, no socket, no thin main, no row in the release table of the drivers. Both consumers are Go, both link the reader into their own process, and the credential is the host's.

- The drivers are modules of their own, as a port's drivers are, and obey the same dependency rules.
- The conformance suite is a Go package, `directory/directorytest`, run by each driver's tests. The HTTP drivers have simulated servers as test support.
- The dependency rules take `directory` for a port, which it satisfies: it requires nothing.

## Consequences

- A consumer in another language cannot use it.
- Moving to a port later adds a contract over the same interface; the drivers stay.

## Roads not taken

| Road | Why not |
| --- | --- |
| A port with a Protobuf contract | a contract, stubs, a socket kit, thin mains and released packages for two Go consumers that embed the reader |
| Each service keeps its own reader | two readings of suspension, nesting and partial pages |
| The provider's client libraries | large dependency graphs for a few GET requests |
