# 0062. The company directory is a read-only ConnectRPC port with drivers

Status: proposed, 2026-12-24

## Context

Services need the same answers from a company's directory: who the accounts are, who is suspended, and who is directly in a group. More than one directory is in use (Google Workspace, Microsoft Entra), and more than one service reads them. A second copy of a reader is where two services start to disagree about who has access.

[Record 0002](0002-ports-and-drivers-over-connectrpc.md) makes a shared abstraction a port: a Protobuf contract, stubs, a kit over ConnectRPC, and drivers. [Record 0009](0009-connectrpc-in-process.md) has a consumer call it through the generated client, in one process as well as over a socket.

## Decision

`directory` is a port, `atoom.directory.v1alpha1.DirectoryService`, as [its page](../../directory/docs/directory-port.md) states it: `Capabilities`, `GetTenant`, `GetAccount`, `GetGroup`, `ListAccounts`, `ListGroups`, `ListGroupsOf`.

- Read only: no call writes, and no driver asks for a write grant.
- A full answer or a refusal; long lists are streams, and a stream that does not end cleanly is no answer.
- Only the reason `absent` says that something is not there. The reason `schema` is for a read of one thing; lists and the tenant answer `engine` to whatever the provider calls wrong.
- Where a provider leaves something out without saying so, the driver refuses: Entra's groups of an account need the host's word that it reads hidden members.
- The port carries nothing of a driver's error; the host of the handler can ask to be told of it, without its causes.
- Permanent ids on every account, group and member; direct members only, a nested group reported as a member of kind group.
- The host gives a driver its credential in code. A driver keeps none, asks for no consent and revokes nothing.
- The drivers are `google`, `entra` and `memory`, each a module of its own. A driver implements one Go interface, and one handler in the port module serves it, so that the refusals are written once.
- The conformance kit speaks to the port's client. Each driver's tests run it in process over a simulated directory; `just conformance` runs it over a UNIX socket against the served memory driver, where the cases that order a failure do not run.

The contract starts at `v1alpha1`: a second consumer may change it.

## Consequences

- A consumer in any language can use it through a served driver.
- A host in Go links a driver and calls it in process; the credential does not leave the process.
- No driver has a thin main or a row in the release table yet: how a served driver takes its credential is not decided. Until then the port is used in process.
- A list is read whole by the driver before it is sent, so memory grows with the directory.

## Roads not taken

| Road | Why not |
| --- | --- |
| A Go library without a contract | record 0002 makes a shared abstraction a port; a consumer in another language could not use it, and the refusals would be each caller's own reading |
| Each service keeps its own reader | two readings of suspension, nesting and partial pages |
| The provider's client libraries | large dependency graphs for a few GET requests |
| Following nested groups in the driver | it would turn a report into a grant; what a nested group means is the consumer's rule |
