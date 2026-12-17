# 0051. Configuration trusted by its delivery path

Status: superseded by [0052](../0052-configuration-is-never-signed-and-the-signed-mode-is-removed.md), 2026-12-17: the signed mode is removed, and the source mode below is the only one. Was: accepted, 2026-12-17 (owner decision). Amends [0019](../0019-the-policy-bundle-and-its-loader.md) (its loader reads a signed document and needs publishers) and [0032](../0032-signed-config-and-secrets-in-the-state-block.md) (the state block's config documents are signed). The signed path of both stays, unchanged and available; it is no longer the only one.

## Context

[Record 0019](../0019-the-policy-bundle-and-its-loader.md) made a policy bundle a signed document, and [record 0032](../0032-signed-config-and-secrets-in-the-state-block.md) did the same for the config documents of the state block. A loader refuses a document that is not signed by a key the host pins, and holds its `seq` against the one in force.

That has a cost and a limit.

- **An offline signing step.** Each change of a document goes through a signer that is not the place the change is reviewed in. A pipeline needs a key service or a card, a published key set and a way to carry `seq`. For a document that a team already reviews and merges, this is a second process with its own failures.
- **The verify key usually travels with the document.** The host pins its keys in its own configuration, but that configuration is commonly delivered by the same path as the document. Whoever can write the one can write the other, so at run time the signature adds little trust beyond the path.

What decides who may change a document is where it is written and who may write there: review before the merge, and the access control of the source (IAM, RBAC, file permissions) after it. The reader also has an identity, and the source can say which workloads may read.

Hosts differ. Some have a signing pipeline they value and a source that many people can write to; others have a source that only a reviewed process can write to. The library does not know which it is in ([record 0021](../0021-drivers-know-no-deployment-shapes.md): hosts decide).

## Decision

### Hosts choose how their documents are trusted

A loader takes the trust of its documents as a choice of the host, under the same names in the Go policy loader and the Rust state block. The Rust policy loader (`atoom-policy`) has the signed mode only until a host needs the other.

| | Go (`policy`) | Rust (`blocks/state`) |
| --- | --- | --- |
| The choice | `Options.Trust` | `ConfigBinding` (`Trust`) |
| Signed | `TrustSigned`: publishers required; the behaviour of 0019 and 0032 | `Trust::Signed`: `ConfigBinding::new(source, publishers)` |
| Trusted by the source | `TrustSource`: no publishers | `Trust::Source`: `ConfigBinding::trusted_source(source)` |

The library prefers neither mode. A host that runs signed keeps running it; a host that trusts its source says so. The zero value of the Go option is `TrustSigned`, and the Rust constructor `ConfigBinding::new` is signed, so that a host written before this record keeps verifying and a document is never read unsigned by omission: reading one unsigned is a line in the host's code.

### What the source-trusted mode is

- **A document is the plain payload.** For a policy bundle, the bytes are the JSON object `ParseBundle` reads (`schema`, `policies`, and the other members of record 0019). For a config kind, the bytes are the payload of record 0032: the items object, parsed under the same strict profile (no duplicate member, at most 64 levels, each item typed and validated by its kind's message), or the opaque text. Nothing else about the payload changes.
- **There is no signature and no publisher.** A host that sets the source mode and also pins publishers is refused at its start, because a document is signed or trusted by its source, not both. A signed document given to this mode is refused as "not a plain document", so that a host that moved a source from one mode to the other finds out at the first read, not when the JWS is parsed as a bundle and fails on a member.
- **There is no `seq` floor.** The loader applies any valid document that differs from the one in force, an earlier one included, and answers "unchanged" for the same bytes. A rollback is a new write to the source.
- **The digest is the SHA-384 of the bytes.** It is what `sha384sum` says of the file, and what the audit record of a decision or a reload carries, as before.
- **The bound is the same,** 3 MiB, and the same all-or-nothing rules hold: a bad reload keeps the last good set, a cold start with no valid document fails, and a set is swapped whole.
- **The state block's `GetSignedConfig` refuses** a document trusted by its source (`failed_precondition`, reason `unsigned`): there is no JWS to give back. The item version of such a document is a revision that the process counts (1 at the start, plus 1 for each document that differs), so that a conditional read and a page token still tell one document from the next; it is not a number the document carries.
- **The offline check** of the state block takes the same choice (`config::check_dir_with_trust`); `check_dir` stays the signed one.

### The signed mode stays

`VerifyDocument`, `CompileVerified`, `verify`, `sequence` and the rest of the signed path are unchanged. A host that wants a document verified by a key that is not delivered with it, or a rollback floor, runs `TrustSigned`.

## Consequences

- **No rollback floor in the source mode.** A source that can be written back to an earlier document is rolled back. The controls are the ones of the source: review of the change, an append-only history there, and the write permission.
- **The write permission of the source is the control.** Who may write the source decides what the host decides. A host that runs the source mode must be able to say who that is, and keep it narrow; the reader's workload identity must be allowed to read it and nothing else.
- **A host must say which mode it runs.** The library prefers neither, and a host's code names its mode. A host that omits the choice gets the signed mode, which needs publishers, so an unsigned read is never implied.
- **The two modes do not mix in one loader.** A host that wants some documents signed and some not runs two loaders, each with its own source.
- **A document's integrity in transit and at rest is the source's and the transport's,** as the socket guard and the workload identity of [record 0027](../0027-a-network-listener-with-tls-and-workload-identity.md) provide; the library no longer adds a check of its own in this mode.
- **Additive.** No existing call changes, so this is not a breaking change of any library.

## Roads not taken

| Road | Why not |
| --- | --- |
| Drop the signed mode | Hosts that value a signing pipeline, or whose source many people can write to, keep a use for it, and the verifier is shared with other readers ([record 0032](../0032-signed-config-and-secrets-in-the-state-block.md)) |
| Make the source mode the default, or the signed mode the only one | The library does not prefer a mode: a host chooses, and an unsigned read is never implied by an omitted option |
| Accept both forms in one loader, whichever the source serves | A source that is meant to be signed would then be read unsigned the day its signature is stripped; the mode is the host's statement of what its source is |
| Keep a `seq` in the plain document | It is a number the writer sets, with no key behind it; it would give the look of a rollback floor and none of its guarantee |
| Pin the publishers in the document | Rejected already in [record 0019](../0019-the-policy-bundle-and-its-loader.md): a key is pinned by the host and never by a document |
