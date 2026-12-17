# 0052. Configuration is never signed: the signed mode is removed, and a loader reads the plain document its source serves

Status: accepted, 2026-12-17 (owner decision). Supersedes [0051](archive/0051-configuration-trusted-by-its-delivery-path.md), which moves to the archive. Partly supersedes [0019](0019-the-policy-bundle-and-its-loader.md) (the signed document, its publishers, co-signers and `seq`, steps 1 to 5 of its loading rules) and [0032](0032-signed-config-and-secrets-in-the-state-block.md) (the shared verifier `signed`, the signed config document of the state block, its `seq` rule and `GetSignedConfig`), and with it [0031](0031-an-allow-to-the-callers-own-ids.md)'s rule for `GetSignedConfig`. The rest of the three records stands: the bundle's payload, the strict profile, the bound, the reload rules, config items typed by a Protobuf message and secret names derived from the kind and the id.

## Context

[Record 0051](archive/0051-configuration-trusted-by-its-delivery-path.md) let a host load a plain document trusted by its delivery path and kept the signed mode beside it, as the default. It kept the signed mode for hosts that value a signing pipeline, or whose source many people can write to, and because the verifier was shared with other readers.

Neither reason holds now:

- **No host signs.** On 2026-12-17 the owner decided that no configuration of any product is signed: trust in a document is who may write its source, and which workload may read it. audit ([its record 0041](https://github.com/truvity/audit/blob/master/docs/decisions/0041-configuration-is-trusted-by-who-may-write-it-not-by-a-signature.md)), session and quota already read plain documents. sluis, the last host that verifies, moves its readers to the source mode of 0051 in its own change.
- **No other reader shares the verifier.** audit's loader no longer verifies, and no other library of this repository calls `signed`.

What is left is cost:

- two code paths in each loader, two test sets and two sets of vectors;
- a default that verifies a document nobody signs, so that every new host must opt out of the library's default to work at all;
- an RPC, `GetSignedConfig`, that answers only for a mode no host runs.

## Decision

### One mode: the plain document, trusted by its source

Every loader of this repository reads the plain document its source serves. There is no choice of mode, no signature and no publisher. The document is what [record 0051](archive/0051-configuration-trusted-by-its-delivery-path.md) called "trusted by the source", unchanged:

- **The document is the plain payload.** For a policy bundle, the bytes are the JSON object `ParseBundle` reads ([record 0019](0019-the-policy-bundle-and-its-loader.md)). For a config kind of the state block, the bytes are the items object of [record 0032](0032-signed-config-and-secrets-in-the-state-block.md), parsed under the strict profile (no duplicate member, at most 64 levels, each item typed and validated by its kind's message), or the opaque text.
- **A signed document is refused** as "not a plain document", so that a source still serving a JWS is found at the first read.
- **There is no `seq` floor.** The loader applies any valid document that differs from the one in force, an earlier one included, and answers "unchanged" for the same bytes. A rollback is a new write to the source.
- **The digest is the SHA-384 of the bytes,** as `sha384sum` gives it, and the audit record of a decision or a reload carries it.
- **The bound is 3 MiB,** and the all-or-nothing rules hold: a bad reload keeps the last good set, a cold start with no valid document fails, and a set is swapped whole.
- **The state block's item version of a config document** is a revision the process counts: 1 at the start, plus 1 for each document that differs. A conditional read and a page token still tell one document from the next.

### What is removed

| Library | Removed | Stays |
| --- | --- | --- |
| Go `policy` | `Options.Publishers`, `Options.Trust`, `TrustSigned`, `TrustSource`, `VerifyDocument`, `CompileVerified`, `Compare`, and the aliases of `signed` (`Publisher` and the rest) | `ParseBundle`, `Compile`, the loader, its outcomes and its reload rules |
| Rust `atoom-policy` | the signed loader | a loader of the plain bundle, the same rules as Go |
| Rust `blocks/state` | `Trust::Signed`, the publishers of `ConfigBinding`, the signed `check_dir`, `GetSignedConfig` in `atoom.state.v1alpha1` | `ConfigBinding::new(source)` and `config::check_dir` read the plain document |
| Go `signed`, Rust `atoom-signed` | the module and the crate | the strict JSON reader, which moves to `strictjson` (a Go module and the crate `atoom-strictjson`), so that a payload reader keeps the profile without a library named for signatures |

A host whose code pinned publishers no longer compiles. This is the point: a host that verified does not start reading unsigned documents without a change of its own code.

`ConfigBinding::trusted_source` and `config::check_dir_with_trust` (with `Trust::Source` and no publishers) stay for one minor release as deprecated names of the plain path, so that a host that already moved to the source mode of 0051 builds against the next release unchanged. The minor release after it removes them.

### The release

The removal is one change, released as one minor version with a `breaking:` label for each library it touches (`policy`, `signed`, `blocks/state`), as [record 0015](0015-versioning-and-consumption.md) asks of a breaking change before 1.0. `buf breaking` reports the removed RPC, and that is expected. The signed vectors and conformance cases go with the code; the plain ones stay.

### Out of scope

This record is about configuration only. The key port's signatures, the token block, the seal block, the signing of release artefacts and the sealing of audit records are unchanged.

## Consequences

- **The write permission of the source is the control,** for every host. A host must be able to say who may write its source and keep that narrow, and the reader's workload identity must be allowed to read it and nothing else.
- **There is no rollback floor anywhere.** The controls against a rollback are the source's: review of the change, an append-only history, and the write permission.
- **The integrity of a document in transit and at rest is the source's and the transport's,** as the socket guard and the workload identity of [record 0027](0027-a-network-listener-with-tls-and-workload-identity.md) provide.
- **A host that wants a signed document builds the check itself,** or asks for a new record. The library offers no half-supported mode.
- **One code path, one test set.** The loaders, the state block and their documentation lose the second mode.
- **A breaking release.** sluis moves to the source mode before it takes this release; no other consumer calls what is removed.

## Roads not taken

| Road | Why not |
| --- | --- |
| Keep the signed mode, as 0051 did, or keep it but make the source mode the default | No host signs and none will: the owner decided that no configuration is signed. A mode with no user still costs a code path, tests, vectors, documentation and an RPC, and a verifier kept for keys nobody signs with invites a host to depend on it again |
| Deprecate the signed mode for one release, then remove it | The only verifying host moves to the source mode in its own change before it takes this release. A deprecation would keep the whole signed path alive for nobody; only the two names that a moved host already calls are kept for one release |
| Keep the strict JSON reader in `signed` | The name would say the opposite of what the library does; `strictjson` says what it is and is what the plain readers need |
| Keep `GetSignedConfig` and have it always refuse | An RPC that always refuses is surface with no use; a caller learns more from a call that does not exist |
| Accept a JWS and read its payload without verifying it | A reader would then look like it checks a signature that nobody checks; a JWS is refused so that a stale source is found |
