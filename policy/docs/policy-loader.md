# The policy loader

How a consumer loads a Cedar policy bundle and decides with it, in Go and in Rust. The decisions are [record 0011](../../docs/decisions/0011-cedar-as-a-library.md) (Cedar as a library), [record 0019](../../docs/decisions/0019-the-policy-bundle-and-its-loader.md) (the format and the rules) and [record 0052](../../docs/decisions/0052-configuration-is-never-signed-and-the-signed-mode-is-removed.md) (no configuration is signed); this page is how to use them.

## Publishing a bundle

1. Write the payload: a JSON object with `schema` (Cedar schema syntax), `policies` (id to one static policy), and, when needed, `templates` (id to one template) and `links`. An id is 1 to 128 characters of letters, digits and `.`, `_`, `-`, `:`, `/`, starting with a letter or a digit.
2. Put it where the consumer's source reads it, as it is: `policy-bundle.jws` for the file driver (the driver keeps the name; the bytes are the plain payload), or the configuration of AppConfig or the parameter of SSM that the host's driver reads.

The bundle is not signed ([record 0052](../../docs/decisions/0052-configuration-is-never-signed-and-the-signed-mode-is-removed.md)). It is trusted by who may write its source and by the workload identity of the reader: keep the write permission of the source narrow, and let the reader read it and nothing else.

- **The document is the payload.** The bytes the source serves are the JSON object of step 1, at most 3 MiB. There is no signature, no `kind` and no `seq`.
- **No floor.** A valid document that differs from the one in force replaces it, an earlier one too; the same bytes are `Unchanged`. A rollback is a write to the source, and the controls against one are the source's: review, history and the write permission.
- **The digest** is the SHA-384 of the bytes, as `sha384sum` shows it.
- **Refusals.** A signed document (a JSON object with a `payload` string and a `signatures` list, a JWS) is `ErrNotPlain` in Go and `LoadError::NotPlain` in Rust: "not a plain document: it is a signed document (a JWS), and the loader reads the bundle payload itself", so that a source that still serves a JWS is found at the first read. A document larger than 3 MiB is `ErrTooLarge` (`LoadError::TooLarge`).

## Loading

- **The cold start** (`New` in Go, `Loader::start` in Rust) reads the bundle once, compiles and validates it, and fails when there is no valid set. A host that gets an error does not start.
- **Run** (`Loader.Run`, `Loader::run`) keeps the set current, as the source's `Capabilities` say: a watch for a `NOTIFY` source, a read after `poll_after` for a `POLL` source, nothing for a `NONE` source (it returns at once). Reads are at least `MinInterval` apart (one second by default), and each sends the version label in force.
- **Reload** (`Loader.Reload`, `Loader::reload`) is one pass, for a host that reloads on its own signal. The outcome is `Applied`, `Unchanged`, `Rejected` (the document or the bundle was refused) or `Unavailable` (the source could not be read). Only `Applied` changes the set; the others keep the last good set, and the set is swapped whole.
- **OnReload** (`Options.OnReload`, `Options::on_reload`) is told the outcome of the start and of every pass that is not `Unchanged`, with the digest in force: the host's audit record of a reload or a refused bundle.

| Option | Default | |
| --- | --- | --- |
| Source | required | a client of the source port |
| Name | `policy-bundle` | the name read from the source |
| MinInterval | 1 s | the least time between two reads by Run |
| PollEvery | 30 s | a POLL source without `poll_after`; a NOTIFY source whose watch cannot be opened |

## Deciding

- The caller gives the principal, the action, the resource, the context and the entities the request touches. The action entities come from the schema: the caller does not give them.
- Go: `Set.Decide(Request{...})` with cedar-go's types (`types.EntityUID`, `types.Record`, `types.EntityMap`). Rust: build the entities with `Set::entities` or `Set::entities_from_json` and the context with `Set::context_from_json`, then `Set::decide`. The entity builders return `CheckedEntities`, the only entities `Set::decide` takes, so entities are checked against the schema in both languages: entities built another way (`Entities::from_json_value(v, None)`, `Entities::empty()`) do not compile as the entities of a decision, and `CheckedEntities` of another set (taken before a reload) are a misfit of their own rule, `the entities of another set`, apart from the schema's `the entities`.
- A request, a context or an entity that does not fit the schema is a **misfit** (`*Misfit` in Go, `Err(Misfit)` in Rust): deny.
- A decision carries `Allow`, the policies that determined it (`Reasons`), the policies that errored (`Errors`, which count as neither permit nor forbid), and the `Digest` of its set. Put the digest in the audit record of the decision.
- A decision does no I/O: take the set once (`Current()`, `current()`) and decide as often as needed.

## Refusals

A refused document is `ErrNotPlain` or `ErrTooLarge` (Go), `LoadError::NotPlain` or `LoadError::TooLarge` (Rust); a refused bundle is a `Fault` with a class (`payload`, `schema`, `policy`, `template`, `link`, `validation`, `unsupported`) and the id at fault. None of them quotes the document.

## The decision test set

`policy/testdata/`:

| File | What | Cases |
| --- | --- | --- |
| `bundles.json` | payloads: the ids loaded, or the class and id of the fault | about fifty |
| `decisions.json` | bundles, requests, entities and the decisions | about thirty-five |

The Go tests (`vectors_test.go`) and the Rust tests (`tests/vectors.rs`) run every file; `just test` runs both. The verdict of a case is `cedar-policy`'s; where `cedar-go` differs, the case says `expect_go` and `gap`, and the Go tests hold it to that, so a gap that closes fails until the file is changed. A new case is a new entry in the JSON; both suites pick it up. The strict JSON reader that both parse the payload with has its own vectors, in [`strictjson`](../../strictjson/README.md).

## Known gaps of cedar-go

| Gap | What the Go library does |
| --- | --- |
| No templates | refuses a bundle with a template or a link as `unsupported` |
| A policy no request can satisfy (a principal type the action does not apply to) | refuses it as `validation`; `cedar-policy` warns and loads it |
| The JSON form of a context | the test reads it without the schema, so a string is not taken as an extension value (a test-input difference) |
