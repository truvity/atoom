# Documentation

The entry point to the documents of atoom. The [root README](../README.md) says what atoom is. This page lists where each document is.

## The repository

- [Architecture](architecture.md): the layout of the repository, the kinds of thing in it and the dependency rules.
- [Packages, images and tarballs](packages.md): every driver in every form it is released in, Lambda included.
- [Releasing](release.md): how a release is made, step by step.
- [Provenance](provenance.md): where the code and the documents came from.

## Shared rules

- [The socket guard](socket-guard.md): how every thin main guards its UNIX socket.
- [The call context](call-context.md): the deadline and the correlation id that every client of a port sends and every thin main hands down.

## Plan and decisions

- [The plan](plan.md): what is built, and the steps that come next.
- [Decision records](decisions/README.md): what was decided and why, one record each.
- [Archive](archive/README.md): the extraction plan, as history.

## Ports

Each port page says what the port abstracts, its contract and what its kit proves.

- [key](../key/docs/key-port.md): private keys: sign, agree, attest.
- [store](../store/docs/store-port.md): items with versions, expiry, indexes and a change log.
- [source](../source/docs/source-port.md): named values and their bytes.
- [blob](../blob/docs/blob-port.md): write-once objects and conditional pointers.
- [transport](../transport/docs/transport-port.md): a durable ordered queue.
- [index](../index/docs/index-port.md): a search index of an append-only log.
- [destination](../destination/docs/destination-port.md): where a published document goes.

## Libraries

- [directory](../directory/docs/directory-port.md): the port for reading a company directory, with its drivers [google](../directory/google/README.md), [entra](../directory/entra/README.md) and [memory](../directory/memory/README.md).

## Blocks

Each block page says what the block is built from and what its contract guarantees.

- [seal](../blocks/seal/docs/seal-block.md): data keys per purpose and scope, sealing, keyed hashes and signing.
- [token](../blocks/token/docs/token-block.md): compact JWS signed by purpose, with a rotation ring of keys.
- [state](../blocks/state/docs/state-block.md): a registry of kinds that each product declares.

## Drivers

Each driver has a README and a docs folder.

| Port | Driver | README | Docs folder |
| --- | --- | --- | --- |
| key | software | [README](../key/software/README.md) | [docs](../key/software/docs/) |
| key | yubikeypiv | [README](../key/yubikeypiv/README.md) | [docs](../key/yubikeypiv/docs/) |
| key | awskms | [README](../key/awskms/README.md) | [docs](../key/awskms/docs/) |
| key | yubikey | [README](../key/yubikey/README.md) | none yet |
| store | rqlite | [README](../store/rqlite/README.md) | [docs](../store/rqlite/docs/) |
| store | memory | [README](../store/memory/README.md) | [docs](../store/memory/docs/) |
| store | dynamodb | [README](../store/dynamodb/README.md) | [docs](../store/dynamodb/docs/) |
| store | postgres | [README](../store/postgres/README.md) | [docs](../store/postgres/docs/) |
| source | file | [README](../source/file/README.md) | [docs](../source/file/docs/) |
| source | credential | [README](../source/credential/README.md) | [docs](../source/credential/docs/) |
| source | appconfig | [README](../source/appconfig/README.md) | [docs](../source/appconfig/docs/) |
| source | ssm | [README](../source/ssm/README.md) | [docs](../source/ssm/docs/) |
| blob | fs | [README](../blob/fs/README.md) | [docs](../blob/fs/docs/) |
| blob | fsdir | [README](../blob/fsdir/README.md) | [docs](../blob/fsdir/docs/) |
| blob | fsreadonly | [README](../blob/fsreadonly/README.md) | [docs](../blob/fsreadonly/docs/) |
| blob | s3 | [README](../blob/s3/README.md) | [docs](../blob/s3/docs/) |
| transport | spool | [README](../transport/spool/README.md) | [docs](../transport/spool/docs/) |
| transport | nats | [README](../transport/nats/README.md) | [docs](../transport/nats/docs/) |
| transport | sqs | [README](../transport/sqs/README.md) | [docs](../transport/sqs/docs/) |
| index | sqlite | [README](../index/sqlite/README.md) | [docs](../index/sqlite/docs/) |
| destination | dir | [README](../destination/dir/README.md) | [docs](../destination/dir/docs/) |

## Shared libraries

- [common](../common/README.md): the types every port speaks; [docs](../common/docs/).
- [socket](../socket/README.md): the socket host and its guard; [docs](../socket/docs/).
- [driver](../driver/README.md): the registry that binds drivers by name; [docs](../driver/docs/).
- [policy](../policy/README.md): the policy bundle and its loader; [docs](../policy/docs/).
- [strictjson](../strictjson/README.md): the strict JSON reader of a config document; [docs](../strictjson/docs/).

## Changes

- [Changelog](../CHANGELOG.md): what changed in each release, and what is on `master` since.
