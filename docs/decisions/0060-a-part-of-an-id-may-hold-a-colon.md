# 0060. A part of an id may hold a colon

Status: accepted, 2026-12-24 (owner decision). It refines the addresses of the `state` block ([record 0028](0028-the-state-block-and-its-registry-of-kinds.md)).

## Context

An id in the `state` block is one or more parts separated by `/`, and a part was limited to lower-case letters, digits, `-`, `_` and `.`. The rule came with the code from sluis's store. The store port is wider: a key is any printable ASCII without a space, and every driver keeps it as bytes.

Some ids are not the host's to choose. An OAuth client id is the audience of a token, so it is written in the configuration of every system that trusts the token. Names of the form `aws:reports:admin` and `k8s:main` are common there. A host that keeps its clients as config items could not use such a name as the id of the item. It would need a second name for each client and a table between the two.

## Decision

- **A part of an id may hold `:`** between two other characters, one at a time. Each piece between colons follows the rule of a part, so `a:b` is a part of an id, and `:a`, `a:`, `a::b` and `a:..` are not. The colons count for the 128 characters of the part.
- **Only the id.** A scope, a tenant, a kind's segment, an index name and the name of a caller or a declaration hold no colon, as before.
- **It holds for every kind**, config, durable, temp and counter: a host may put a client's id inside the id of another item.
- **A secret keeps its rule** ([record 0032](0032-signed-config-and-secrets-in-the-state-block.md)). Its source name is made from one kebab-case part, so an id with a colon names no secret and a read of it is refused.
- **The separator stays `/`.** A colon divides nothing for the block: the caller's own ids are the ids under `<caller>/`, so `a:b/x` is not an id of the caller `a`.

## Consequences

- No stored key changes, and no key that was valid becomes invalid.
- The change adds to the contract. An older block, or an older client library, refuses an id with a colon as `invalid_argument` with the reason `address`. A host updates both before it writes one.
- The Go functions `ValidateID` and `ValidateAddress` and the Rust `invalid_id_part` accept the new form. `ValidIDPart` and `valid_id_part` are new; `ValidPart` and `valid_part` are unchanged.
- An item with a colon in its id cannot be exported under that id: the destination port's address has no colon.

## Roads not taken

| Road | Why not |
| --- | --- |
| A second name beside the id | Two names for one thing, a table between them, and one more lookup on the path of each token |
| Encode the colon in the id, for example as `_3a` | The stored name differs from the one in logs, in the configuration and in tokens |
| Every printable character that the store port allows | An upper-case letter, `%` or `*` in an id brings doubts about case and escaping that no host asked for |
| Allow the colon in every part of an address | No host asked for a tenant, a scope or a kind with a colon |
