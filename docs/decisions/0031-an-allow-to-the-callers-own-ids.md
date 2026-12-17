# 0031. An allow to the caller's own ids: the rules hook narrows a call per caller, kind and verb

Status: accepted, 2026-12-01 (the owner's answer; step B7 of the [plan](../plan.md)). Partly supersedes [0028](0028-the-state-block-and-its-registry-of-kinds.md): its line "It answers allow, or a refusal with a rule name" in "Hooks", where an allow now says whether it is to the caller's own ids only. Partly superseded by [0052](0052-configuration-is-never-signed-and-the-signed-mode-is-removed.md): its rule for `GetSignedConfig` lapses with the RPC, which is removed.

## Context

Record 0028 gives a kind a flag, `self_scoped`: its ids start with an owner's name, and a `List` or a `Watch` of it sees the caller's own ids only. The flag is the kind's, so it holds for every caller and every verb.

sluis does not decide it per kind. Its rule is of a caller, a kind and a verb (`store_self_scoped_for` in store@): an actor that reads `Tunables` or `LogSettings` reads its own ids only, and another actor of the same kind reads every id. With the flag alone, sluis must either declare those kinds self-scoped, which narrows every reader, or leave the narrowing to its rules hook, which can refuse a listing but cannot narrow it.

## Decision

- **The rules hook's allow says how far it allows.** `hooks::Rules::check` answers `Result<Allow, Refusal>`, where `Allow` is `Any` (the call as asked) or `OwnIds` (the caller's own ids only). The host decides it per call: it sees the caller, the verb, the kind, the tenant and the id, as before.
- **An own id** is one whose first part is the caller's name, `<caller>/...`, as for a self-scoped kind.
- **The block applies `OwnIds`**, after the rules and before any data is touched:
  - a `Get` of an id that is not the caller's own is `permission_denied` with the reason `rule`, at `address.id`;
  - a write operation of such an id refuses the batch, `permission_denied`/`rule` at `operations[i].address.id`;
  - a `List` and a `Watch` see the caller's own ids only (the prefix `<caller>/`), and a listing by an index is `permission_denied`/`rule` at `index`, because an index cannot be narrowed to a prefix of ids;
  - `GetSignedConfig`, when the config slice serves it, refuses the whole document to such a caller, because one document holds every caller's items (sluis's rule);
  - `Describe` names no id, and the allow means nothing there.
- **The flag keeps working.** A self-scoped kind still narrows every `List` and `Watch` to the caller's own ids, whatever the hook answers, and the hook still checks whose id a `Get` or a write of it names. A host may answer `OwnIds` on a self-scoped kind as well, and the block then also checks the id of a `Get` and a write.
- **The change is to the Rust hook only.** The contract, the declaration and the clients do not change. A host's rules hook answers `Ok(Allow::Any)` where it answered `Ok(())`.
- **The kit holds it:** a caller that the kit's rules allow its own ids only, on a kind that is not self-scoped, writes and reads its own ids, is refused another id at the id (and its batch writes nothing), lists and watches its own ids only, and is refused a listing by an index, while another caller of the kind sees every id.

## Consequences

- sluis's rules hook answers `OwnIds` where `store_self_scoped_for` is true, and need not declare `Tunables`, `LogSettings` and its other such kinds self-scoped.
- The thin main's rules file (record 0028) can say "own ids" on a line of a caller, a kind and verbs, when it is built.
- A host that answered `Ok(())` changes one word at its next pin.

## Roads not taken

- **The flag alone.** It narrows every caller of a kind, where sluis needs one caller narrowed and another not.
- **A list of narrowed callers in the declaration.** Callers are each product's, and the registry holds no rules (record 0028, "What the registry does not hold").
- **A second method on the hook (`own_ids(call) -> bool`).** Two answers that must agree for one decision, and a second call on every request.
- **The hook narrows by refusing.** A refusal cannot turn a listing of every id into a listing of the caller's own.
