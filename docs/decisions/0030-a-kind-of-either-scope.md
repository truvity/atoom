# 0030. A kind of either scope: `SCOPE_EITHER`, for a kind of a tenant that is also written with none

Status: accepted, 2026-11-30 (the owner's answer Q40 1A). Partly supersedes [0028](0028-the-state-block-and-its-registry-of-kinds.md): its line "its scope (`scope` or `tenant`)" in "The registry of kinds", which now has three values.

## Context

Record 0028 gives a kind one of two scopes: `scope` (an address names no tenant) or `tenant` (an address always names one). The block refuses an empty tenant for a kind of a tenant, and a named one for a kind of the scope.

sluis has three kinds that belong to a tenant but are legitimately written with none as well: `DataKeyWrap`, `KeyRevocation` and `RateWindow` (a wrap, a revocation or a window of the scope itself, beside the tenants' own). With two scopes it must either split each into two kinds, or declare it of the scope and put the tenant into the id, where the block's tenant checks and the rules hook no longer see it.

## Decision

- **A third scope, `SCOPE_EITHER` (3), in `atoom.state.v1alpha1.Scope`.** The change is additive: a new number, so `buf breaking` passes and a client built before it is unchanged.
- **An address of an either kind names a tenant or none.** With none, the item is the scope's and its key at the driver is `<scope>/-/<kind>/<id>`, the shape of a kind of the scope; with one, it is `<scope>/<tenant>/<kind>/<id>`. A tenant is still a part and never `-`.
- **The checks of every call apply it:** `Get`, `Write`, `List` and `Watch` accept both for an either kind. A listing or a watch with no tenant sees the items written with none, and one with a tenant sees that tenant's: the two are apart, as two tenants are. A kind of a tenant still refuses an empty tenant, and a kind of the scope still refuses a named one.
- **The registry accepts it** in a declaration, and `Describe` reports it as declared. Whether a caller may write with no tenant is the host's rules hook, which sees the tenant (empty or not) as before.
- **The clients need nothing new:** the Rust `State<K>` and the Go `state.Client[T]` already send an empty tenant or a part, and leave the scope to the block.
- **The kit holds it:** an either kind is written, read and deleted with and without a tenant, under the keys above; listed and watched with and without one, each apart; and a kind of a tenant and a kind of the scope keep their refusals.

## Consequences

- sluis declares `DataKeyWrap`, `KeyRevocation` and `RateWindow` of either scope at its next pin and keeps one kind each.
- A rules hook that read "no tenant" as "a kind of the scope" reads the kind's scope instead.

## Roads not taken

- **Two kinds for each (one of the scope, one of a tenant).** Twice the declarations, the rules and the code paths of the product, for one kind of data.
- **A kind of the scope with the tenant in the id.** The block's tenant checks, the listing by tenant and the rules hook would no longer see the tenant.
- **A flag beside the scope (`tenant_optional`).** Two fields that must agree, where one enum says it.
