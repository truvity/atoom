# directory/memory

The in-memory driver of the [directory port](../docs/directory-port.md), for tests and development. `New(Snapshot)` takes the tenant, people, groups and the members of each group; `Replace` swaps them; `Fail(call, err)` orders every later call of one kind to fail. It holds what it was given and follows no nested group.

`Parse` reads a JSON document (`tenant`, `people`, `groups`, `members`). `conformance.sh` runs the kit against the driver served on a UNIX socket over such a document (`internal/serve`). There is no released thin main.
