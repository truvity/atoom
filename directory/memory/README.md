# directory/memory

The in-memory driver of the [directory contract](../docs/directory.md), for tests and development. `New(Snapshot)` takes people, groups and the members of each group; `Replace` swaps them. It holds what it was given and follows no nested group.
