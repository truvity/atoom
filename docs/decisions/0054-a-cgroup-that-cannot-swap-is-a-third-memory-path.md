# 0054. A cgroup that cannot swap is a third memory path

Status: accepted, 2026-12-18 (owner decision). Amends [0049](0049-keys-that-never-leave-a-store-and-the-rules-for-processes-that-hold-opened-keys.md): its memory step, "the memory out of swap (all locked, or a host with no swap)", gains a third accepted path, for a process whose cgroup cannot swap.

## Context

Record 0049 asks every process that holds opened keys to keep its memory out of swap. [`harden.Process`](../../common/harden/doc.go) accepts two paths: all memory locked (`mlockall`, reported `mlocked`), or a host with no swap (`/proc/swaps` empty, reported `no-swap`).

A Kubernetes pod under the restricted Pod Security Standard has neither. It has no `CAP_IPC_LOCK`, and its `RLIMIT_MEMLOCK` is 8 MiB, far below the address space of a Go process, so `mlockall` fails with `EPERM` or `ENOMEM`. Its node may run swap, zram included, so `/proc/swaps` is not empty. Such a process does not start.

When the kubelet gives the pod no swap, it sets the pod's `memory.swap.max` to 0. Measured in such a pod: `/proc/self/cgroup` is `0::/` (cgroup v2, in the container's own cgroup namespace), and `memory.swap.max` and `memory.swap.current` under the cgroup2 mount both read `0`.

**Why it is equivalent for the process's memory.** On cgroup v2, a page is swapped out only after a swap charge to its cgroup succeeds. The charge is made against the cgroup and every ancestor, and it fails when one of them is at its `memory.swap.max`; the kernel then keeps the page in RAM. So the kernel never swaps a page charged to a cgroup whose `memory.swap.max` is 0, or to a descendant of one. zram and zswap sit behind the same charge, so they are covered too. A page that is already in swap is not brought back by a later limit, so `memory.swap.current` must be 0 as well.

## Decision

`harden.Process` takes a third path, reported as `cgroup-no-swap` (`harden.MemoryCgroupNoSwap`), next to `mlocked` and `no-swap`, which keep their names. It takes it only when `mlockall` fails with `EPERM` or `ENOMEM` and the host has swap (or cannot be shown to have none). The first two paths are tried first, so a host that passed before reports the same path. All of the following must hold:

- `/proc/self/cgroup` has exactly one line, `0::<path>`, with an absolute and clean path. The process is in a cgroup v2 unified hierarchy and nothing else. A cgroup v1 or hybrid host is refused, because its memory controller may be on v1, where `memory.swap.max` does not exist.
- `/proc/self/mountinfo` has a mount of type `cgroup2` whose root holds that path. The cgroup's directory is the path under the mount point, which is read from the file and not assumed to be `/sys/fs/cgroup`. In a container, the path and the mount root are both `/`. When a host bind-mounts a part of the hierarchy, the mount root is a cgroup's path, and the process's path must be that one or under it. `statfs` must say the directory is on a cgroup2 file system, so another file system mounted over it cannot answer.
- `memory.swap.max` of the cgroup reads a number or `max`. It, or `memory.swap.max` of an ancestor up to the root of the mount, is 0.
- `memory.swap.current` of the cgroup itself is 0. An ancestor's counter is not read: it counts its other children too.

Anything else is refused, and the error names the check that failed: no cgroup2 mount, a file that is missing or cannot be read, `max` with no ancestor at 0, any other number, and garbage.

**Ancestors.** An ancestor at 0 is enough, because the swap charge fails at the first cgroup on the way up that is at its limit. A cgroup set to `max` under a parent at 0 cannot swap either. An ancestor whose file cannot be read or parsed proves nothing and is passed over. In a container, the root of the mount is the root of the cgroup namespace, and nothing above it can be read. That is fine: the pod's own cgroup carries the 0.

**The watcher.** As on the no-swap path, a watcher checks again at least every 60 seconds. It reads `/proc/self/cgroup`, `/proc/self/mountinfo` and the cgroup's files each time, so a move to another cgroup is seen too. When a check fails, it calls the host's hook and exits with status 70, as on the no-swap path.

## Consequences

- A process in a pod with no swap, under the restricted Pod Security Standard, starts hardened and logs `cgroup-no-swap`. No capability and no host change is needed.
- It covers the anonymous memory charged to the process's cgroup, which is where the Go heap and the opened keys live.
- It does not cover kernel memory, which the kernel does not swap in any case.
- It does not cover memory charged to another cgroup. A page keeps the charge of the cgroup that first touched it, so memory the process touched before it was moved into its cgroup stays charged where it was. A container runtime starts the process in its cgroup, so this is a deployment condition, not a check.
- It does not cover a file's page cache, which is written back to its file, not to swap. Record 0049's rule against writing a key to a file is unchanged.
- Hibernation writes all of memory to disk, whatever the cgroup says. As on the no-swap path, ruling it out is the deployment's job.

## Roads not taken

| Road | Why not |
| --- | --- |
| Only the process's own cgroup at 0, no ancestors | A cgroup at `max` under a parent at 0 cannot swap, and refusing it would refuse a layout that is safe. The ancestor rule adds no case where a page can be swapped |
| Accept cgroup v1 (`memory.memsw.limit_in_bytes`) | v1 limits memory and swap together, so no value says "no swap". A hybrid host may also have its memory controller on v1. The deployments this is for are cgroup v2 |
| Assume the mount is at `/sys/fs/cgroup` | A container or a host may mount it elsewhere. The mount point is read from `/proc/self/mountinfo`, and `statfs` confirms it |
| Accept `memory.swap.max` 0 without `memory.swap.current` 0 | A page that was swapped out before the limit stays in swap |
| Turn swap off on the nodes instead | It is a change to every node pool, which a managed node image may not allow, and it leaves a process that lands on a node with swap unable to start. The cgroup is what the process can check for itself |
| An opt-out for hosts that cannot meet any path | Record 0049 keeps its rule: a process that cannot keep its memory out of swap does not start |
