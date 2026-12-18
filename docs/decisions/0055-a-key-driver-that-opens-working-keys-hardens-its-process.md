# 0055. A key driver that opens working keys hardens its process

Status: accepted, 2026-12-18 (owner decision). Amends [0049](0049-keys-that-never-leave-a-store-and-the-rules-for-processes-that-hold-opened-keys.md): its rule for "a process that holds opened working keys" names the key-port driver of a root as such a process, beside the host that opens the keys.

## Context

Record 0049 asks every process that holds opened working keys, or a software root, to harden itself ([`harden.Process`](../../common/harden/doc.go)). The pages applied it to the hosts that open the keys: the [seal block](../../blocks/seal/docs/seal-block.md#the-opened-pair-in-memory)'s host, the token block's minter and its server with a hosted seal block, and to the software and card drivers, which hold their own keys.

A driver of a root is a third case. A working key is opened by the root's `Decrypt`, and made by `GenerateDataKey`, and both answer it in the clear; `Encrypt` takes it in the clear. When the driver runs behind a socket, as the KMS driver's thin main does, every working key passes through the driver's memory on its way to the host: in the answer of the key service, in the response the driver builds, in the buffers of the transport. The KMS driver holds no key material of its own, so its thin main did not harden, and the plaintext of every opened working key went through a process that could dump core, be read by another process of its user, and swap.

## Decision

- **A key-port driver that serves a `ROOT` purpose with `decrypt` or `encrypt` holds opened keys, and hardens its process** as record 0049 says, before it opens anything. Its thin main calls `harden.Process` when the host's declaration holds such a purpose, ends with status 1 when a step fails, logs the report in its start line, and stops serving when the watcher of a path without the lock finds swap (`harden.OnSwapLoss`, status 70).
- **The duty follows the declaration, not the driver.** A driver whose declaration has only signing and agreement keys, or a root with no operation, sees no key material in the clear and does not harden, so a host that only signs through KMS keeps running where hardening does not exist (the macOS tarball of the KMS driver). On a system other than Linux a declaration that decrypts or encrypts does not start: `harden.Process` returns `ErrUnsupported` there, and the thin main, which cannot tell a development host from a production one, treats every error of it as fatal.
- **A host that links such a driver in its own process hardens its own main.** In process the driver is the host's code: `harden.Process` is a call that the host makes ([record 0049](0049-keys-that-never-leave-a-store-and-the-rules-for-processes-that-hold-opened-keys.md), "Consequences"), never a step inside a driver's constructor, so a Lambda function or any host that serves a root with `decrypt` or `encrypt` through the library calls it first in its `main`.
- **Both ends harden.** Over a socket the working keys are in the clear on both sides: the seal host that opens and uses them, and the driver that answers them. One side's hardening does not cover the other.
- **A driver that always holds key material hardens always.** The software driver keeps its keys in its process and hardens every command but `version`; its thin main is Linux only, and is released for Linux only.

## Consequences

- The KMS driver's thin main hardens for a declaration that decrypts or encrypts, in its Lambda extension mode too: the hardening runs inside `serve`, after the declaration is read, and before the socket answers and the extension registers. On Lambda the expected memory path is `no-swap`: `RLIMIT_MEMLOCK` is small there, so `mlockall` is refused, and the step reads `/proc/swaps` and `/proc/meminfo`, which show no swap. This is expected and not yet verified on a live Lambda function; if either file is hidden or shows swap there, the extension does not start, and the function fails its init.
- A host that runs the KMS driver for a root on a host with swap gives it `RLIMIT_MEMLOCK` unlimited (`LimitMEMLOCK=infinity`) or `CAP_IPC_LOCK`, or runs it where the no-swap or the cgroup-no-swap path holds, as for any hardened main.
- The software driver's macOS tarball is no longer released: its main refused every command but `version` there.
- An example unit of a hardened main sets `LimitMEMLOCK=infinity` (a finite limit makes `mlockall` fail for a Go process), and a test (`tools/units`) holds every example unit to it: a unit that hides `/proc/swaps` and `/proc/meminfo` (`ProcSubset=pid`) and gives no limit never starts.

## Roads not taken

| Road | Why not |
| --- | --- |
| Harden the KMS driver's main always | A host that only signs through KMS sees no key material in the clear, and would lose the macOS tarball and gain a deployment condition for nothing |
| Leave the driver unhardened and rely on the host's hardening | The plaintext is in the driver's process as well as the host's; a dump or a page in swap of the driver gives the same keys |
| Harden inside the library (`awskms.New` or `Run`) | Record 0049 keeps hardening a call of the host's `main`, so that a library still builds and runs in a host on a platform without a step, and the host decides once for its whole process |
| Release the software driver's macOS tarball with a hardening bypass | Record 0049 leaves a development host on a platform without the steps to decide for itself whether it runs unhardened. atoom's thin mains decide not to: a released executable cannot tell a development host from a production one, so it treats any error of `harden.Process` as fatal, and a macOS tarball could only print its version |
