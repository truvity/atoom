# 0055. A key driver that opens working keys hardens its process

Status: accepted, 2026-12-18 (owner decision). Amends [0049](0049-keys-that-never-leave-a-store-and-the-rules-for-processes-that-hold-opened-keys.md): its rule for "a process that holds opened working keys" names a key-port driver through which key material passes in the clear (a root that decrypts or encrypts, a key that agrees) as such a process, beside the host that uses the keys.

## Context

Record 0049 asks every process that holds opened working keys, or a software root, to harden itself ([`harden.Process`](../../common/harden/doc.go)). The pages applied it to the hosts that open the keys: the [seal block](../../blocks/seal/docs/seal-block.md#the-opened-pair-in-memory)'s host, the token block's minter and its server with a hosted seal block, and to the software and card drivers, which hold their own keys.

A driver that fronts a key service is a third case. It holds no key of its own, yet key material passes through it in the clear:

- **A root.** A working key is opened by the root's `Decrypt` and made by `GenerateDataKey`, and both answer it in the clear; `Encrypt` takes it in the clear.
- **An agreement key.** `Ecdh` answers the raw ECDH shared secret (on KMS, `DeriveSharedSecret`), and the host derives working keys from it: the seal block derives the key-encryption key of every data key it unwraps from it.

When the driver runs behind a socket, as the KMS driver's thin main does, each of these passes through the driver's memory on its way to the host: in the answer of the key service, in the response the driver builds, in the buffers of the transport. The KMS driver's thin main did not harden, so these secrets went through a process that could dump core, be read by another process of its user, and swap.

## Decision

- **A key-port driver through which key material passes hardens its process** as record 0049 says, before it opens anything: one that serves a `ROOT` purpose with `decrypt` or `encrypt`, or any purpose with `agree`. Its thin main calls `harden.Process` when the host's declaration holds such a purpose, ends with status 1 when a step fails, logs the report in its start line, and stops serving when the watcher of a path without the lock finds swap (`harden.OnSwapLoss`, status 70).
- **The duty follows the declaration, not the driver.** Signing purposes do not harden: a signature is not a secret, and a key that only signs never leaves the store. A root or an agreement key that allows no operation does not harden either. Agreement hardens because the shared secret passes through the driver. So a host that only signs through KMS keeps running where hardening does not exist (the macOS tarball of the KMS driver). On a system other than Linux a declaration that decrypts, encrypts or agrees does not start: `harden.Process` returns `ErrUnsupported` there, and the thin main, which cannot tell a development host from a production one, treats every error of it as fatal.
- **A host that links such a driver in its own process hardens its own main.** In process the driver is the host's code: `harden.Process` is a call that the host makes ([record 0049](0049-keys-that-never-leave-a-store-and-the-rules-for-processes-that-hold-opened-keys.md), "Consequences"), never a step inside a driver's constructor, so a Lambda function or any host that serves a root with `decrypt` or `encrypt`, or a purpose with `agree`, through the library calls it first in its `main`.
- **Both ends harden.** Over a socket the key material is in the clear on both sides: the host that opens and uses it, and the driver that answers it. One side's hardening does not cover the other.
- **A driver that always holds key material hardens always.** The software driver keeps its keys in its process and hardens every command but `version`; its thin main is Linux only, and is released for Linux only.

## Consequences

- The KMS driver's thin main hardens for a declaration that decrypts, encrypts or agrees, in its Lambda extension mode too: the hardening runs inside `serve`, after the declaration is read, and before the socket answers and the extension registers.
- **The start line on Lambda.** `RLIMIT_MEMLOCK` is small there and the extension has no `CAP_IPC_LOCK`, so `mlockall` is refused, and the memory step takes the no-swap path: it reads `/proc/swaps` and `/proc/meminfo` and finds no swap. The expected start line, which a check on a devel function compares, is exactly:

  ```
  awskms: process hardened: dumpable: PR_SET_DUMPABLE 0, core-limit: RLIMIT_CORE 0/0, no-debug: MemProfileRate 0, no debug endpoint on the default mux, memory-lock: no swap on this host, so no lock (mlockall(MCL_CURRENT|MCL_FUTURE|MCL_ONFAULT): <errno>); re-checked every 1m0s, memory path: no-swap
  ```

  `<errno>` is `cannot allocate memory` (`ENOMEM`, a limit below the address space) or `operation not permitted` (`EPERM`, a limit of 0); a check accepts either and nothing else. `dumpable` covers both the core file of the process and a `ptrace` or a `/proc/<pid>/mem` read by another process of its user; `core-limit` makes sure no core file is written. A line that ends in `memory path: mlocked` (the limit is unlimited) is also a pass; a line that ends in `cgroup-no-swap`, or no line and an exit with status 1, means Lambda is not what this record expects. This is expected and **not yet verified on a live Lambda function**; if either file is hidden or shows swap there, the extension does not start, and the function fails its init.
- A host that runs the KMS driver for a root or an agreement key on a host with swap gives it `RLIMIT_MEMLOCK` unlimited (`LimitMEMLOCK=infinity`) or `CAP_IPC_LOCK`, or runs it where the no-swap or the cgroup-no-swap path holds, as for any hardened main.
- **A host that agrees through KMS loses the macOS path**, as a decrypting root does. The seal block always declares its wrapping key with `agree` ([`KeyPurposesRoot`](../../blocks/seal/options.go)), so every KMS driver behind a seal block hardens, whatever else it serves; only a host that signs through KMS with no seal block between keeps the macOS tarball.
- The software driver's macOS tarball is no longer released: its main refused every command but `version` there.
- An example unit of a hardened main sets `LimitMEMLOCK=infinity` (a finite limit makes `mlockall` fail for a Go process), and a test (`tools/units`) holds every example unit to it: a unit that hides `/proc/swaps` and `/proc/meminfo` (`ProcSubset=pid`) and gives no limit never starts.

## Roads not taken

| Road | Why not |
| --- | --- |
| Harden the KMS driver's main always | A host that only signs through KMS sees no secret in the clear (a signature is not one), and would lose the macOS tarball and gain a deployment condition for nothing. A root that decrypts or encrypts, and a key that agrees, do bring secrets through the driver, so they harden |
| Harden for a root and not for agreement | The shared secret of `Ecdh` is the input from which the host derives its keys; whoever reads it from the driver's memory derives the same keys. It is key material, as an opened working key is |
| Leave the driver unhardened and rely on the host's hardening | The secret is in the driver's process as well as the host's; a dump or a page in swap of the driver gives the same keys |
| Harden inside the library (`awskms.New` or `Run`) | Record 0049 keeps hardening a call of the host's `main`, so that a library still builds and runs in a host on a platform without a step, and the host decides once for its whole process |
| Release the software driver's macOS tarball with a hardening bypass | Record 0049 leaves a development host on a platform without the steps to decide for itself whether it runs unhardened. atoom's thin mains decide not to: a released executable cannot tell a development host from a production one, so it treats any error of `harden.Process` as fatal, and a macOS tarball could only print its version |
