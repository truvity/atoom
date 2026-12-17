# key/software

The software key driver of atoom: the [key port](../README.md) over keys held in files, one PKCS#8 file for each purpose that the host declares, in a state directory that only the driver's user can reach.

| | |
| --- | --- |
| Go module | `github.com/truvity/atoom/key/software` (requires the port, the common types, and the kit for its tests; no other driver) |
| Library | package `software`: `New(Options)` (with `Options.Purposes`, the host's declaration, and `Options.LabRoot`, the lab root) returns a `Service`; `Service.Handler()` is the Connect handler to mount in-process or on a server; `Run(ctx, opts, host)` serves it on a server the host provides; `Check(dir, purposes)`, `CheckOptions(opts)`; `AddRootVersion(dir, purposes, name)` makes or rotates a lab root |
| Thin main | `cmd/software`: `software serve --socket PATH --state-dir DIR --purposes FILE [--lab-root]` (a socket of mode 0600 that admits this process's uid), `software check --state-dir DIR --purposes FILE [--lab-root]`, `software root-version --state-dir DIR --purposes FILE --purpose NAME`, `software version` |
| Guard flags | `--allow-uid UID` (repeatable; without it only this process's uid may call), `--allow-any-uid`, `--socket-gid GID`, `--socket-mode MODE`: the [socket guard](../../docs/socket-guard.md) |
| Documentation | [docs/](docs/): [the software store](docs/software-store.md), [a key in a file](docs/a-key-in-a-file.md), [research](docs/research) |
| Where it came from | [provenance](../../docs/provenance.md#key-software) |

A software key can be read by anyone who can read its volume. That is the accepted risk of a local installation, a CI run or a smoke installation: the volume is the boundary, so the driver adds no passphrase, no import and no export. It supports `ES384`, `ES256`, `RS256` and `ECDH-P384` for any purpose the host declares, and does not attest. With its lab root on it also serves `ROOT` (below).

## The lab root: development and lab hosts only

`--lab-root` (`Options.LabRoot`, the entry setting `labRoot`) turns on the root layer of the port ([the root layer](../docs/key-port.md#the-root-layer)) over a root key set in a file of the state directory: driver (b) of [record 0048](../../docs/decisions/0048-a-root-layer-encrypt-and-decrypt-with-an-encryption-context.md). It exists so that a host on the software key socket can run a consumer of the root layer (a minter and a server of wrapped keys, the seal and token blocks) and so that the kit's root cases run in CI without a key service. It is off by default: without it a `ROOT` purpose refuses the start and the four calls answer `unimplemented`, as before.

**It is for development and lab hosts only** ([record 0049](../../docs/decisions/0049-keys-that-never-leave-a-store-and-the-rules-for-processes-that-hold-opened-keys.md), "Where each root runs"). The root key set is a file, as copyable as any key file of this driver: whoever can read the state directory can open every blob of the root. Nothing seals it to hardware, so it makes no non-extractable claim and `Capabilities` says nothing of the kind. A host that issues production tokens never turns it on, and a host that must not use it does not mount it (record 0021: the driver knows no deployment shape and refuses none by name). It is a wrapped-key source, so no anchor purpose may take it (record 0049's hard rule, which the blocks enforce when a purpose is declared). The thin main hardens its process before it reads the key set (record 0049); a host that links the library calls `common/harden` itself.

- **What it takes to turn it on.** Three separate acts, none of them a default and none an environment variable: the host passes the option (`--lab-root`, `Options.LabRoot` or `labRoot`), declares a `ROOT` purpose, and runs `root-version` to make the root. Without the option a `ROOT` purpose refuses the start, and so does a state directory that holds a root key set. With it the driver warns at every start. Nothing stops a host that passes all three on a production machine: that is the host's rule to keep (record 0021).
- **Making and rotating the root.** A driver never makes a root. `software root-version --state-dir DIR --purposes FILE --purpose NAME` (`software.AddRootVersion`) makes the root key set of a `ROOT` purpose of the declaration with its version 1, or adds the next version, and prints it. A running driver serves the set it read at its start: a new version is used for new blobs from the next start, and every older version keeps opening its blobs. The `key_id` of a root is the same across its versions.
- **The minter and the server.** Two processes over the same state directory, one started with the root declared `encrypt` only, the other `decrypt` only, are the split of record 0049; a host that serves the library on one socket of its own makes the same split with a per-procedure rule of the socket guard (record 0018; the thin main's guard flags admit callers by uid only).
- **The details** (the file, the blob, the subkey and what it refuses) are in [the software store](docs/software-store.md#the-lab-root). The answers carry no `store_request_id`: the driver calls no key service.

## In process

```go
svc, err := software.New(software.Options{StateDir: "/var/lib/keys", Purposes: []purpose.Declaration{
	{Name: "client-assertion", Algorithm: purpose.ES256, Operations: []purpose.Operation{purpose.Sign}},
}})
if err != nil { /* a *software.Problems error names what the driver refuses (the state directory, the key file of a purpose), never a path; the log has the paths */ }
mux := http.NewServeMux()
mux.Handle(svc.Handler()) // or mount it on an in-memory transport
client := keyv1alpha1connect.NewKeyStoreServiceClient(httpClient, baseURL)
```

## The purposes are the host's

The driver holds a key for the purposes in `Options.Purposes` and for no other name: a name, an algorithm and the operations allowed ([the declaration](../docs/key-port.md#the-declaration-of-purposes)). The thin main reads the same list as the JSON file of `--purposes`. A host that wants the purposes of sluis as they were passes `purpose.Reference()`.

## Where it runs is the host's choice

The driver knows nothing of the installation it runs in: it has no environment, no production floor and no warning for one ([record 0021](../../docs/decisions/0021-drivers-know-no-deployment-shapes.md)). Whether keys in files are acceptable somewhere is a policy of the host, and a host that must not use them there does not mount this driver there; the choice and its risk are the host's.

## What stays in the host

The names of the callers (the registry that says which uid is which actor), the call graph, the command line of a larger system and its logging of callers. `Options.Caller` names the caller in the journal line of a refusal when the host knows it.

## The thin main

`software serve` serves the library on a UNIX socket over HTTP/1.1 and HTTP/2 without TLS, behind the [socket guard](../../docs/socket-guard.md): the socket is mode 0600 and admits the uid of the process by default; `--allow-uid UID` (repeatable) names the callers instead, `--allow-any-uid` leaves the file mode as the only guard, `--socket-gid GID` and `--socket-mode MODE` set the group and the mode, and a caller outside the set is refused with the reason `caller`. It stops cleanly on `SIGTERM`. `just conformance` runs the kit against it through the socket.

**It hardens its process first** ([`common/harden`](../../common/harden/doc.go), [record 0049](../../docs/decisions/0049-keys-that-never-leave-a-store-and-the-rules-for-processes-that-hold-opened-keys.md)), for every command but `version`, and exits with status 1 when a step fails, so the thin main runs on Linux only and is released for Linux only. Its memory step needs `RLIMIT_MEMLOCK` unlimited (`LimitMEMLOCK=infinity` in a systemd unit, no capability needed) or `CAP_IPC_LOCK`; without either it accepts a host with no swap, which it reads from `/proc/swaps` and `/proc/meminfo`, or a cgroup v2 that cannot swap, read from `/proc/self/cgroup`, `/proc/self/mountinfo` and the cgroup's `memory.swap.*` files. A sandbox that hides those files (systemd's `ProcSubset=pid` hides the first two) leaves only the lock. When the watcher of a path without the lock finds swap, the main stops serving and exits with status 70.

## Binding by name

`software.Entry()` is the driver's entry for the registry of [`driver`](../../driver/README.md) ([record 0037](../../docs/decisions/0037-driver-selection-and-registration.md)): the name `key-software`, in process. Its settings (`software.EntrySettings`, strict: an unknown key is refused naming it): `stateDir` and `purposes`, both required, and `labRoot` (the lab root, off when absent; development and lab hosts only). A host that requires purposes of the binding (`driver.Require{Purposes: ...}`) is refused at start when the driver does not hold one of them; a host that reaches the thin main over a socket binds it with `driver.Socket` and the same requirement.
