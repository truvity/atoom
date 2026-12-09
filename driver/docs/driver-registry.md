# The registry

A host binds drivers by name from a registry that it builds ([record 0037](../../docs/decisions/0037-driver-selection-and-registration.md)). This page says what the registry does, what it checks at start, and how a driver of your own joins it.

## What the host does

1. Build one registry for each port, with the client type of the port as its type argument (`driver.NewRegistry[keyv1alpha1connect.KeyStoreServiceClient]()`).
2. `Add` the entry of each driver the host links, and one `driver.Socket` entry for the drivers it reaches over a socket.
3. At start, `Open` (or `OpenSpec`) each binding by the name its configuration gives, with the settings of that binding and what the host requires of it.
4. Call the closing function it gets back when the host stops.

A registry holds the entries of one port: an entry of another port is refused when it is added. There is no registry of the process: two hosts in one process, and every test, have registries of their own.

## Names

The name of an entry is the id of its driver ([packages](../../docs/packages.md)): `store-postgres`, `key-software`. It never names a shape (a host's own configuration says that `production` means `store-dynamodb`). The name of the socket entry is the host's choice; `socket` is the usual one.

`OpenSpec` takes the one-value form a configuration spells: `postgres`, or `socket:/run/store.sock`. The text after the first `:` fills the key that the entry names as its `Arg` (the socket entry's is `path`), so `socket:/run/store.sock` is `Open(ctx, "socket", Settings{"path": "/run/store.sock"}, req)`. A key that the settings also hold is refused.

## Settings

An entry decodes its settings with `driver.Decode[T]`, where T is the entry's settings type with `json` tags for its keys. Decoding is strict: a key that T does not have is an error that names it (`unknown field "tabel"`), and so is a value of the wrong type. Settings are JSON-like values (maps, lists, strings, numbers, booleans); a host that keeps its configuration in YAML or flags converts them first. Each driver module documents its keys in its README: `EntrySettings`.

## The check at start

After the entry opens, the registry calls the port's `Capabilities` and holds the answer to the host's `driver.Require`. A refusal names the port, the driver, the host's name for the binding (`Require.Binding`), the claim and what the driver declared:

```
driver: store "store-dynamodb" (binding "watched") is refused: requires tail_log, the driver declared tail_log false
```

| Port | What `Require` can check |
| --- | --- |
| `store` | `Durability` (`strict`, or `lossy` for any declared durability; a driver that declares none is refused), `TailLog`, `Counter`, `CounterIdempotent` (the idempotency key of an add, [record 0044](../../docs/decisions/0044-an-idempotency-key-on-add-and-count.md)). A driver that does not serve `Capabilities` is taken to offer every optional call and to declare no durability, as the [store port](../../store/docs/store-port.md#capabilities) says |
| `key` | `Purposes` (each must be among the purposes the key store declares), `Attests` |
| `source` | `Watch`: the modes the host accepts (`NONE`, `NOTIFY`, `POLL`) |
| `blob`, `transport`, `index`, `destination` | nothing: the ports have no `Capabilities` call. A requirement for one is refused, so that it is never silently unchecked. The socket entry still dials at start |

A field of another port than the registry's is refused as a mistake of the host, before anything is opened. A check that fails closes the driver the entry opened. Every refusal wraps one of four errors, which a host tells apart with `errors.Is`:

| Error | Means |
| --- | --- |
| `ErrUnknown` | the name was not added; the message lists the names that were |
| `ErrSettings` | the driver does not take the settings, or a requirement is for another port |
| `ErrUnreachable` | the driver did not open, the socket does not answer, or `Capabilities` failed |
| `ErrRefused` | the driver answered and declares less than the host requires |

The check is bounded (ten seconds) and honours a shorter deadline of the context.

## The socket entry

`driver.Socket(name, port, newClient)` binds any process that serves the port on a UNIX socket: a thin main of atoom's, a sidecar, a driver in another language, a card on another node. `newClient` is the generated constructor of the port's client. Its only setting is `path`. `Open` dials the socket, so a path that nobody serves is refused at start; the registry then asks the driver for its `Capabilities` like any other. The network listener of the [socket](../../socket/README.md) (TLS and workload identity) has no entry yet.

## A driver of your own

A driver outside atoom is a module that serves the port, passes the port's kit, and exports an `Entry` of the same shape as atoom's: a name, the port, and an `Open` that decodes its settings with `driver.Decode`, builds the driver, mounts it with `socket.InProcess` (or dials it) and returns the generated client and its close. The host adds it to its registry like any other entry; atoom's drivers have no privilege that it lacks. A driver in another language needs no entry: it is bound by the socket entry.

```go
func Entry() driver.Entry[storev1alpha1connect.ItemServiceClient] {
	return driver.Entry[storev1alpha1connect.ItemServiceClient]{
		Name: "store-mine", Port: "store",
		Open: func(ctx context.Context, s driver.Settings) (storev1alpha1connect.ItemServiceClient, func(), error) {
			cfg, err := driver.Decode[Settings](s) // strict: an unknown key is refused, naming it
			if err != nil {
				return nil, nil, err
			}
			svc, err := New(cfg)
			if err != nil {
				return nil, nil, driver.SettingsError("%v", err)
			}
			path, h := svc.Handler()
			hc, stop := socket.InProcess(path, h)
			return storev1alpha1connect.NewItemServiceClient(hc, "http://store", call.ClientOptions()...), stop, nil
		},
	}
}
```

## What the registry does not do

It keeps no preset, no list of planned drivers and no flag of what a driver needs of a platform ([record 0021](../../docs/decisions/0021-drivers-know-no-deployment-shapes.md)). It reads no configuration file: how settings reach the host is the host's. It is Go only; a Rust registry follows when sluis asks ([record 0037](../../docs/decisions/0037-driver-selection-and-registration.md), Q5).
