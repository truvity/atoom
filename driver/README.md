# driver

How a Go host binds the drivers of atoom by name ([record 0037](../docs/decisions/0037-driver-selection-and-registration.md), issue [#96](https://github.com/truvity/atoom/issues/96)): a registry that the host builds for one port, an entry for each driver it links, one socket entry that binds any driver over a UNIX socket, and a check of every binding at start.

| | |
| --- | --- |
| Go module | `github.com/truvity/atoom/driver` (requires `common`, the `key`, `source` and `store` ports for their `Capabilities`, and `socket`; no driver) |
| Library | `NewRegistry[C]()`, `Registry.Add`, `Registry.Open`, `Registry.OpenSpec`, `Entry[C]`, `Socket`, `Require`, `Decode`, the errors `ErrUnknown`, `ErrSettings`, `ErrUnreachable` and `ErrRefused` |
| Entries built | `key/software` (`key-software`), `key/awskms` (`key-awskms`), `store/postgres` (`store-postgres`), `store/dynamodb` (`store-dynamodb`): each module's `Entry()` |
| Thin main | none: it is a library |
| Documentation | [the registry](docs/driver-registry.md) |

```go
stores := driver.NewRegistry[storev1alpha1connect.ItemServiceClient]()
_ = stores.Add(postgres.Entry())                                                              // linked: in process
_ = stores.Add(driver.Socket("socket", "store", storev1alpha1connect.NewItemServiceClient)) // any driver, any language, over a socket

// The host's configuration says `store: postgres` or `store: socket:/run/store.sock`, and what it needs of the binding.
store, closeStore, err := stores.OpenSpec(ctx, cfg.Store, cfg.StoreSettings,
	driver.Require{Binding: "durable", Durability: driver.DurabilityStrict, TailLog: true, Counter: true})
// err names the binding and says what is wrong: an unknown name (with the names that are added), a setting the driver does not know,
// a socket that does not answer, or a driver that declares less than the host requires.
```

There is no registry of the process and nothing registers by import: the host adds exactly the drivers it links, so a Lambda function links only those. atoom ships no preset and no shape ([record 0021](../docs/decisions/0021-drivers-know-no-deployment-shapes.md)): which drivers an installation binds is the host's configuration.
