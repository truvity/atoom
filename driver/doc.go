// Package driver is how a Go host binds the drivers of atoom by name (record 0037): a registry that the host builds for one port, an
// entry for each driver it links, a socket entry that binds any driver that serves the port on a UNIX socket, and a check of every
// binding at start.
//
//	reg := driver.NewRegistry[storev1alpha1connect.ItemServiceClient]()
//	_ = reg.Add(postgres.Entry())                                                         // in process
//	_ = reg.Add(driver.Socket("socket", "store", storev1alpha1connect.NewItemServiceClient)) // a thin main, any language
//	c, closeStore, err := reg.OpenSpec(ctx, "socket:/run/store.sock", nil, driver.Require{Durability: driver.DurabilityStrict})
//
// There is no registry of the process and no registration by import: the host adds exactly the drivers it links, so a Lambda function
// links only those, and a test builds a registry of its own (record 0037, rules 2 and 3). The registry knows no deployment shape and
// keeps no preset (records 0021 and 0037, rules 1 and 7): which drivers an installation binds, and under which names, is the host's
// configuration.
//
//   - [Registry.Open] and [Registry.OpenSpec] find an entry by name, open it from settings decoded strictly ([Decode]: a key the driver
//     does not know is an error naming it), and check the binding before they return. A name that was not added is [ErrUnknown], and the
//     message lists the names that were.
//   - The check calls the port's Capabilities (store, key and source have one) and holds the answer to the [Require] of the host: a store
//     that is weaker than the data needs, a store without the change log or the counters, a key store that does not hold a purpose, a
//     source that does not report a change as the host expects. A binding that does not answer is [ErrUnreachable], one that answers
//     less than the host requires is [ErrRefused]; both fail the start, not the first call, and the driver is closed.
//   - [Socket] is the entry of a driver that serves the port on a UNIX socket: the same binding for a sidecar, a driver in another
//     language and a card on another node.
package driver
