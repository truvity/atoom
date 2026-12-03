# 0033. The card driver that a person-present host needs lives in atoom: `key/yubikey`, its card contract, its choice of card and a closed card

Status: accepted, 2026-12-03 (owner decisions Q62 C, Q63 A, Q64 A, Q65 A). Partly supersedes [0026](0026-one-yubikey-driver-over-direct-usb.md): its working name `key/pivusb`, which is replaced by `key/yubikey`; its line that the proto of the card administration lives in `atoom.key.v1alpha1`; and its working name "ceremony service", which is replaced by `CardService`.

## Context

[Record 0026](0026-one-yubikey-driver-over-direct-usb.md) decided one driver for the PIV application of a YubiKey: pure Go, cgo off, CCID over direct USB, built beside `key/yubikeypiv`, which is deleted once the new driver passes. It left the module's final name open, and it put the administration of the card in a second service of the key port's package.

Two libraries of that driver are built: [`key/usbccid`](../../key/usbccid/README.md) (the USB layer and the CCID reader, with a simulated reader) and [`key/pivattest`](../../key/pivattest/README.md) (the attestation check with the pinned vendor certificates, and `pivtest`, a model of the PIV application). The driver itself is not.

A consumer now needs it: a host that keeps a root key on two cards, with a person present for every use. Its keys need the PIN and a touch for every signature, and they are made on the card at an event where the host also sets the PIN, the PUK and the management key. `key/yubikeypiv` cannot do this. It asks the PIN once or never and a touch never, makes a key only under `AllowFactoryDefaults`, never sets a PIN, a PUK or a management key, and reaches a card through cgo, `libpcsclite` and `pcscd`.

The question was where that code lives: in atoom, or in the consumer's own repository. **The owner answered on 2026-12-03: in atoom, as a key-port driver of its own beside `key/yubikeypiv`.** atoom's maintainers had asked on 2026-11-26 for the same shape: a second module beside `key/yubikeypiv`, on the same key port, named by what it is, with no product names; pure Go over `key/usbccid` and `key/pivattest`; a small contract of its own for the operations on the card beyond the key port; one driver instance per card, chosen by the card's serial; and no deployment shapes ([0021](0021-drivers-know-no-deployment-shapes.md)). The owner then settled the four choices this left, on the same day.

## Decision

1. **Every line of code that speaks to the card lives in atoom.** The CCID transport, the PIV commands, the session rules, the policy checks, the attestation check and the administration of the card are atoom's, in the driver and its two libraries. A consuming host links the driver in its process ([0009](0009-connectrpc-in-process.md)) or runs its thin main. It writes no CCID or PIV code and keeps no fork of the driver.
2. **What stays with the host:** its procedure (who is present, the order of the steps, what is signed, what is recorded of the event), the declaration of its purposes with their slots and policies, the prompts for the PIN and the touch, the values of the PIN, the PUK and the management key, and its own udev rule when it links the driver ([0026](0026-one-yubikey-driver-over-direct-usb.md)).
3. **The driver is one new Go module beside `key/yubikeypiv`, named `key/yubikey`** (Q62 C). The name replaces 0026's working name `key/pivusb`. It is short and it is the one card driver once `key/yubikeypiv` is deleted. Its page says which of the card's applications it speaks (PIV) and how it reaches the card (direct USB, no card service). It is pure Go, cgo off, and builds on `key/usbccid`, `key/usbccid/ccid` and `key/pivattest`. It requires no PC/SC library, no `pcscd` and no piv-go. Its tests run over `usbccidtest` and `pivtest`, which grow the parts of the card they lack (the management key, key generation, signing, attestation).
4. **It serves the key port unchanged** (`KeyStoreService` and `UnlockService`, `atoom.key.v1alpha1`) and passes the key conformance kit. `Attest` stays on the key port: it is how any host reads the evidence of a key.
5. **The operations on the card beyond the key port are a contract of their own: the proto package `atoom.key.card.v1alpha1`, service `CardService`** (Q63 A), in `key/proto/atoom/key/card/v1alpha1/`, with its stubs made by the key module's `buf.gen.yaml`. It is no new module and adds no dependency. The key port's package keeps the calls that every key driver may serve; the key port's kit and its other drivers never see the card calls; and the card contract can change without touching the key port's `v1alpha1`. Only `key/yubikey` serves it, and only when the host switches it on ([0026](0026-one-yubikey-driver-over-direct-usb.md)). Its calls: describe the card, set the management key, change the PIN and the PUK, make the key of a declared purpose with the declared policies, delete one key, write and read the certificate object of a slot, and close the card (rule 8).
6. **A key is made on the card, never imported.** No key exists outside the card at any time. A key made on one card is never on another. A host with two cards decides what the second one holds; the driver does not know that the two are a pair.
7. **One card for each driver instance, chosen by the card's serial; two cards are two instances** (Q64 A). Each instance claims its own card's CCID interface, holds its own PIN state and shares nothing with the other, in one process or in two. `key/usbccid` reads no card serial from sysfs, so an instance finds its card this way:
   - it tries each candidate that nobody holds: it claims the interface, selects PIV, reads the serial, and keeps the card only when the serial is its own;
   - a card that is not its own gets those two commands and nothing else, and is released at once;
   - within one process the module runs one search at a time, so two instances in one process never take each other's card while they look;
   - a port path, when the host gives one, narrows the search to one candidate; the serial is still checked;
   - across processes, an instance that finds a card held by another process refuses with 0026's reason that the interface is busy, and does not retry. A host that starts two instances in two processes starts them one after the other, or gives port paths.
8. **`CardService` can close a card to changes** (Q65 A). The driver makes a random AES-192 management key in its own memory, sets it on the card, and wipes it. The value never leaves the driver, and nobody learns it. After that every generation, deletion or certificate write is refused, and only a reset of the PIV application, which the driver never sends, opens the card again, with its keys gone. Signing still works. The call needs the current management key, as any change does, and the driver refuses it while a declared purpose has no key on the card.
9. **The driver knows no deployment shape** ([0021](0021-drivers-know-no-deployment-shapes.md)). No environments, no production floors, no "root" mode and no product names. A host that keeps a root key declares purposes with PIN `always` and touch `always`, and the driver holds it to that declaration as [0026](0026-one-yubikey-driver-over-direct-usb.md) says. The firmware floor of 5.7 is the driver's own, for every host.
10. **Names in atoom are neutral.** The module, the service, the package, the options and the refusal reasons say what they do: a card, a PIN, a touch, a management key. None says root, ceremony or a product.

Everything else in [0026](0026-one-yubikey-driver-over-direct-usb.md) stands: the exclusive claim, the session rules, the PIN `always` default of one operation per unlock and its session form, the touch, the two reasons of `6982`, Linux only, the deletion of `key/yubikeypiv` when the new driver has passed.

## Consequences

- One more module for the length of the overlap with `key/yubikeypiv`, as [0026](0026-one-yubikey-driver-over-direct-usb.md) already says. The consumer's procedure waits for the driver; no interim code goes into the consumer.
- `pivtest` and `usbccidtest` grow: the management key, key generation, signing, the attestation object, time extensions while the card waits for a touch, and two cards at once. Every guessed rule stays marked as assumed until it is measured.
- The driver's research pages ([0006](0006-driver-research-lives-here.md)) gain the readings over direct USB that [0026](0026-one-yubikey-driver-over-direct-usb.md) says are not written up yet, without identifying any card.
- The key port's page names `key/yubikey` in its table of drivers, and `CardService` gets a page of its own next to the driver.
- The proto checks (`just proto-lint`, `just proto-breaking`) cover one more package, and the key module's generated code grows by one package.
- The [plan](../plan.md) names the driver as step B17.

## What is not decided here

- The fields of `CardService`, the field of the unlock call that says "one operation or the session", the lock call, and the names of the new refusal reasons ([0026](0026-one-yubikey-driver-over-direct-usb.md)'s open points). The pull requests that build the driver settle them.
- The measurement of the two reasons of `6982` on a card at or above the floor, and whether the cached touch policy is offered.
- What the host does with its two cards: one key on each, one a backup of the other's purpose, cross-signed or not. That is the host's.
- The host's procedure, its records of the event, and how it asks a person for the PIN and the touch.
- When `key/yubikeypiv` is deleted: [0026](0026-one-yubikey-driver-over-direct-usb.md)'s conditions are unchanged.
- macOS, and any other card or card application.

## Options not taken

- **The module's name** (Q62): `key/pivusb`, 0026's working name, which names the application and the path; `key/yubikeyusb`, which names the vendor and the transport.
- **Where the card contract lives** (Q63): in `atoom.key.v1alpha1` beside `UnlockService`, as 0026 said, so that every consumer of the key port sees calls that one driver serves, which [0002](0002-ports-and-drivers-over-connectrpc.md) wanted to avoid; a Go API of the driver with no proto, contrary to [0009](0009-connectrpc-in-process.md).
- **How an instance finds its card** (Q64): a port path required whenever more than one CCID device is present, which breaks when a person moves a card; the host finding the card and handing over one candidate, which puts PIV code in the host, against rule 1.
- **Closing a card** (Q65): no call, so that a host sets a random value through the ordinary call and throws it away, with the value in the host's memory and logs; no closing at all until a host asks.
- **The card code in the consumer's repository.** A second CCID and PIV layer outside atoom's review, its kit and its research, for the same card. The next host with a card would copy it.
- **More switches in `key/yubikeypiv`.** It would still need cgo and `pcscd`, and [0026](0026-one-yubikey-driver-over-direct-usb.md) froze it.
- **One driver instance for both cards.** One failure or one lost session would stop both cards, and a PIN state would have to be kept per card inside one instance.
