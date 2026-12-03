# 0033. The card driver that a person-present host needs lives in atoom: its name, its card contract, its choice of card and a closed card

Status: proposed, 2026-12-03. Where the code lives is the owner's answer of 2026-12-03; the four choices below are proposed, each with a recommendation. If choice 2 is taken as recommended, this record partly supersedes [0026](0026-one-yubikey-driver-over-direct-usb.md): its line that the proto of the card administration lives in `atoom.key.v1alpha1`, and the working name "ceremony service".

## Context

[Record 0026](0026-one-yubikey-driver-over-direct-usb.md) decided one driver for the PIV application of a YubiKey: pure Go, cgo off, CCID over direct USB, built beside `key/yubikeypiv`, which is deleted once the new driver passes. It left the module's final name open, and it put the administration of the card in a second service of the key port's package.

Two libraries of that driver are built: [`key/usbccid`](../../key/usbccid/README.md) (the USB layer and the CCID reader, with a simulated reader) and [`key/pivattest`](../../key/pivattest/README.md) (the attestation check with the pinned vendor certificates, and `pivtest`, a model of the PIV application). The driver itself is not.

A consumer now needs it: a host that keeps a root key on two cards, with a person present for every use. Its keys need the PIN and a touch for every signature, and they are made on the card at an event where the host also sets the PIN, the PUK and the management key. `key/yubikeypiv` cannot do this. It asks the PIN once or never and a touch never, makes a key only under `AllowFactoryDefaults`, never sets a PIN, a PUK or a management key, and reaches a card through cgo, `libpcsclite` and `pcscd`.

The question was where that code lives: in atoom, or in the consumer's own repository. **The owner answered on 2026-12-03: in atoom, as a key-port driver of its own beside `key/yubikeypiv`.** atoom's maintainers had asked on 2026-11-26 for the same shape: a second module beside `key/yubikeypiv`, on the same key port, named by what it is, with no product names; pure Go over `key/usbccid` and `key/pivattest`; a small contract of its own for the operations on the card beyond the key port; one driver instance per card, chosen by the card's serial; and no deployment shapes ([0021](0021-drivers-know-no-deployment-shapes.md)).

This record writes that answer down as rules, and sets out the four choices it leaves.

## Decision

1. **Every line of code that speaks to the card lives in atoom.** The CCID transport, the PIV commands, the session rules, the policy checks, the attestation check and the administration of the card are atoom's, in the driver and its two libraries. A consuming host links the driver in its process ([0009](0009-connectrpc-in-process.md)) or runs its thin main. It writes no CCID or PIV code and keeps no fork of the driver.
2. **What stays with the host:** its procedure (who is present, the order of the steps, what is signed, what is recorded of the event), the declaration of its purposes with their slots and policies, the prompts for the PIN and the touch, the values of the PIN, the PUK and the management key, and its own udev rule when it links the driver ([0026](0026-one-yubikey-driver-over-direct-usb.md)).
3. **The driver is one new Go module beside `key/yubikeypiv`.** It is pure Go, cgo off, and builds on `key/usbccid`, `key/usbccid/ccid` and `key/pivattest`. It requires no PC/SC library, no `pcscd` and no piv-go. Its tests run over `usbccidtest` and `pivtest`, which grow the parts of the card they lack (the management key, key generation, signing, attestation). Its name is choice 1.
4. **It serves the key port unchanged** (`KeyStoreService` and `UnlockService`, `atoom.key.v1alpha1`) and passes the key conformance kit. `Attest` stays on the key port: it is how any host reads the evidence of a key.
5. **The operations on the card beyond the key port are a contract of their own**, served only by this driver and only when the host switches it on ([0026](0026-one-yubikey-driver-over-direct-usb.md)): describe the card, set the management key, change the PIN and the PUK, make the key of a declared purpose with the declared policies, delete one key, write and read the certificate object of a slot. Where the contract lives is choice 2. Whether it can close the card is choice 4.
6. **A key is made on the card, never imported.** No key exists outside the card at any time. A key made on one card is never on another. A host with two cards decides what the second one holds; the driver does not know that the two are a pair.
7. **One card for each driver instance, chosen by the card's serial; two cards are two instances.** Each instance claims its own card's CCID interface, holds its own PIN state and shares nothing with the other, in one process or in two. How an instance finds its card among several is choice 3.
8. **The driver knows no deployment shape** ([0021](0021-drivers-know-no-deployment-shapes.md)). No environments, no production floors, no "root" mode and no product names. A host that keeps a root key declares purposes with PIN `always` and touch `always`, and the driver holds it to that declaration as [0026](0026-one-yubikey-driver-over-direct-usb.md) says. The firmware floor of 5.7 is the driver's own, for every host.
9. **Names in atoom are neutral.** The module, the service, the package, the options and the refusal reasons say what they do: a card, a PIN, a touch, a management key. None says root, ceremony or a product.

Everything else in [0026](0026-one-yubikey-driver-over-direct-usb.md) stands: the exclusive claim, the session rules, the PIN `always` default of one operation per unlock and its session form, the touch, the two reasons of `6982`, Linux only, the deletion of `key/yubikeypiv` when the new driver has passed.

## Choices for the owner

### 1. The module's name

- **(A, recommended) `key/pivusb`.** It names the two things a reader must know: the card application (PIV) and the path to it (direct USB, no card service). It sits beside `key/usbccid` and `key/pivattest` and reads as one family with them. It stays true when `key/yubikeypiv` is gone, and if another vendor's PIV card is ever added. The parts that are the vendor's (the attestation roots, the metadata call, the serial command) are named on its page.
- (B) `key/yubikeyusb`. It names the vendor and the transport. The vendor is in the name of a module whose CCID and PIV layers are standard.
- (C) `key/yubikey`. Short, and the only card driver once `key/yubikeypiv` is deleted. It does not say which of the card's applications it speaks, and [0026](0026-one-yubikey-driver-over-direct-usb.md) leaves room for an OpenPGP driver of the same card.

### 2. Where the card contract lives

- **(A, recommended) A proto package of its own in the key module: `atoom.key.card.v1alpha1`, service `CardService`,** in `key/proto/atoom/key/card/v1alpha1/`, with its stubs made by the module's `buf.gen.yaml`. The key port's package keeps the calls every key driver may serve; the key port's kit and its other drivers never see the card calls; and the card contract can change without touching the key port's `v1alpha1`. It is no new module and adds no dependency.
- (B) In `atoom.key.v1alpha1`, beside `UnlockService`, as [0026](0026-one-yubikey-driver-over-direct-usb.md) says, renamed `CardService`. Additive to the key port's package, and one package fewer. But every consumer of the key port then sees calls that only one driver serves, which is what [0002](0002-ports-and-drivers-over-connectrpc.md) wanted to avoid.
- (C) A Go API of the driver, with no proto. Contrary to [0009](0009-connectrpc-in-process.md): a host in another language, or one that runs the thin main, could not reach it.

### 3. How an instance finds its card when there are several

`key/usbccid` reads no card serial from sysfs, so an instance learns a card's serial only by claiming the card and asking it.

- **(A, recommended) The instance tries each candidate that nobody holds:** it claims the interface, selects PIV, reads the serial, and keeps the card only when the serial is its own. A card that is not its own gets those two commands and nothing else, and is released at once. Within one process the module runs one search at a time, so two instances in one process never take each other's card while they look. A port path, when the host gives one, narrows the search to one candidate; the serial is still checked.
- (B) With more than one CCID device present, the host must name the port path, and the instance claims only that one; the serial is checked after the claim. No other card is ever touched, but a host must know where each card is plugged, which changes when a person moves a card.
- (C) The host finds the card and hands the instance one candidate. The host would need to read serials itself, which puts PIV code in the host and goes against rule 1.

Across processes, an instance that finds a card held by another process refuses with the reason of [0026](0026-one-yubikey-driver-over-direct-usb.md) that the interface is busy, and does not retry. A host that starts two instances in two processes starts them one after the other, or gives port paths.

### 4. Closing a card to changes

After its keys are made and their certificates written, a host that keeps a root key may want no one, itself included, to change the card's keys again. On a YubiKey that means a management key that nobody knows: every later generation, deletion or certificate write is then refused, and only a reset of the PIV application (which the driver never sends) opens the card again, with its keys gone. Signing still works.

- **(A, recommended) A call of the card contract that closes the card:** the driver makes a random AES-192 management key in its own memory, sets it, and wipes it. The value never leaves the driver. The call needs the current management key, as any change does, and the driver refuses it while a declared purpose has no key on the card.
- (B) No such call. A host that wants it sets a random value through the ordinary call and throws it away. The same card, but the value passes through the host's memory and its logs, and the driver cannot say that it was thrown away.
- (C) Not offered at all for now; decided when a host asks.

## Consequences

- One more module for the length of the overlap with `key/yubikeypiv`, as [0026](0026-one-yubikey-driver-over-direct-usb.md) already says. The consumer's procedure waits for the driver; no interim code goes into the consumer.
- `pivtest` and `usbccidtest` grow: the management key, key generation, signing, the attestation object, time extensions while the card waits for a touch, and two cards at once. Every guessed rule stays marked as assumed until it is measured.
- The driver's research pages ([0006](0006-driver-research-lives-here.md)) gain the readings over direct USB that [0026](0026-one-yubikey-driver-over-direct-usb.md) says are not written up yet, without identifying any card.
- The key port's page names the new driver in its table of drivers, and the card contract gets a page of its own next to the driver.
- With choice 2 A, the proto check (`just proto-lint`, `just proto-breaking`) covers one more package, and the key module's generated code grows by one package.
- The [plan](../plan.md) names the driver as step B17.

## What is not decided here

- The fields of the card contract, the field of the unlock call that says "one operation or the session", the lock call, and the names of the new refusal reasons ([0026](0026-one-yubikey-driver-over-direct-usb.md)'s open points). The pull requests that build the driver settle them.
- The measurement of the two reasons of `6982` on a card at or above the floor, and whether the cached touch policy is offered.
- What the host does with its two cards: one key on each, one a backup of the other's purpose, cross-signed or not. That is the host's.
- The host's procedure, its records of the event, and how it asks a person for the PIN and the touch.
- When `key/yubikeypiv` is deleted: [0026](0026-one-yubikey-driver-over-direct-usb.md)'s conditions are unchanged.
- macOS, and any other card or card application.

## Roads not taken

- **The card code in the consumer's repository.** A second CCID and PIV layer outside atoom's review, its kit and its research, for the same card. The next host with a card would copy it.
- **More switches in `key/yubikeypiv`.** It would still need cgo and `pcscd`, and [0026](0026-one-yubikey-driver-over-direct-usb.md) froze it.
- **One driver instance for both cards.** One failure or one lost session would stop both cards, and a PIN state would have to be kept per card inside one instance. Two instances keep each card's session apart, as the key port expects of a driver.
- The options above that are not recommended, with their reasons.
