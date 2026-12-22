# key/yubikey

The key-port driver over the PIV application of one YubiKey, reached over direct USB ([record 0026](../../docs/decisions/0026-one-yubikey-driver-over-direct-usb.md), [record 0033](../../docs/decisions/0033-the-card-driver-lives-in-atoom.md)): pure Go, cgo off, no smart-card service and no PC/SC library. It speaks CCID through [usbccid](../usbccid/README.md) and checks attestations with [pivattest](../pivattest/README.md). It serves the [key port](../docs/key-port.md) unchanged: `KeyStoreService` and `UnlockService` of `atoom.key.v1alpha1`.

| | |
| --- | --- |
| Go module | `github.com/truvity/atoom/key/yubikey` |
| Packages | `yubikey` (this page) and `yubikey/internal/piv` (the PIV commands over a reader) |
| API | `New(Options)`, `Service.Handler`, `Service.UnlockHandler`, `Service.Present`, `Service.Close`; `Problems`, `ErrSerial`, `FirmwareFloor`, `StoreName` |
| Platforms | Linux (amd64 and arm64): the card is found in sysfs and opened through usbfs, and the PIN is held in locked memory. On any other system it builds, and `New` fails: the USB layer answers `ErrNotSupported` |
| Status | first slice of B17 ([plan](../../docs/plan.md)): a library with no thin main yet. Not yet: `CardService` (`atoom.key.card.v1alpha1`), RSA, the PIN release (`unimplemented`) |
| Where it came from | [provenance](../../docs/provenance.md#key-yubikey) |

## What it does

- **One card, found by its serial.** `Options.Serial` is required, also with factory defaults: the driver is bound to one card, and a host with two cards runs two instances. It lists the devices of the vendor (USB id `1050`) with a CCID interface, narrowed to `Options.PortPath` when it is set, and tries each one that nobody holds: it claims the interface, powers the card on, selects PIV and reads the serial. A card that is not its own gets those commands and nothing else and is released at once. The search is one at a time in a process. When the card is not found and another holder had a candidate, the start fails with `interface busy` (the reason `interface_busy` for a call), and nothing is retried.
- **A firmware floor of 5.7**, for every host: the card's version, and the firmware every attestation states.
- **The keys of the host's purposes**, `ES256`, `ES384` and `ECDH-P384`, each in the slot its declaration names, with its `pin_policy` (`never`, `once`, `always`; default `once`) and `touch_policy` (`never`, `always`; default `never`). A declaration with `RS256` is refused for now. `pin-release` is `ES384` in slot 87 with PIN never and touch never, and signs nothing for a caller.
- **Strict adoption.** At the start the driver reads each declared slot. A key is served only when its metadata says a key generated on the card, of the declared algorithm and policies, and its attestation chains to the vendor's pinned certificates through the card's attestation certificate and states the card's serial, the slot, the declared policies and a firmware at or above the floor; the key served is the attested one. Any difference fails the start with a `*Problems` that names the slot and the word, never a value.
- **`Ensure` makes a key only with `AllowFactoryDefaults`**, with the factory AES-192 management key (`010203040506070801020304050607080102030405060708`), and adopts it on its attestation before it answers. A slot that holds a key the driver did not adopt is never written. A slot is empty only when GET METADATA of that slot answers 6A88 (what a card of firmware 5.8.0 says; measured) or 6A82; any other status word refuses, and the refusal names the command and the slot. Without the switch an absent key is `absent`. The driver never changes a PIN, a PUK or a management key, never resets the application, never writes the attestation key (slot f9) and never sets a configuration lock.
- **The PIN.** The driver starts locked. `Unlock` sends the PIN once (never with one try left: `pin_retries`), and holds it in locked memory. A key with PIN once is served by the verified PIN for the session. A key with PIN always gets the PIN right before each use: with `PIN_HOLD_OPERATION` (the default) one unlock serves one operation; `PIN_HOLD_SESSION` keeps it for the session until `Lock`, a lost card or `Options.PINIdle` (15 minutes) with no use, and is refused (`pin_session`) while a declared key has PIN always and touch never. A PIN the card refuses is wiped and never tried again.
- **Touch.** A key with touch always waits for a person; the exchange then has `Options.TouchTimeout` (30 s; the card gives up after about 15 s). A touch not given is `touch`: a PIN held for the session is kept, a PIN for one operation is spent. `Capabilities` says `touch` for each such purpose.
- **A lost session** (unplugged, re-enumerated, a timeout or a protocol error of the reader) drops everything the driver held, the PIN included: the driver is locked, and the next call finds the card again by its serial and adopts its keys again.
- **Bounded.** One exchange with the card at a time, a queue of `Options.Queue` calls (8) in front of it (beyond it: `busy`), a caller that goes while it waits is `canceled`, and every exchange has a budget (`Options.ExchangeTimeout`, 5 s).

## Tests

The tests run over a simulated card: `pivattest/pivtest` behind a simulated CCID reader (`usbccid/usbccidtest`) on a simulated bus, with a test PKI of `pivattest/attesttest` in place of the vendor's pinned certificates. The kit of the port passes (the two RS256 cases skipped). A model is not a card ([pivattest](../pivattest/README.md#pivtest)).

The tests against a real card are in `realcard_test.go`, behind the build tag `atoom_card`, and skip unless `ATOOM_YUBIKEY_SERIAL` names the card; they refuse to run when `CI` is set, except in a run started by hand (`workflow_dispatch`) that also sets `ATOOM_YUBIKEY_HARDWARE_RUN=1`. `.github/workflows/hardware.yaml` is that run: it builds the test binary on a hosted arm64 runner and runs `TestRealCard` (not the touch test) on an external test board ([how to start it](../../README.md#development)). They need a card in factory state (PIN `123456`, PUK `12345678`, the factory management key) at firmware 5.7 or later, a user who may open its usbfs node, and no smart-card service (pcscd, scdaemon) holding its CCID interface. They write keys to slots 87, 90, 91, 93 and 94 (and 95 for the touch test), and never change a PIN, a PUK or a management key.

```sh
cd key/yubikey
ATOOM_YUBIKEY_SERIAL=<serial> go test -tags atoom_card -count=1 -v -run 'TestRealCard$' .
ATOOM_YUBIKEY_SERIAL=<serial> ATOOM_YUBIKEY_TOUCH=1 go test -tags atoom_card -count=1 -v -run 'TestRealCardTouch$' .
```
