# key/usbccid

The USB layer under a smart-card driver that speaks CCID over direct USB ([record 0026](../../docs/decisions/0026-one-yubikey-driver-over-direct-usb.md)): it finds the devices that have a CCID interface, opens one usbfs node, claims one interface and moves bulk transfers, each with a timeout. Pure Go, cgo off. It knows no CCID message and no card application; those are built on it.

| | |
| --- | --- |
| Go module | `github.com/truvity/atoom/key/usbccid` (requires `golang.org/x/sys` and no atoom module) |
| Packages | `usbccid` (the USB layer, this page), `usbccid/ccid` (the CCID reader on a `Port`, below) and `usbccid/usbccidtest` (TEST-ONLY support: a virtual clock for `ccid.Options.Clock` and a simulated CCID reader at the level of the `Port`; no program imports it) |
| API | `Discover`, `DiscoverHost` (`Candidate`, `Filter`) read a sysfs tree; `Open` gives a `Device`, which is a `Port`: `Descriptors`, `Claim`, `Release`, `BulkOut`, `BulkIn`, `Close`; the errors `ErrBusy`, `ErrAlreadyClaimed`, `ErrGone`, `ErrTimeout`, `ErrStalled`, `ErrClosed`, `ErrNotSupported` |
| Platforms | Linux (amd64 and arm64). On any other system the module builds and every entry point returns `ErrNotSupported` (`Release` and `Close` return nil) |
| Documentation | the package comment (`go doc`), the doc comment of each name |
| Where it came from | [provenance](../../docs/provenance.md#key-usbccid) |

## What it does and does not do

- **Discovery** reads files under a directory it is given and opens nothing. A candidate has the vendor and product id, the bus and device number, the usbfs node path derived from them, the physical port path as sysfs names it, and the interface number and endpoint addresses of the CCID interface (class `0x0B`). A filter narrows by vendor id and by port path. sysfs gives no card serial: the caller reads the serial from the card after the claim and compares it before anything else.
- **The claim is plain and exclusive.** If another holder has the interface (a PC/SC service, another program's card daemon, another handle of the same process), the claim fails with `ErrBusy`, and the library does not retry. A second claim of an interface that the same handle holds is `ErrAlreadyClaimed`, without asking the kernel. It never detaches a kernel driver, never resets the device and never reconnects.
- **Only the CCID interface is ever touched.** `Open` reads the descriptors; `Claim` takes only a CCID interface (class `0x0B`) that they hold, and a bulk call goes only to a bulk endpoint of an interface this handle has claimed, in the direction of the call. The other interfaces of a card (a passkey, a one-time code) are never claimed, not even by the kernel on a first transfer. `Open` takes only a character device of the USB major number, and `Candidate.Open` checks that the device is the one `Discover` found. `Open` accepts only simple descriptors and refuses the rest with `ErrBadDescriptors` (or `ErrSeveralConfigurations`): one configuration, every interface at alternate setting 0 only and listed once, as many endpoint descriptors as `bNumEndpoints` says, no endpoint address twice, lengths as declared (the kernel's rules for anything else, such as the active configuration or the fall back to another alternate setting, are not copied; see the package comment). A usual composite security key is simple.
- **A gone device is final.** The first fatal error (unplugged, re-enumerated, failed) is latched; every later call fails with `ErrGone`. The program above drops its session and starts again.
- **Each transfer has a timeout (1 ms to ten minutes, at most 64 KiB), and that is its only bound.** A blocking bulk transfer cannot be cancelled by a context once it started, so the library takes no context. The package comment says what the layer above must not assume after a timeout.
- `Close` releases the interface and the node, and is safe to call twice.

## The CCID reader: `usbccid/ccid`

A reader that sends **one command APDU** to the card and returns its **response APDU**, over the bulk endpoints of a CCID interface that a `Port` has claimed (import path `github.com/truvity/atoom/key/usbccid/ccid`). It is a package of this module, not a module of its own: it adds no dependency, and it has no system call and no build constraint, because every byte goes through a `Port`, so it builds on every system and a test drives it with a fake `Port`. It knows no card application, no status word and no `61xx` continuation; those belong to the layer above.

| | |
| --- | --- |
| API | `Open(port, Options)` gives a `Reader`: `SlotStatus`, `PowerOn` (returns the answer to reset), `PowerOff`, `Transmit(apdu, budget)`, `Close`, `Info` |
| Accepts | exactly one slot; short APDU or extended APDU exchange level (character and TPDU level are refused); automatic parameter configuration from the ATR; a declared voltage; one bulk OUT and one bulk IN endpoint, each of a packet size of 8, 16, 32, 64, 512 or 1024; a class descriptor of the 54-byte form, of version 1, that agrees with the interface, with T=0 or T=1 and a message length of at least `MinMessageLength`. Anything else is refused by name (`ErrSeveralSlots`, `ErrExchangeLevel`, `ErrParameters`, `ErrVoltage`, `ErrBadClass`, `ErrNoInterface`, `ErrSeveralInterfaces`; `usbccid.ErrBadDescriptors` for an endpoint) |
| Budget | each call takes the total time of the exchange, time-extension messages (a card waiting for a touch) included, at most `MaxBudget` (90 s); no context is taken, because a blocking transfer cannot be cancelled. A budget that is spent before the call's first `Port` call refuses the call (`ErrBudgetExhausted`) and keeps the session. The budget is checked before each transfer and never after one: at its exact end no further read is made, even of bytes already in the pipe |
| Clock | `Options.Clock` is the clock that the reader measures the budget, the drain and every transfer timeout with; nil is the real clock (`time.Now`) and behaves as before. The reader only reads it and never sleeps. A test gives it a `usbccidtest.Clock` and moves it from its fake `Port`, to reach the exact timeout of a drain read and the exact edge of a budget with no sleep |
| Lost session | a timeout, a failed transfer, a short write, a protocol error (also a response chain out of order, any chain at short APDU level, a chain in the answer to reset), a budget that ran out after the call's first `Port` call, a panic of the `Port`, or a stall, a gone device or a closed port of the `Port` ends the session: `ErrSessionLost` wraps the cause, every later call returns it without touching the port, and the caller closes and opens again. It never aborts, resynchronises, retries or sends a control transfer |
| Limits | `MaxShortCommandAPDU` 261, `MaxCommandAPDU` 65544, `MaxResponseAPDU` 65538, `MaxStaleAnswers` 3, `MaxATR` 33, `MaxDrainReads` 8, `MaxDrainTime` 250 ms, `DrainReadTimeout` 20 ms, `MaxBudget` 90 s, `MinMessageLength` 271, `MaxMessageLength` 65536; each refusal names its limit |
| Card-level failures | a mute card, a parity or protocol error, no card, a command the reader does not support and the rest are `*CommandError` (the status bytes, never a byte of an APDU), each matching a named error with `errors.Is` |
| Sessions | sequence numbers come from one random-seeded counter of the process; the first exchange of a session drains the IN pipe (only reads, at most 8 reads, 250 ms; the pipe is quiet after two reads of 20 ms in a row that time out, so 40 ms on a quiet device, counted against the budget, and a call that begins with the drain needs at least that much budget or is refused without losing the session; a device that is not quiet by then ends the session) so that a late answer of an earlier session is not taken for an answer. One Port serves one Reader: a second `Open` on it fails with `usbccid.ErrAlreadyClaimed` and leaves the Port alone. After any error the card may have carried out the command |
| Secrets | commands and responses pass through two buffers of the reader that are cleared before each call returns; the caller's slices, the `Port`'s and the kernel's copies are not the reader's to clear |
| Not known | whether a power cycle ends a verified PIN state on a given card: that is measured on a real card, and nothing here claims it. Also how a card behaves after a session was lost while it waited for a person: it may keep answering the old command with time extensions, so a new session can fail until the card ends it (the caller waits and opens again; how long, and what the card does with a new command meanwhile, is measured on a real card) |

The package comment (`go doc`) holds the rules and the section "What the layer above must not assume".

## The simulated reader: `usbccid/usbccidtest`

TEST-ONLY support (import path `github.com/truvity/atoom/key/usbccid/usbccidtest`; standard library and `usbccid` only, no build constraint, no cgo, no goroutine, timer or channel). Besides the virtual `Clock`, it simulates a CCID reader and its USB device at the level of the `Port`, so that the real `ccid.Reader` and any driver above it run with no hardware and no sleep: `NewDevice(clock, card, spec)` makes a device, `Device.Open` gives a handle (`*Port`) that implements `usbccid.Port`.

| | |
| --- | --- |
| Card | `Card` is three calls (`PowerOn`, `PowerOff`, `Exchange`, which returns the response and the time the card takes); `EchoCard` answers the data of a command and `90 00` |
| Device | `Spec` sets the descriptors: two HID interfaces and one CCID interface, made-up ids, extended APDU level by default (short as an option), message length 271 and packet size 64 by default |
| Reader | answers GetSlotStatus, IccPowerOn (a power cycle of the card), IccPowerOff and XfrBlock with the chaining of extended APDU level in both directions; a refused message gets the failed command status and an error byte |
| Pipes | as usbfs: a read ends at a full buffer or a short packet, an overflow is `EOVERFLOW`, a message of whole packets is followed by an empty packet (`Spec.NoZLP` switches it off) |
| Time | only the virtual clock, moved by the simulator inside `BulkIn`: nothing due inside the window moves it by exactly the timeout and gives `ErrTimeout` and `ETIMEDOUT`; a message due at the deadline is delivered (`Spec.DueAtDeadlineTimesOut` flips it) |
| Faults | `HoldInterface`, `ReleaseInterface`, `BusyUntil` (another holder), `ClaimAttempts` (nobody retried), `InjectLate` (a stale answer), `FailNext` (a stall, a protocol error), `NotQuiet`, `OutCost` |
| Log | `Device.Log` has one `Entry` per bulk call (direction, message type, sequence number, length, time) and never a payload byte; a `Device` and a `Port` print a fixed text, so a test that logs one cannot print a PIN |

It models a correct reader and the faults of its environment, not protocol corruption (the white-box fake in the tests of `ccid` does that), and not yet several devices, discovery, unplugging or time-extension messages. The package comment holds the table "What is assumed" of what had to be guessed about a real reader. The tests run the real `ccid.Reader` over it, and a test of the package checks its own source against an allow-list.

## Tests

A test never opens a node under `/dev/bus/usb` and never reads the real `/sys/bus/usb`: `Discover` takes a made-up tree under `t.TempDir()`, `Open` is given only paths under it, and the layers above use a fake `Port` (or the simulated one of `usbccidtest`); the tests of `ccid` run against one, byte for byte, with no device. The tests that need an exact time give the reader a `usbccidtest.Clock` and move it from inside the fake `Port` instead of sleeping.
