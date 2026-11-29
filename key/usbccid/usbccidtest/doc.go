// Package usbccidtest is TEST-ONLY support for the tests of programs that read a card over the CCID layer of this module (the package
// ccid), and for the tests of the module itself. No program imports it, and it holds nothing that opens a device, reads the sysfs tree
// of the machine or talks to a card: a test of a program that uses it gives the reader a simulated Port, never a real node.
//
// It holds two things. A virtual clock, Clock, to give to ccid.Options.Clock. And a simulated CCID reader at the level of the USB
// Port: a Device (the reader, its bulk pipes and the card behind them, on that clock) and its handles (Port, which implements
// usbccid.Port), so that a whole driver, from the real ccid.Reader up, runs with no hardware and no sleep.
//
//	clock := usbccidtest.NewDefaultClock()
//	dev := usbccidtest.NewDevice(clock, usbccidtest.EchoCard{}, usbccidtest.Spec{})
//	port, _ := dev.Open()
//	r, _ := ccid.Open(port, ccid.Options{Clock: clock})
//	atr, _ := r.PowerOn(time.Second)
//
// # What it models
//
// A CORRECT reader, and the faults of its environment. The device has the descriptors of a usual composite security key (two HID
// interfaces and one CCID interface; Spec has the knobs). It answers the four commands that the ccid reader sends, by the CCID 1.1
// specification: GetSlotStatus with a SlotStatus, IccPowerOn with the card's answer to reset (a power cycle of the card), IccPowerOff
// with "present, inactive", XfrBlock with the card's answer. At extended APDU level a command in parts is answered part by part
// ("send the next part", chain parameter 0x10), and a response longer than a message is cut into a begin, middle and end block that the
// host asks for with an XfrBlock of level 0x0010. The sequence number of a command is echoed. A message that a reader refuses (an
// unknown type, a wrong slot, a malformed one) is answered with the failed command status and the error byte, not with a Go error.
//
// The pipes behave as the kernel's usbfs does: a BulkIn ends when the buffer is full or on a short packet (an empty one too), a packet
// that does not fit the rest of the buffer is an overflow, and a message of a whole number of packets is followed by an empty packet.
// A transfer that times out loses what it had taken. The calls check what the Port's doc says: a claimed interface, an endpoint of
// the right direction, the length, the latched stall and gone errors, and the closed state.
//
// Time is the virtual Clock and nothing else. The simulator is the only thing that moves it, inside BulkIn (and by the optional
// fixed cost of a BulkOut): with nothing due inside the window of a BulkIn, the clock moves by exactly the timeout and the call
// times out; with a message due inside it, the clock moves to the due instant and the message comes. A message due exactly at the
// deadline comes (Spec.DueAtDeadlineTimesOut flips that for a test of the edge). A card that makes the reader wait (the wait that its
// Exchange returns) delays its answer by that much virtual time. No goroutine, timer, channel or machine clock is used.
//
// The faults are scripted, small and explicit: HoldInterface, ReleaseInterface and BusyUntil (another program holds the interface),
// InjectLate (a stale answer waits in the IN pipe), FailNext (the next bulk call fails: a stall, a protocol error), NotQuiet (a device
// that keeps sending) and OutCost (time that a BulkOut costs). Log lists the bulk calls with no payload byte.
//
// # What it does not model
//
// It is no library of protocol corruption: a reader that sends a wrong sequence number, a cut message, a bad chain parameter or a
// wrong length is the job of the white-box fake in the tests of ccid, and a test that wants it writes the bytes itself. It does not
// model several devices on a bus, discovery and Candidates, unplugging and plugging back under a new device number, the time-extension
// messages of a card that makes the reader wait for a person, a card that is absent, a second slot, the interrupt endpoint, a
// control transfer or SetParameters. Some of those come in a later change.
//
// # What it must not print
//
// A Device and a Port lead to the bytes of the APDUs (the card's state, the queued answers). Nothing that prints one shows them: each
// holds one unexported function that returns its state, which package fmt never follows (a pointer is followed on its bad-verb path,
// a method is switched off there, a function is not), and a Format method prints a fixed text. A copy of a Device or a Port value is
// a second name of the same thing, and neither is comparable. An Entry of the log holds no slice and no string.
//
// # What is assumed
//
// What a real reader does that the specification leaves open, or that this package guessed, one line each. A test that depends on
// one of them says which. The ids R16 and R19 are those of the reader's notes; the rest are this package's own.
//
//	R16  How often a card that waits sends time-extension messages: not modelled. The wait of a card delays its answer and the
//	     reader sees no time extension. The next change adds them.
//	R19  An empty packet after a command that is a multiple of the OUT packet size: the reader needs none (it takes a message by
//	     its dwLength) and ignores one: an empty BulkOut queues nothing and is logged.
//	R25  An empty packet after a message of a whole number of packets: sent (the usual way); Spec.NoZLP turns it off.
//	R26  What an overflow does to the pipe: the packets taken before it are lost, and the packet that did not fit stays at the head.
//	R27  The error byte of a refused message: 0 for a command not supported, the offset of the field for a wrong one (1 dwLength,
//	     5 bSlot, 7 bPowerSelect, 8 wLevelParameter), 0xFC (XFR_OVERRUN) for a command or a response that does not fit, 0xFE (ICC_MUTE)
//	     for an XfrBlock to a slot that is not powered and for a card that gives no answer to reset. A response that does not fit is
//	     refused with 0xFC after the card's wait, as any answer of that exchange is.
//	R28  The type of the answer to a refused command that the reader knows: that command's own answer type (DataBlock for IccPowerOn
//	     and XfrBlock, SlotStatus for the others). Only an unknown type is answered with a SlotStatus.
//	R29  A chain that breaks its order (a whole command or a begin inside a command in parts, a middle or an end with none begun, a
//	     continue with no response left) is refused with error 8 and both chains are forgotten, as they are by IccPowerOn and
//	     IccPowerOff. A whole command or a begin gives up the rest of a response that was not asked for.
//	R30  The clock in a transfer: a timeout is not rounded to a whole millisecond (the Port's clamp, 1 ms to ten minutes, applies); an
//	     answer is due when it is queued plus the card's wait; no packet is due before the one ahead of it. A negative OutCost and a
//	     negative wait are zero: the clock never goes back.
//	R31  A scripted failure (FailNext) comes after the checks of the arguments and before any effect, and moves no clock. A stall and a
//	     gone error are latched by the handle that saw them (a device-wide unplug is for a later change). A scripted gone error is taken
//	     by a stalled handle too, before the stall is reported: a device that goes wins over a stall (the doc of ErrStalled).
//	R32  What NotQuiet sends: a stale DataBlock of three data bytes, due at once, whenever the IN pipe is empty.
//	R33  What InjectLate queues: a successful DataBlock for the given sequence number with the given data, no chain, due at once, behind
//	     what is queued.
//	R34  The slot: a card is always present. IccPowerOn calls the card's PowerOff, then PowerOn; IccPowerOff calls PowerOff also on a
//	     slot that is not powered. bClockStatus is 0.
//	R35  The numbers of the class descriptor that the reader does not read (clocks, data rates, bClassGetResponse, bClassEnvelope):
//	     plausible, made up.
package usbccidtest
