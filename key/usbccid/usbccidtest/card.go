package usbccidtest

import "time"

// Card is the card in the simulated reader, as the simulator sees it: three calls, no more. A card made for another test support
// package (a simulated PIV card, for example) fits it with a small adapter. The simulator calls a Card with the device locked, one call
// at a time, and never from another goroutine than the one that called the Port.
type Card interface {
	// PowerOn resets the card and returns its answer to reset. An empty answer is a card that stays mute: the reader then reports
	// the failure of the command.
	PowerOn() []byte

	// PowerOff powers the card off. The simulator calls it for every IccPowerOn (before PowerOn, so that a power cycle is two calls)
	// and for every IccPowerOff, powered or not.
	PowerOff()

	// Exchange takes the command APDU (the whole of it, also when it came in blocks) and returns the response APDU, with its two
	// status bytes, and the time the card takes to answer. The answer reaches the IN pipe that much later on the virtual clock; a
	// negative wait is zero.
	Exchange(apdu []byte) (resp []byte, wait time.Duration)
}

// EchoCard is a trivial Card that makes the package testable alone: its answer to reset is a made-up one of 14 bytes, and it answers
// the data of a command, followed by 90 00. The data of a command is what its Lc says (a short Lc of one byte, or an extended Lc of 00
// and two bytes); a command with no data gets 90 00 alone. EchoCard holds no state and never makes the reader wait.
type EchoCard struct{}

// echoATR is the made-up answer to reset of EchoCard: TS, T0 with ten historical bytes, TD1 and TD2 for T=0, and the text "EchoCard01".
var echoATR = []byte{0x3B, 0x8A, 0x80, 0x00, 'E', 'c', 'h', 'o', 'C', 'a', 'r', 'd', '0', '1'}

// PowerOn returns a copy of the made-up answer to reset.
func (EchoCard) PowerOn() []byte { return append([]byte(nil), echoATR...) }

// PowerOff does nothing.
func (EchoCard) PowerOff() {}

// Exchange returns the data of the command followed by 90 00, and no wait.
func (EchoCard) Exchange(apdu []byte) ([]byte, time.Duration) {
	return append(apduData(apdu), 0x90, 0x00), 0
}

// apduData returns the data field of a command APDU (cases 3 and 4, short or extended), or nothing when it holds none.
func apduData(apdu []byte) []byte {
	if len(apdu) <= 4 {
		return nil
	}
	body := apdu[4:]
	lc, skip := int(body[0]), 1
	if body[0] == 0 && len(body) >= 3 {
		lc, skip = int(body[1])<<8|int(body[2]), 3
	}
	if lc == 0 || len(body) < skip+lc {
		return nil
	}
	return append([]byte(nil), body[skip:skip+lc]...)
}
