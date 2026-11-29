package usbccidtest

import (
	"encoding/binary"
	"time"
)

// This file is the reader of the simulated device: it takes one CCID message that the host wrote and queues the answer. Its numbers
// come from the CCID 1.1 specification (chapters 5 and 6) and from the doc of the Port, and are declared here, not taken from the
// package ccid, which is tested against this description.
const (
	usbClassCCID = 0x0B

	// Message types: PC_to_RDR_ (commands) and RDR_to_PC_ (answers).
	cmdIccPowerOn    = 0x62
	cmdIccPowerOff   = 0x63
	cmdGetSlotStatus = 0x65
	cmdXfrBlock      = 0x6F
	respDataBlock    = 0x80
	respSlotStatus   = 0x81

	// A message is a 10-byte header and its data: bMessageType, dwLength (little endian), bSlot, bSeq, and three bytes that depend
	// on the message (bPowerSelect and two reserved ones, bBWI and wLevelParameter, bStatus and bError and bChainParameter or
	// bClockStatus).
	headerLen = 10

	// wLevelParameter of an XfrBlock at extended APDU level.
	levelWhole    = 0x0000 // the whole command is in this message
	levelBegin    = 0x0001 // the first part, more follow
	levelEnd      = 0x0002 // the last part
	levelMiddle   = 0x0003 // a part between the first and the last
	levelContinue = 0x0010 // an empty message that asks for the next part of the response

	// bChainParameter of a DataBlock answer.
	chainWhole  = 0x00
	chainBegin  = 0x01
	chainEnd    = 0x02
	chainMiddle = 0x03
	chainSend   = 0x10 // an empty answer to a part of a command: send the next part

	// bStatus: bmICCStatus in bits 0 and 1, bmCommandStatus in bits 6 and 7.
	statusActive   = 0x00 // a card is present and powered
	statusInactive = 0x01 // a card is present and not powered
	statusFailed   = 0x40 // the command failed, and bError says why

	// bError of a failed command: 0 is "command not supported", a value from 1 to 127 is the offset of the field in the message
	// that is wrong, and the codes from 0xF0 up are named in table 6.2-2.
	errNotSupported = 0x00
	errBadLength    = 0x01 // dwLength
	errBadSlot      = 0x05 // bSlot
	errBadPower     = 0x07 // bPowerSelect
	errBadLevel     = 0x08 // wLevelParameter
	errOverrun      = 0xFC // XFR_OVERRUN
	errMute         = 0xFE // ICC_MUTE

	// maxCommandAPDU is the largest command at extended APDU level: the header, a 3-byte Lc, 65535 bytes and a 2-byte Le.
	maxCommandAPDU = 4 + 3 + 65535 + 2

	// maxATR is the longest answer to reset of a card (ISO/IEC 7816-3).
	maxATR = 33

	// The limits of the Port's doc.
	maxTransfer = 64 << 10
	minTimeout  = time.Millisecond
	maxTimeout  = 10 * time.Minute
)

// packet is one USB packet of the IN pipe. typ and seq are those of the message it belongs to, for the log.
type packet struct {
	data     []byte
	due      time.Time
	typ, seq byte
}

// answer queues one message for the IN pipe, due wait after now. data is copied.
func (s *deviceState) answer(typ, seq, status, errb, chain byte, data []byte, wait time.Duration) {
	m := make([]byte, headerLen, headerLen+len(data))
	m[0] = typ
	binary.LittleEndian.PutUint32(m[1:5], uint32(len(data))) //nolint:gosec // at most the 64 KiB of one transfer
	m[6], m[7], m[8], m[9] = seq, status, errb, chain
	m = append(m, data...)
	due := s.clock.Now().Add(max(wait, 0))
	s.enqueue(m, due)
}

// enqueue cuts a message into packets of the packet size, all due at the same instant, and an empty packet after a message that is a
// whole number of packets (unless Spec.NoZLP). A packet is never due before the one ahead of it.
func (s *deviceState) enqueue(m []byte, due time.Time) {
	if due.Before(s.lastDue) {
		due = s.lastDue
	}
	s.lastDue = due
	mps := int(s.spec.PacketSize)
	typ, seq := m[0], m[6]
	add := func(b []byte) {
		s.pipe = append(s.pipe, packet{data: append([]byte(nil), b...), due: due, typ: typ, seq: seq})
	}
	for len(m) >= mps {
		add(m[:mps])
		m = m[mps:]
		if len(m) == 0 && !s.spec.NoZLP {
			add(nil)
		}
	}
	if len(m) > 0 {
		add(m)
	}
}

// icc is bmICCStatus of the slot: a card is always present in this simulator.
func (s *deviceState) icc() byte {
	if s.powered {
		return statusActive
	}
	return statusInactive
}

// fail queues the answer of a failed command, of the answer type rt, with the error byte.
func (s *deviceState) fail(rt, seq, errb byte) { s.failAfter(rt, seq, errb, 0) }

// failAfter is fail for a refusal that comes when the card has finished: due wait from now.
func (s *deviceState) failAfter(rt, seq, errb byte, wait time.Duration) {
	s.answer(rt, seq, statusFailed|s.icc(), errb, 0, nil, wait)
}

// resetChains forgets a command in parts and a response in parts.
func (s *deviceState) resetChains() {
	clear(s.cmd)
	clear(s.rsp)
	s.inCmd, s.cmd = false, nil
	s.inRsp, s.rsp = false, nil
}

// answerType is the type of the answer to a command.
func answerType(cmd byte) byte {
	switch cmd {
	case cmdIccPowerOn, cmdXfrBlock:
		return respDataBlock
	}
	return respSlotStatus
}

// out takes one message that the host wrote and queues what the reader answers. A message that a reader refuses is answered with a
// failed command status and an error byte (CCID 1.1, 6.2), never with a Go error. The caller holds s.mu.
func (s *deviceState) out(data []byte) {
	if len(data) == 0 {
		return // an empty packet carries no message
	}
	typ := data[0]
	switch typ {
	case cmdIccPowerOn, cmdIccPowerOff, cmdGetSlotStatus, cmdXfrBlock:
	default:
		seq := byte(0)
		if len(data) > 6 {
			seq = data[6]
		}
		s.fail(respSlotStatus, seq, errNotSupported)
		return
	}
	rt := answerType(typ)
	if len(data) < headerLen {
		seq := byte(0)
		if len(data) > 6 {
			seq = data[6]
		}
		s.fail(rt, seq, errBadLength)
		return
	}
	seq := data[6]
	switch {
	case data[5] != 0:
		s.fail(rt, seq, errBadSlot)
		return
	case int64(binary.LittleEndian.Uint32(data[1:5])) != int64(len(data)-headerLen) || len(data) > int(s.spec.MaxMessageLength):
		s.fail(rt, seq, errBadLength)
		return
	}
	payload := data[headerLen:]
	switch typ {
	case cmdGetSlotStatus:
		if len(payload) != 0 {
			s.fail(rt, seq, errBadLength)
			return
		}
		s.answer(respSlotStatus, seq, s.icc(), 0, 0, nil, 0)
	case cmdIccPowerOn:
		s.powerOn(seq, data[7], payload)
	case cmdIccPowerOff:
		if len(payload) != 0 {
			s.fail(rt, seq, errBadLength)
			return
		}
		s.resetChains()
		s.card.PowerOff()
		s.powered = false
		s.answer(respSlotStatus, seq, statusInactive, 0, 0, nil, 0)
	case cmdXfrBlock:
		s.xfrBlock(seq, uint16(data[8])|uint16(data[9])<<8, payload)
	}
}

// powerOn is IccPowerOn: a power cycle of the card, answered with its answer to reset.
func (s *deviceState) powerOn(seq, powerSelect byte, payload []byte) {
	switch {
	case len(payload) != 0:
		s.fail(respDataBlock, seq, errBadLength)
		return
	case powerSelect > 3: // 0 is automatic, 1 to 3 are 5 V, 3 V and 1.8 V
		s.fail(respDataBlock, seq, errBadPower)
		return
	}
	s.resetChains()
	s.card.PowerOff()
	atr := s.card.PowerOn()
	s.powered = len(atr) > 0
	switch {
	case !s.powered:
		s.fail(respDataBlock, seq, errMute)
		return
	case len(atr) > int(s.spec.MaxMessageLength)-headerLen: // a card whose answer to reset is longer than any a card has
		s.powered = false
		s.fail(respDataBlock, seq, errOverrun)
		return
	}
	s.answer(respDataBlock, seq, statusActive, 0, chainWhole, atr, 0)
}

// xfrBlock is XfrBlock. At short APDU level wLevelParameter is reserved (0) and there is no chain. At extended APDU level a command
// is whole, or comes in parts (begin, middle, end), each part but the last answered by an empty block that asks for the next, and a
// response longer than a message comes in parts that the host asks for with an empty message of level 0x0010.
func (s *deviceState) xfrBlock(seq byte, level uint16, payload []byte) {
	if !s.powered {
		s.resetChains()
		s.fail(respDataBlock, seq, errMute)
		return
	}
	bad := func(errb byte) { s.resetChains(); s.fail(respDataBlock, seq, errb) }
	if s.spec.features() == featuresShort {
		if level != levelWhole {
			bad(errBadLevel)
			return
		}
		s.exchange(seq, payload)
		return
	}
	switch level {
	case levelWhole, levelBegin:
		if s.inCmd {
			bad(errBadLevel)
			return
		}
		clear(s.rsp) // a new command gives up the rest of a response that was not asked for
		s.inRsp, s.rsp = false, nil
		if level == levelWhole {
			s.exchange(seq, payload)
			return
		}
		s.inCmd, s.cmd = true, append([]byte(nil), payload...)
		s.answer(respDataBlock, seq, statusActive, 0, chainSend, nil, 0)
	case levelMiddle, levelEnd:
		if !s.inCmd {
			bad(errBadLevel)
			return
		}
		if len(s.cmd)+len(payload) > maxCommandAPDU {
			bad(errOverrun)
			return
		}
		s.cmd = append(s.cmd, payload...)
		if level == levelMiddle {
			s.answer(respDataBlock, seq, statusActive, 0, chainSend, nil, 0)
			return
		}
		cmd := s.cmd
		s.inCmd, s.cmd = false, nil
		s.exchange(seq, cmd)
		clear(cmd)
	case levelContinue:
		switch {
		case !s.inRsp || s.inCmd:
			bad(errBadLevel)
		case len(payload) != 0:
			bad(errBadLength)
		default:
			s.nextPart(seq)
		}
	default:
		bad(errBadLevel)
	}
}

// exchange gives the command to the card and queues its response, due when the card is: whole, or the first part of a chain.
func (s *deviceState) exchange(seq byte, apdu []byte) {
	resp, wait := s.card.Exchange(append([]byte(nil), apdu...))
	room := int(s.spec.MaxMessageLength) - headerLen
	switch {
	case len(resp) <= room:
		s.answer(respDataBlock, seq, statusActive, 0, chainWhole, resp, wait)
	case s.spec.features() == featuresShort:
		s.failAfter(respDataBlock, seq, errOverrun, wait) // the card took its time before the reader found the response too long
	default:
		s.inRsp, s.rsp = true, append([]byte(nil), resp[room:]...)
		s.answer(respDataBlock, seq, statusActive, 0, chainBegin, resp[:room], wait)
	}
}

// nextPart queues the next part of a response: a middle part, or the end part when what is left fits one message.
func (s *deviceState) nextPart(seq byte) {
	room := int(s.spec.MaxMessageLength) - headerLen
	if len(s.rsp) <= room {
		part := s.rsp
		s.inRsp, s.rsp = false, nil
		s.answer(respDataBlock, seq, statusActive, 0, chainEnd, part, 0)
		clear(part)
		return
	}
	s.answer(respDataBlock, seq, statusActive, 0, chainMiddle, s.rsp[:room], 0)
	s.rsp = s.rsp[room:]
}
