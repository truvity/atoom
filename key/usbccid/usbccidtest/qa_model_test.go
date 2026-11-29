package usbccidtest_test

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"sort"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/truvity/atoom/key/usbccid"
	"github.com/truvity/atoom/key/usbccid/usbccidtest"
)

// A reference model of the simulated device at the level of the Port, written from the CCID 1.1 message rules as the package doc states
// them and from the doc of the Port, and not from the code of the simulator. A seeded random sequence of raw Port calls (valid
// messages, near-valid ones, garbage, wrong slots, lengths that lie, chains in and out of order, reads of every size, timeouts, a
// stall) is given to the simulator and to the model, and after every step the model predicts every count, error, byte and the clock.
//
// Where the rules leave two answers open, the model holds both (a byte of the answer that may be either, a set of error bytes) and the
// test checks that the simulator picked one of them. Those places are named where they are (qaAlt).

// qaMAtr is the answer to reset of the model card: the n-th power-on of the card (from 0) finds it mute when n is 4 modulo 5.
func qaMAtr(n int) []byte {
	if n%5 == 4 {
		return nil
	}
	return qaAtr()
}

// qaMResp is the card's answer to a command, and its wait. The response has (apdu[2], apdu[3] as a number) modulo 900 bytes. The wait
// is apdu[0] modulo 8 milliseconds, and one second more when the top bit of apdu[0] is set. A command of fewer than 4 bytes gets nothing.
func qaMResp(apdu []byte) ([]byte, time.Duration) {
	if len(apdu) < 4 {
		return nil, 0
	}
	n := (int(apdu[2])<<8 | int(apdu[3])) % 900
	resp := make([]byte, n)
	for i := range resp {
		resp[i] = byte(i) ^ apdu[1]
	}
	wait := time.Duration(apdu[0]&7) * time.Millisecond
	if apdu[0]&0x80 != 0 {
		wait += time.Second
	}
	return resp, wait
}

// qaMCard is the Card of the simulator in the model tests: it keeps the list of what it was asked.
type qaMCard struct {
	ons   int
	calls []string
}

func (c *qaMCard) PowerOn() []byte {
	c.calls = append(c.calls, "on")
	a := qaMAtr(c.ons)
	c.ons++
	return a
}
func (c *qaMCard) PowerOff() { c.calls = append(c.calls, "off") }
func (c *qaMCard) Exchange(apdu []byte) ([]byte, time.Duration) {
	c.calls = append(c.calls, fmt.Sprintf("xfr %x", apdu))
	return qaMResp(apdu)
}

// mPkt is a packet of the IN pipe of the model. wild is the offset of a byte that may be any of alts, or -1.
type mPkt struct {
	data     []byte
	due      time.Time
	typ, seq byte
	wild     int
	alts     []byte
}

type mEntry struct {
	dir      usbccidtest.Dir
	typ, seq byte
	length   int
	timeout  time.Duration
	at       time.Time
	failed   bool
}

type model struct {
	mps, mml int
	short    bool
	noZLP    bool
	dueEdge  bool
	now      time.Time
	lastDue  time.Time
	cost     time.Duration
	claimed  bool
	closed   bool
	stalled  bool
	gone     bool
	pipe     []mPkt
	powered  bool
	inCmd    bool
	inRsp    bool
	cmd, rsp []byte
	ons      int
	calls    []string
	failQ    [2][]string // pending FailNext: "stall" or "gone"
	log      []mEntry
}

// The sets of names that an error must wrap, spelled as qaSet spells them.
const (
	setClosed   = "ErrClosed"
	setStalled  = "EPIPE,ErrStalled"
	setGone     = "ENODEV,ErrGone"
	setTimeout  = "ETIMEDOUT,ErrTimeout"
	setOverflow = "EOVERFLOW"
	setNotClaim = "ErrNotClaimed"
	setBadEP    = "ErrBadEndpoint"
	setBadLen   = "ErrBadLength"
	setAlready  = "ErrAlreadyClaimed"
	setNoSuch   = "ErrNoSuchInterface"
)

// qaSet names every value of the documented set that err wraps, sorted and joined: the exact set is what is compared.
func qaSet(err error) string {
	if err == nil {
		return ""
	}
	var got []string
	for name, target := range map[string]error{
		"ErrClosed": usbccid.ErrClosed, "ErrGone": usbccid.ErrGone, "ErrStalled": usbccid.ErrStalled, "ErrTimeout": usbccid.ErrTimeout,
		"ErrNotClaimed": usbccid.ErrNotClaimed, "ErrBadEndpoint": usbccid.ErrBadEndpoint, "ErrBadLength": usbccid.ErrBadLength,
		"ErrAlreadyClaimed": usbccid.ErrAlreadyClaimed, "ErrNoSuchInterface": usbccid.ErrNoSuchInterface, "ErrBusy": usbccid.ErrBusy,
		"ETIMEDOUT": syscall.ETIMEDOUT, "EOVERFLOW": syscall.EOVERFLOW, "EBUSY": syscall.EBUSY, "EPIPE": syscall.EPIPE, "ENODEV": syscall.ENODEV,
	} {
		if errors.Is(err, target) {
			got = append(got, name)
		}
	}
	sort.Strings(got)
	return strings.Join(got, ",")
}

// icc is bmICCStatus of the slot: a card is present, and it is active when powered.
func (m *model) icc() byte {
	if m.powered {
		return 0
	}
	return 1
}

func (m *model) reset() { m.inCmd, m.cmd, m.inRsp, m.rsp = false, nil, false, nil }

// answer queues a message: its packets, each of the packet size but the last, and an empty packet after a whole number of packets.
// alts, when not nil, are the bytes that bError may be.
func (m *model) answer(typ, seq, status, errb, chain byte, data []byte, wait time.Duration, alts []byte) {
	msg := make([]byte, 10, 10+len(data))
	msg[0], msg[6], msg[7], msg[8], msg[9] = typ, seq, status, errb, chain
	binary.LittleEndian.PutUint32(msg[1:5], uint32(len(data))) //nolint:gosec // small
	msg = append(msg, data...)
	due := m.now.Add(max(wait, 0))
	if due.Before(m.lastDue) {
		due = m.lastDue
	}
	m.lastDue = due
	first := len(m.pipe)
	for off := 0; off < len(msg); off += m.mps {
		m.pipe = append(m.pipe, mPkt{data: slices.Clone(msg[off:min(off+m.mps, len(msg))]), due: due, typ: typ, seq: seq, wild: -1})
	}
	if len(msg)%m.mps == 0 && !m.noZLP {
		m.pipe = append(m.pipe, mPkt{due: due, typ: typ, seq: seq, wild: -1})
	}
	if alts != nil {
		p := &m.pipe[first+8/m.mps]
		p.wild, p.alts = 8%m.mps, alts
	}
}

func (m *model) fail(typ, seq, errb byte, alts []byte) {
	m.answer(typ, seq, 0x40|m.icc(), errb, 0, nil, 0, alts)
}

// out takes one message of the host (CCID 1.1, chapter 6, and the table "What is assumed" of the package doc).
func (m *model) out(d []byte) {
	if len(d) == 0 {
		return
	}
	typ, seq := d[0], byte(0)
	if len(d) > 6 {
		seq = d[6]
	}
	at := byte(0x81) // the answer type: DataBlock for IccPowerOn and XfrBlock, SlotStatus for the others and for a type unknown
	if typ == 0x62 || typ == 0x6F {
		at = 0x80
	}
	switch typ {
	case 0x62, 0x63, 0x65, 0x6F:
	default:
		m.fail(0x81, seq, 0, nil) // command not supported
		return
	}
	if len(d) < 10 {
		m.fail(at, seq, 1, nil)
		return
	}
	slotBad := d[5] != 0
	lenBad := int(binary.LittleEndian.Uint32(d[1:5])) != len(d)-10 || len(d) > m.mml
	switch {
	case slotBad && lenBad:
		m.fail(at, seq, 5, []byte{1, 5}) // qaAlt: the rules do not say which of two wrong fields is reported
		return
	case slotBad:
		m.fail(at, seq, 5, nil)
		return
	case lenBad:
		m.fail(at, seq, 1, nil)
		return
	}
	payload := d[10:]
	switch typ {
	case 0x65:
		if len(payload) != 0 {
			m.fail(at, seq, 1, nil)
			return
		}
		m.answer(0x81, seq, m.icc(), 0, 0, nil, 0, nil)
	case 0x62:
		switch {
		case len(payload) != 0:
			m.fail(at, seq, 1, nil)
		case d[7] > 3:
			m.fail(at, seq, 7, nil)
		default:
			m.reset()
			m.calls = append(m.calls, "off", "on")
			atr := qaMAtr(m.ons)
			m.ons++
			if m.powered = len(atr) > 0; !m.powered {
				m.fail(0x80, seq, 0xFE, nil)
				return
			}
			m.answer(0x80, seq, 0, 0, 0, atr, 0, nil)
		}
	case 0x63:
		if len(payload) != 0 {
			m.fail(at, seq, 1, nil)
			return
		}
		m.reset()
		m.calls = append(m.calls, "off")
		m.powered = false
		m.answer(0x81, seq, 1, 0, 0, nil, 0, nil)
	case 0x6F:
		m.xfr(seq, uint16(d[8])|uint16(d[9])<<8, payload)
	}
}

func (m *model) xfr(seq byte, level uint16, payload []byte) {
	levelOK := level == 0 || (!m.short && (level <= 3 || level == 0x10))
	bad := func(e byte) { m.reset(); m.fail(0x80, seq, e, nil) }
	if !m.powered {
		m.reset()
		var alts []byte
		if !levelOK {
			alts = []byte{0xFE, 8} // qaAlt: an unpowered slot, and a level that is none
		}
		m.fail(0x80, seq, 0xFE, alts)
		return
	}
	if m.short {
		if level != 0 {
			bad(8)
			return
		}
		m.exchange(seq, payload)
		return
	}
	switch level {
	case 0, 1: // a whole command, or the first part of one
		if m.inCmd {
			bad(8)
			return
		}
		m.inRsp, m.rsp = false, nil // a new command gives up the rest of a response that was not asked for
		if level == 0 {
			m.exchange(seq, payload)
			return
		}
		m.inCmd, m.cmd = true, slices.Clone(payload)
		m.answer(0x80, seq, 0, 0, 0x10, nil, 0, nil)
	case 2, 3: // the last part, or one between
		if !m.inCmd {
			bad(8)
			return
		}
		if len(m.cmd)+len(payload) > 4+3+65535+2 {
			bad(0xFC)
			return
		}
		m.cmd = append(m.cmd, payload...)
		if level == 3 {
			m.answer(0x80, seq, 0, 0, 0x10, nil, 0, nil)
			return
		}
		c := m.cmd
		m.inCmd, m.cmd = false, nil
		m.exchange(seq, c)
	case 0x10: // the next part of a response
		switch {
		case !m.inRsp || m.inCmd:
			bad(8)
		case len(payload) != 0:
			bad(1)
		default:
			room := m.mml - 10
			if len(m.rsp) <= room {
				part := m.rsp
				m.inRsp, m.rsp = false, nil
				m.answer(0x80, seq, 0, 0, 2, part, 0, nil)
				return
			}
			m.answer(0x80, seq, 0, 0, 3, m.rsp[:room], 0, nil)
			m.rsp = m.rsp[room:]
		}
	default:
		bad(8)
	}
}

func (m *model) exchange(seq byte, apdu []byte) {
	m.calls = append(m.calls, fmt.Sprintf("xfr %x", apdu))
	resp, wait := qaMResp(apdu)
	room := m.mml - 10
	switch {
	case len(resp) <= room:
		m.answer(0x80, seq, 0, 0, 0, resp, wait, nil)
	case m.short:
		// XFR_OVERRUN (R27): the response does not fit and cannot be cut at this level. It is refused after the card's wait, as any answer
		// of the exchange is: the card took that time before the reader found the response too long.
		m.answer(0x80, seq, 0x40|m.icc(), 0xFC, 0, nil, wait, nil)
	default:
		m.inRsp, m.rsp = true, resp[room:]
		m.answer(0x80, seq, 0, 0, 1, resp[:room], wait, nil)
	}
}

// checks is the set of the error of a bulk call whose arguments are refused, or "".
func (m *model) checks(ep uint8, n int, in bool) string {
	switch {
	case m.closed:
		return setClosed
	case m.gone:
		return setGone
	case m.stalled:
		// A device that goes wins over a stall (the doc of ErrStalled): a failure that wraps ErrGone and is the next of this direction is
		// taken by a stalled handle too, and the handle is gone from then on.
		if dir := map[bool]usbccidtest.Dir{false: usbccidtest.DirOut, true: usbccidtest.DirIn}[in]; len(m.failQ[dir]) > 0 && m.failQ[dir][0] == "gone" {
			return m.inject(dir)
		}
		return setStalled
	case (ep&0x80 != 0) != in || (in && ep != 0x82) || (!in && ep != 0x02):
		return setBadEP
	case !m.claimed:
		return setNotClaim
	case n > 64<<10 || (in && n == 0):
		return setBadLen
	}
	return ""
}

// inject takes the next scripted failure of a direction, as it applies to the handle.
func (m *model) inject(dir usbccidtest.Dir) string {
	if len(m.failQ[dir]) == 0 {
		return ""
	}
	k := m.failQ[dir][0]
	m.failQ[dir] = m.failQ[dir][1:]
	if k == "gone" {
		m.gone = true
		return setGone
	}
	m.stalled = true
	return setStalled
}

func (m *model) bulkOut(ep uint8, d []byte, to time.Duration) (n int, set string) {
	e := mEntry{dir: usbccidtest.DirOut, timeout: to}
	if len(d) >= 10 {
		e.typ, e.seq = d[0], d[6]
	}
	defer func() { e.at, e.failed, e.length = m.now, set != "", n; m.log = append(m.log, e) }()
	if set = m.checks(ep, len(d), false); set != "" {
		return 0, set
	}
	if set = m.inject(usbccidtest.DirOut); set != "" {
		return 0, set
	}
	m.now = m.now.Add(m.cost)
	m.out(d)
	return len(d), ""
}

// bulkIn is usbfs on the virtual clock: whole packets of the pipe, until the buffer is full or a packet is short.
func (m *model) bulkIn(ep uint8, size int, to time.Duration) (data []byte, wild map[int][]byte, set string) {
	e := mEntry{dir: usbccidtest.DirIn, timeout: to}
	defer func() { e.at, e.failed, e.length = m.now, set != "", len(data); m.log = append(m.log, e) }()
	if set = m.checks(ep, size, true); set != "" {
		return nil, nil, set
	}
	if set = m.inject(usbccidtest.DirIn); set != "" {
		return nil, nil, set
	}
	deadline := m.now.Add(min(max(to, time.Millisecond), 10*time.Minute))
	var got []byte
	wild = map[int][]byte{}
	for first := true; ; first = false {
		timedOut := len(m.pipe) == 0 || m.pipe[0].due.After(deadline) || (m.dueEdge && m.pipe[0].due.Equal(deadline))
		if timedOut {
			m.now = deadline
			return nil, nil, setTimeout
		}
		p := m.pipe[0]
		if p.due.After(m.now) {
			m.now = p.due
		}
		if len(p.data) > size-len(got) {
			return nil, nil, setOverflow
		}
		if first {
			e.typ, e.seq = p.typ, p.seq
		}
		m.pipe = m.pipe[1:]
		if p.wild >= 0 {
			wild[len(got)+p.wild] = p.alts
		}
		got = append(got, p.data...)
		if len(p.data) < m.mps || len(got) == size {
			break
		}
	}
	return got, wild, ""
}

// ---------------------------------------------------------------------------------------------------------------------------------

// qaSeqSpec is one device of the model tests.
type qaSeqSpec struct {
	seed    uint64
	mps     int
	mml     int
	short   bool
	noZLP   bool
	dueEdge bool
	cost    time.Duration
	stall   bool // a stall is scripted, once, somewhere in the sequence
	gone    bool // so is a gone device
}

type qaRun struct {
	t               *testing.T
	spec            qaSeqSpec
	g               *rand.Rand
	m               *model
	dev             *usbccidtest.Device
	port            *usbccidtest.Port
	clock           *usbccidtest.Clock
	card            *qaMCard
	step            int
	what            string
	last            time.Time
	descs           []byte
	stats           map[string]int
	stallAt, goneAt int
}

func (r *qaRun) fatalf(format string, a ...any) {
	r.t.Helper()
	r.t.Fatalf("seed %d, step %d (%s): %s", r.spec.seed, r.step, r.what, fmt.Sprintf(format, a...))
}

// qaWait gives a timeout of a read: small ones that meet the waits of the card, and the edges of the clamp.
func (r *qaRun) qaTimeout() time.Duration {
	opts := []time.Duration{-5 * time.Second, 0, 1, 999 * time.Microsecond, time.Millisecond, 1500 * time.Microsecond, 2 * time.Millisecond,
		3 * time.Millisecond, 4 * time.Millisecond, 5 * time.Millisecond, 7 * time.Millisecond, 8 * time.Millisecond, 10 * time.Millisecond,
		time.Second, time.Second, 1001 * time.Millisecond, 20 * time.Second, 11 * time.Minute}
	return opts[r.g.IntN(len(opts))]
}

// qaMessage makes the next message of the host: valid ones, near-valid, garbage, and the ones that lie.
func (r *qaRun) qaMessage() []byte {
	g, mml := r.g, r.spec.mml
	seq := qaByte(int(g.UintN(256)))
	payload := func() []byte {
		var n int
		switch g.IntN(10) {
		case 0, 1:
			n = 0
		case 2, 3, 4, 5:
			n = 1 + g.IntN(40)
		case 6:
			n = mml - 10 - g.IntN(2)
		case 7:
			n = mml - 10 + g.IntN(3)
		default:
			n = g.IntN(mml)
		}
		b := make([]byte, n)
		for i := range b {
			b[i] = qaByte(g.IntN(256))
		}
		if n >= 4 && g.IntN(4) != 0 { // most commands wait little and answer small
			b[0] &= 0x07
			b[2] &= 0x07
		}
		return b
	}
	var m []byte
	switch k := g.IntN(100); {
	case k < 10:
		m = qaMsg(0x65, seq, 0, 0, nil)
	case k < 18:
		m = qaMsg(0x62, seq, 0, 0, nil)
	case k < 22:
		m = qaMsg(0x63, seq, 0, 0, nil)
	case k < 70:
		levels := []uint16{0, 0, 0, 1, 1, 2, 2, 3, 3, 0x10, 0x10, 0x10, 0x10}
		lv := levels[g.IntN(len(levels))]
		if g.IntN(12) == 0 {
			lv = uint16(qaByte(int(g.UintN(0x20))))
		}
		p := payload()
		if lv == 0x10 && g.IntN(8) != 0 {
			p = nil
		}
		m = qaMsg(0x6F, seq, 0, lv, p)
	case k < 85: // a valid message with one field gone wrong
		m = qaMsg([]byte{0x62, 0x63, 0x65, 0x6F}[g.IntN(4)], seq, 0, 0, payload())
		switch g.IntN(6) {
		case 0:
			m[5] = qaByte(1 + int(g.UintN(255)))
		case 1:
			m[1] += qaByte(1 + g.IntN(3))
		case 2:
			m[1] = 0
		case 3:
			m[7] = qaByte(g.IntN(256))
		case 4:
			m = m[:g.IntN(len(m))]
		default:
			m[8], m[9] = qaByte(g.IntN(256)), qaByte(g.IntN(256))
		}
	case k < 93: // garbage, with a type that is known now and then
		m = make([]byte, g.IntN(30))
		for i := range m {
			m[i] = qaByte(g.IntN(256))
		}
		if len(m) > 0 && g.IntN(3) == 0 {
			m[0] = []byte{0x62, 0x63, 0x65, 0x6F}[g.IntN(4)]
		}
	case k < 96: // a message that is too long
		m = qaMsg(0x6F, seq, 0, 0, make([]byte, mml-10+1+g.IntN(5)))
	default: // an unknown type
		m = qaMsg([]byte{0x61, 0x6B, 0x69, 0x01, 0x80, 0x81}[g.IntN(6)], seq, 0, 0, make([]byte, g.IntN(4)))
	}
	return m
}

func (r *qaRun) readSize() int {
	opts := []int{1, 2, 7, 8, 9, 10, 11, 15, 16, 17, 33, 63, 64, 65, 100, 128, 271, 272, 300, 512, 513, 600, 1024, 1025, 4096}
	if r.g.IntN(5) == 0 {
		return 1 + r.g.IntN(700)
	}
	return opts[r.g.IntN(len(opts))]
}

// compare holds a result of the simulator to the model's: the error set, the bytes, the clock, the card, the log.
func (r *qaRun) compare(n int, err error, want []byte, wild map[int][]byte, wantN int, wantSet string, buf []byte) {
	r.t.Helper()
	kind := strings.Fields(r.what)[0]
	if wantSet == "" && n > 0 && buf != nil {
		kind += " bytes"
	}
	r.stats[kind+" {"+wantSet+"}"]++
	if got := qaSet(err); got != wantSet {
		r.fatalf("the error wraps {%s} (%v), the model says {%s}", got, err, wantSet)
	}
	if wantSet == "" {
		if n != wantN {
			r.fatalf("returned %d bytes, the model says %d", n, wantN)
		}
		if buf != nil {
			for i := range wantN {
				if alts, ok := wild[i]; ok {
					if !slices.Contains(alts, buf[i]) {
						r.fatalf("byte %d of the answer is 0x%02X, the rules allow %X", i, buf[i], alts)
					}
					// the model follows the simulator's pick where the rules leave it open: the pipe of the model holds the alternatives only
					continue
				}
				if buf[i] != want[i] {
					r.fatalf("byte %d of the answer is 0x%02X, the model says 0x%02X (read % X, model % X)", i, buf[i], want[i], buf[:wantN], want)
				}
			}
		}
	} else if n != 0 {
		r.fatalf("returned %d bytes with an error", n)
	}
	if got := r.clock.Now(); !got.Equal(r.m.now) {
		r.fatalf("the clock reads %v after the start, the model says %v", got.Sub(qaStart), r.m.now.Sub(qaStart))
	}
	if r.clock.Now().Before(r.last) {
		r.fatalf("the clock went back")
	}
	r.last = r.clock.Now()
	if !slices.Equal(r.card.calls, r.m.calls) {
		r.fatalf("the card was asked %v, the model says %v", r.card.calls, r.m.calls)
	}
	log := r.dev.Log()
	if len(log) != len(r.m.log) {
		r.fatalf("%d log entries, the model says %d", len(log), len(r.m.log))
	}
	if len(log) > 0 {
		g, w := log[len(log)-1], r.m.log[len(r.m.log)-1]
		if g.Dir != w.dir || g.Type != w.typ || g.Seq != w.seq || g.Length != w.length || g.Timeout != w.timeout || !g.At.Equal(w.at) || g.Failed != w.failed {
			r.fatalf("the last log entry is %+v, the model says %+v", g, w)
		}
	}
}

func (r *qaRun) stepOut() {
	d := r.qaMessage()
	ep := uint8(0x02)
	if r.m.claimed { // one defect at a time: the rules do not say which of two is reported
		switch r.g.IntN(30) {
		case 0:
			ep = 0x82
		case 1:
			ep = 0x05
		case 2:
			ep = 0x81
		}
	}
	r.what = fmt.Sprintf("BulkOut ep 0x%02X, %d bytes, type 0x%02X", ep, len(d), qaFirst(d))
	n, err := r.port.BulkOut(ep, d, qaBudgetOut)
	wn, set := r.m.bulkOut(ep, d, qaBudgetOut)
	r.compare(n, err, nil, nil, wn, set, nil)
}

const qaBudgetOut = 10 * time.Second

func qaFirst(d []byte) int {
	if len(d) == 0 {
		return -1
	}
	return int(d[0])
}

func (r *qaRun) stepIn() {
	size, to, ep := r.readSize(), r.qaTimeout(), uint8(0x82)
	if r.m.claimed {
		switch r.g.IntN(40) {
		case 0:
			ep = 0x02
		case 1:
			ep = 0x83
		case 2:
			size = 0
		case 3:
			size = 64<<10 + 1
		}
	}
	r.what = fmt.Sprintf("BulkIn ep 0x%02X, buffer %d, timeout %v", ep, size, to)
	buf := bytes.Repeat([]byte{0xA5}, size)
	n, err := r.port.BulkIn(ep, buf, to)
	want, wild, set := r.m.bulkIn(ep, size, to)
	r.compare(n, err, want, wild, len(want), set, buf)
	if set != "" && !bytes.Equal(buf, bytes.Repeat([]byte{0xA5}, size)) {
		r.fatalf("a failed read wrote into the buffer")
	}
	if set == "" && size > n && !bytes.Equal(buf[n:], bytes.Repeat([]byte{0xA5}, size-n)) {
		r.fatalf("a read wrote past the bytes it returned")
	}
}

func (r *qaRun) stepOther() {
	r.other(r.g.IntN(30))
}

// other is a call that is no bulk transfer; k picks it.
func (r *qaRun) other(k int) {
	switch {
	case k < 8 || k == 99: // a claim: the interface or another one
		n := []int{2, 2, 2, 3, 0, -1}[r.g.IntN(6)]
		if k == 99 {
			n = 2
		}
		r.what = fmt.Sprintf("Claim(%d)", n)
		err := r.port.Claim(n)
		var set string
		switch {
		case r.m.closed:
			set = setClosed
		case r.m.gone:
			set = setGone
		case n != 2:
			set = setNoSuch
		case r.m.claimed:
			set = setAlready
		default:
			r.m.claimed = true
		}
		r.compare(0, err, nil, nil, 0, set, nil)
	case k < 9:
		r.what = "Release(2)"
		if err := r.port.Release(2); err != nil {
			r.fatalf("Release: %v", err)
		}
		r.m.claimed = false
	case k < 16:
		r.what = "Descriptors"
		d, err := r.port.Descriptors()
		set := ""
		switch {
		case r.m.closed:
			set = setClosed
		case r.m.gone:
			set = setGone
		}
		r.compare(0, err, nil, nil, 0, set, nil)
		if set == "" && !bytes.Equal(d, r.descs) {
			r.fatalf("the descriptors changed")
		}
	case k < 20 && r.spec.stall && !r.m.stalled && r.step > r.stallAt:
		r.what = "FailNext stall"
		dir := usbccidtest.Dir(qaByte(r.g.IntN(2)))
		r.dev.FailNext(dir, fmt.Errorf("injected: %w: %w", usbccid.ErrStalled, syscall.EPIPE))
		r.m.failQ[dir] = append(r.m.failQ[dir], "stall")
	case k < 22 && r.spec.gone && !r.m.gone && r.step > r.goneAt:
		r.what = "FailNext gone"
		dir := usbccidtest.Dir(qaByte(r.g.IntN(2)))
		r.dev.FailNext(dir, fmt.Errorf("injected: %w: %w", usbccid.ErrGone, syscall.ENODEV))
		r.m.failQ[dir] = append(r.m.failQ[dir], "gone")
	default:
		r.what = "BulkIn with a large buffer"
		buf := make([]byte, 4096)
		to := time.Duration(r.g.IntN(3)) * time.Second
		n, err := r.port.BulkIn(0x82, buf, to)
		want, wild, set := r.m.bulkIn(0x82, 4096, to)
		r.compare(n, err, want, wild, len(want), set, buf)
	}
}

// qaRunSequence runs one sequence of steps.
func qaRunSequence(t *testing.T, s qaSeqSpec, steps int) {
	t.Helper()
	g := rand.New(rand.NewPCG(s.seed, 0xA70031)) //nolint:gosec // a generator with a fixed seed is the point
	card := &qaMCard{}
	clock := usbccidtest.NewClock(qaStart)
	spec := usbccidtest.Spec{PacketSize: qaU16(s.mps), MaxMessageLength: qaU32(s.mml), ShortAPDU: s.short, NoZLP: s.noZLP, DueAtDeadlineTimesOut: s.dueEdge}
	dev := usbccidtest.NewDevice(clock, card, spec)
	dev.OutCost(s.cost)
	port, err := dev.Open()
	if err != nil {
		t.Fatal(err)
	}
	if err := port.Claim(2); err != nil {
		t.Fatal(err)
	}
	descs, err := port.Descriptors()
	if err != nil {
		t.Fatal(err)
	}
	m := &model{mps: s.mps, mml: s.mml, short: s.short, noZLP: s.noZLP, dueEdge: s.dueEdge, now: qaStart, cost: s.cost, claimed: true}
	r := &qaRun{t: t, spec: s, g: g, m: m, dev: dev, port: port, clock: clock, card: card, last: qaStart, descs: descs, stats: map[string]int{}, stallAt: steps/2 + g.IntN(steps/3), goneAt: steps/2 + g.IntN(steps/3)}
	if s.stall && s.gone { // the device goes soon after the stall: a stalled handle that is then gone
		r.goneAt = r.stallAt + 3 + g.IntN(30)
	}
	for r.step = 0; r.step < steps; r.step++ {
		switch k := g.IntN(100); {
		case !m.claimed && !m.closed && !m.gone && g.IntN(4) != 0:
			r.other(99)
		case k < 45:
			r.stepOut()
		case k < 88:
			r.stepIn()
		default:
			r.stepOther()
		}
	}
	r.t.Logf("steps %d: %v", steps, r.stats)
	// The end: close, and everything but Release and Close says so.
	r.what = "Close"
	if err := port.Close(); err != nil {
		t.Fatal(err)
	}
	m.closed, m.claimed = true, false
	r.step++
	r.what = "BulkIn after Close"
	n, err := port.BulkIn(0x82, make([]byte, 64), time.Second)
	_, _, set := m.bulkIn(0x82, 64, time.Second)
	r.compare(n, err, nil, nil, 0, set, nil)
	if err := port.Close(); err != nil {
		t.Errorf("second Close: %v", err)
	}
	if err := port.Release(2); err != nil {
		t.Errorf("Release after Close: %v", err)
	}
}

func TestQaReferenceModelOfThePort(t *testing.T) {
	steps := 1500
	if qaShort() {
		steps = 400
	}
	seqs := []qaSeqSpec{
		{seed: 1, mps: 64, mml: 271},
		{seed: 2, mps: 64, mml: 271, short: true},
		{seed: 3, mps: 8, mml: 271, stall: true},
		{seed: 4, mps: 16, mml: 272, noZLP: true},
		{seed: 5, mps: 32, mml: 300, dueEdge: true, cost: 3 * time.Millisecond},
		{seed: 6, mps: 512, mml: 600, gone: true},
		{seed: 7, mps: 1024, mml: 4096, stall: true, noZLP: true},
		{seed: 8, mps: 64, mml: 4096, short: true, dueEdge: true},
		{seed: 9, mps: 8, mml: 300, short: true, noZLP: true, cost: time.Millisecond},
		{seed: 10, mps: 16, mml: 271, dueEdge: true, stall: true},
		{seed: 11, mps: 512, mml: 271, cost: 1},
		{seed: 12, mps: 32, mml: 4096, gone: true, noZLP: true, dueEdge: true},
		{seed: 13, mps: 64, mml: 272},
		{seed: 14, mps: 8, mml: 600, stall: true, gone: true},
		{seed: 15, mps: 64, mml: 271, stall: true, gone: true},
		{seed: 16, mps: 16, mml: 1000, stall: true, gone: true, noZLP: true},
		{seed: 17, mps: 512, mml: 271, short: true, stall: true, gone: true},
	}
	for _, s := range seqs {
		t.Run(fmt.Sprintf("seed %d", s.seed), func(t *testing.T) { qaRunSequence(t, s, steps) })
	}
}
