package usbccidtest_test

import (
	"fmt"
	"slices"
	"syscall"
	"testing"
	"time"

	"github.com/truvity/atoom/key/usbccid"
	"github.com/truvity/atoom/key/usbccid/ccid"
	"github.com/truvity/atoom/key/usbccid/usbccidtest"
)

// The matrix: the REAL ccid.Reader over the simulated device, for packet sizes, levels, message lengths, command and response sizes and
// card waits. For every cell the same things must hold: Transmit returns what the card answered or the documented error; the card saw
// the command once; the bulk calls are the ones the CCID rules need and each is one entry of the log; the clock moved by the card's wait
// and the cost of the writes and by nothing else; and a second run from another start of the clock gives the same result.

// qaConf is one device of the matrix.
type qaConf struct {
	mps   int
	short bool
	mml   int
	noZLP bool
}

func (c qaConf) spec() usbccidtest.Spec {
	return usbccidtest.Spec{PacketSize: qaU16(c.mps), MaxMessageLength: qaU32(c.mml), ShortAPDU: c.short, NoZLP: c.noZLP}
}

func (c qaConf) String() string {
	return fmt.Sprintf("mps=%d short=%v mml=%d noZLP=%v", c.mps, c.short, c.mml, c.noZLP)
}

func (c qaConf) room() int { return c.mml - 10 }

// limit is the largest command APDU of the level, from the doc of the reader.
func (c qaConf) limit() int {
	if c.short {
		return ccid.MaxShortCommandAPDU
	}
	return ccid.MaxCommandAPDU
}

// qaKind is what a cell must end in.
type qaKind int

const (
	kindOK       qaKind = iota // the card's response
	kindTooShort               // a command of fewer than 4 bytes: nothing sent
	kindTooLong                // a command above the limit: nothing sent
	kindOverrun                // short level, a response that does not fit one message: XFR_OVERRUN, the session goes on
	kindRespShrt               // a response of fewer than 2 bytes: the reader loses the session
	kindRespLong               // a response above MaxResponseAPDU: the reader loses the session
)

// qaPlan is what the CCID rules say that a cell does: the sizes of the messages written and read, in order.
type qaPlan struct {
	kind qaKind
	outs []int // the size of each message written
	ins  []int // the size of each message read, with its header
}

// plan derives the plan from the specification alone (the messages of the CCID 1.1 rules and the limits that the reader's doc names).
func (c qaConf) plan(cmdLen, respLen int) qaPlan {
	switch {
	case cmdLen < 4:
		return qaPlan{kind: kindTooShort}
	case cmdLen > c.limit():
		return qaPlan{kind: kindTooLong}
	}
	room := c.room()
	var p qaPlan
	chunks := max(1, (cmdLen+room-1)/room)
	for i := range chunks {
		p.outs = append(p.outs, 10+min(room, cmdLen-i*room))
		if i < chunks-1 {
			p.ins = append(p.ins, 10) // "send the next part"
		}
	}
	if respLen <= room {
		p.ins = append(p.ins, 10+respLen)
		if respLen < 2 {
			p.kind = kindRespShrt
		}
		return p
	}
	if c.short {
		p.ins = append(p.ins, 10)
		p.kind = kindOverrun
		return p
	}
	// begin, middle..., end, each part after the first asked for with a message of its own
	got, left := 0, respLen
	for first := true; ; first = false {
		part := min(left, room)
		if !first {
			p.outs = append(p.outs, 10)
		}
		p.ins = append(p.ins, 10+part)
		got += part
		left -= part
		if got > ccid.MaxResponseAPDU {
			p.kind = kindRespLong
			return p
		}
		if left == 0 {
			return p
		}
	}
}

// reads is the number of BulkIn calls the plan needs. For each message: reads of one packet until the 10 bytes of the header are in
// (two of them for a packet of 8), one more for the rest, and one for the empty packet that ended the message before, when there is one.
func (c qaConf) reads(ins []int, prevTotal int) int {
	n := 0
	zlp := prevTotal%c.mps == 0 && !c.noZLP
	for _, m := range ins {
		got := 0
		for got < 10 {
			n++
			got += min(c.mps, m-got)
		}
		if got < m {
			n++
		}
		if zlp {
			n++
		}
		zlp = m%c.mps == 0 && !c.noZLP
	}
	return n
}

// qaOut is what one run of a cell gives.
type qaOut struct {
	resp     []byte
	err      error
	delta    time.Duration // the clock, from the call to Transmit to its return
	outs     int
	ins      int
	outLens  []int
	apdus    [][]byte
	log      []usbccidtest.Entry // with At relative to the start of the call
	powerOn  time.Duration       // what PowerOn cost on the clock
	again    []byte              // the answer to a second, small command
	againErr error
	againOut int
	againIn  int
	againDt  time.Duration
}

// qaCell is one cell: a device, a command size, a response size, a wait, a cost of the writes and a budget.
type qaCell struct {
	conf    qaConf
	cmdLen  int
	respLen int
	wait    time.Duration
	cost    time.Duration
	budget  time.Duration
	xfer    time.Duration // Options.TransferTimeout, zero for the default
}

func (c qaCell) String() string {
	return fmt.Sprintf("%v cmd=%d resp=%d wait=%v cost=%v budget=%v", c.conf, c.cmdLen, c.respLen, c.wait, c.cost, c.budget)
}

// run does the cell once from a clock that starts at start.
func (c qaCell) run(t *testing.T, start time.Time) qaOut {
	t.Helper()
	cmd := qaBytes(qaU64(c.cmdLen)+1, c.cmdLen)
	resp := qaBytes(qaU64(c.respLen)+7777, c.respLen)
	card := &qaCard{atr: qaAtr(), resp: resp, wait: c.wait}
	rig := qaOpen(t, start, card, c.conf.spec(), ccid.Options{TransferTimeout: c.xfer})
	t0 := rig.clock.Now()
	if _, err := rig.rd.PowerOn(c.budget); err != nil {
		t.Fatalf("%v: PowerOn: %v", c, err)
	}
	var o qaOut
	o.powerOn = rig.clock.Now().Sub(t0)
	rig.dev.OutCost(c.cost)
	o.log = nil
	log0, outs0, ins0 := len(rig.dev.Log()), rig.port.outs, rig.port.ins
	card.apdus = nil
	t1 := rig.clock.Now()
	o.resp, o.err = rig.rd.Transmit(cmd, c.budget)
	o.delta = rig.clock.Now().Sub(t1)
	o.outs, o.ins = rig.port.outs-outs0, rig.port.ins-ins0
	o.outLens = slices.Clone(rig.port.outLens[outs0:])
	o.apdus = card.apdus
	var lastOut byte
	for _, e := range rig.dev.Log()[log0:] {
		// A message of the reader is answered under its own sequence number, which is a counter of the process and differs from run
		// to run; the answer must carry the number of the write before it (the empty packet that ends a message carries the one before).
		switch {
		case e.Dir == usbccidtest.DirOut:
			lastOut = e.Seq
		case e.Length > 0 && e.Seq != lastOut:
			t.Errorf("%v: a read of %d bytes is logged under sequence number %d, and the write before it carried %d", c, e.Length, e.Seq, lastOut)
		}
		e.Seq = 0
		e.At = time.Time{}.Add(e.At.Sub(t1))
		o.log = append(o.log, e)
	}
	// A second command on the same reader: it must work whenever the session is not lost, and touch nothing when it is.
	card.resp, card.wait, card.apdus = []byte{0x90, 0x00}, 0, nil
	outs1, ins1, t2 := rig.port.outs, rig.port.ins, rig.clock.Now()
	o.again, o.againErr = rig.rd.Transmit([]byte{0x00, 0xCA, 0x00, 0x00}, c.budget)
	o.againOut, o.againIn, o.againDt = rig.port.outs-outs1, rig.port.ins-ins1, rig.clock.Now().Sub(t2)
	return o
}

// check runs the cell twice, from two starts of the clock, and holds the result to the plan.
func (c qaCell) check(t *testing.T) {
	t.Helper()
	a, b := c.run(t, qaStart), c.run(t, qaStart2)
	if got, want := fmt.Sprintf("%x|%v|%v|%d|%d|%v|%x|%+v|%x|%v|%d|%d|%v", a.resp, a.err, a.delta, a.outs, a.ins, a.outLens, a.apdus, a.log, a.again, a.againErr, a.againOut, a.againIn, a.againDt),
		fmt.Sprintf("%x|%v|%v|%d|%d|%v|%x|%+v|%x|%v|%d|%d|%v", b.resp, b.err, b.delta, b.outs, b.ins, b.outLens, b.apdus, b.log, b.again, b.againErr, b.againOut, b.againIn, b.againDt); got != want {
		t.Errorf("%v: the result depends on the start of the clock:\n%s\n%s", c, got, want)
	}
	if a.powerOn != 2*ccid.DrainReadTimeout {
		t.Errorf("%v: PowerOn moved the clock by %v, want the two quiet windows of the drain (%v)", c, a.powerOn, 2*ccid.DrainReadTimeout)
	}
	plan := c.conf.plan(c.cmdLen, c.respLen)
	cmd := qaBytes(qaU64(c.cmdLen)+1, c.cmdLen)
	resp := qaBytes(qaU64(c.respLen)+7777, c.respLen)
	switch plan.kind {
	case kindTooShort:
		if !qaHas(a.err, ccid.ErrAPDUTooShort) || a.resp != nil {
			t.Errorf("%v: Transmit: % X, %v, want ErrAPDUTooShort", c, a.resp, a.err)
		}
	case kindTooLong:
		if !qaHas(a.err, ccid.ErrAPDUTooLong) || a.resp != nil {
			t.Errorf("%v: Transmit: % X, %v, want ErrAPDUTooLong", c, a.resp, a.err)
		}
	case kindOK:
		if a.err != nil || !qaEqual(a.resp, resp) || (len(resp) > 0 && a.resp == nil) {
			t.Errorf("%v: Transmit returned %d bytes, %v; want the %d bytes of the card", c, len(a.resp), a.err, len(resp))
		}
	case kindOverrun:
		var ce *ccid.CommandError
		if a.resp != nil || !qaHas(a.err, ccid.ErrCommandFailed, ccid.ErrReaderFault) || !qaAs(a.err, &ce) || ce.Code != 0xFC || ce.ICCStatus != 0 {
			t.Errorf("%v: Transmit: %v, want a CommandError with bError 0xFC (XFR_OVERRUN) and the card active", c, a.err)
		}
	case kindRespShrt:
		if a.resp != nil || !qaHas(a.err, ccid.ErrSessionLost, ccid.ErrProtocol) {
			t.Errorf("%v: Transmit: % X, %v, want ErrProtocol, session lost: a response of %d bytes has no status word", c, a.resp, a.err, c.respLen)
		}
	case kindRespLong:
		if a.resp != nil || !qaHas(a.err, ccid.ErrSessionLost, ccid.ErrResponseTooLong) {
			t.Errorf("%v: Transmit: %v, want ErrResponseTooLong, session lost", c, a.err)
		}
	}
	// The card saw the command once, whole, or not at all.
	wantCalls := plan.kind != kindTooShort && plan.kind != kindTooLong
	if wantCalls && (len(a.apdus) != 1 || !qaEqual(a.apdus[0], cmd)) {
		t.Errorf("%v: the card saw %d commands (the first of %d bytes), want exactly the command of %d bytes once", c, len(a.apdus), qaFirstLen(a.apdus), len(cmd))
	}
	if !wantCalls && (len(a.apdus) != 0 || a.outs != 0 || a.ins != 0 || a.delta != 0) {
		t.Errorf("%v: a refused command reached the card or the port or the clock: %d commands, %d writes, %d reads, %v", c, len(a.apdus), a.outs, a.ins, a.delta)
	}
	// The bulk calls.
	if wantCalls {
		if got := a.outLens; !slices.Equal(got, plan.outs) {
			t.Errorf("%v: messages written %v, the CCID rules say %v", c, qaCut(got), qaCut(plan.outs))
		}
		if want := c.conf.reads(plan.ins, 10+len(qaAtr())); a.ins != want {
			t.Errorf("%v: %d BulkIn calls, the packets of %d bytes need %d", c, a.ins, c.conf.mps, want)
		}
	}
	// One entry of the log per bulk call, in order, with the size of what moved and no failure unless the plan has one.
	if len(a.log) != a.outs+a.ins {
		t.Errorf("%v: %d log entries for %d bulk calls", c, len(a.log), a.outs+a.ins)
	}
	var outLens, inBytes []int
	for _, e := range a.log {
		if e.Dir == usbccidtest.DirOut {
			outLens = append(outLens, e.Length)
			if e.Type != 0x6F {
				t.Errorf("%v: a write is logged with type 0x%02X, want XfrBlock", c, e.Type)
			}
		} else if e.Length > 0 {
			inBytes = append(inBytes, e.Length)
		}
		if e.Failed {
			t.Errorf("%v: a call is logged as failed: %+v", c, e)
		}
	}
	if wantCalls && !slices.Equal(outLens, plan.outs) {
		t.Errorf("%v: the log lists writes of %v, want %v", c, qaCut(outLens), qaCut(plan.outs))
	}
	if wantCalls {
		total := 0
		for _, n := range inBytes {
			total += n
		}
		want := 0
		for _, m := range plan.ins {
			want += m
		}
		if total != want {
			t.Errorf("%v: the log counts %d bytes read, the messages are %d", c, total, want)
		}
	}
	// The clock: the card's wait, once, and the cost of every write. Nothing else.
	if wantCalls {
		// the card's wait, once; an overrun is refused after it as well (R27)
		want := time.Duration(len(plan.outs))*c.cost + c.wait
		if a.delta != want {
			t.Errorf("%v: the clock moved by %v, want %v (%d writes at %v, and a wait of %v)", c, a.delta, want, len(plan.outs), c.cost, c.wait)
		}
	}
	// The session after the cell.
	switch plan.kind {
	case kindRespShrt, kindRespLong:
		if !qaHas(a.againErr, ccid.ErrSessionLost) || a.againOut != 0 || a.againIn != 0 || a.againDt != 0 {
			t.Errorf("%v: after a lost session the next call: %v, %d writes, %d reads, %v: it must touch nothing", c, a.againErr, a.againOut, a.againIn, a.againDt)
		}
	default:
		if a.againErr != nil || !qaEqual(a.again, []byte{0x90, 0x00}) || a.againDt != c.cost || a.againOut != 1 {
			t.Errorf("%v: the next command: % X, %v, %d writes, %v: the stream is out of step", c, a.again, a.againErr, a.againOut, a.againDt)
		}
	}
}

func qaFirstLen(a [][]byte) int {
	if len(a) == 0 {
		return 0
	}
	return len(a[0])
}

// qaCut shortens a long list for a message.
func qaCut(a []int) string {
	if len(a) > 12 {
		return fmt.Sprintf("%v ... (%d messages)", a[:12], len(a))
	}
	return fmt.Sprint(a)
}

// qaSizes returns the sizes around the edges in list, in [0, top], with no repeat.
func qaSizes(top int, edges ...int) []int {
	var out []int
	for _, e := range edges {
		for d := -1; d <= 1; d++ {
			if v := e + d; v >= 0 && v <= top && !slices.Contains(out, v) {
				out = append(out, v)
			}
		}
	}
	slices.Sort(out)
	return out
}

func qaConfs() []qaConf {
	var out []qaConf
	mmls := []int{271, 272, 1000, 4096, 65536}
	if qaShort() {
		mmls = []int{271, 4096}
	}
	mpss := []int{8, 16, 32, 64, 512, 1024}
	if qaShort() {
		mpss = []int{8, 64, 1024}
	}
	for _, mps := range mpss {
		for _, short := range []bool{false, true} {
			for _, mml := range mmls {
				for _, noZLP := range []bool{false, true} {
					out = append(out, qaConf{mps: mps, short: short, mml: mml, noZLP: noZLP})
				}
			}
		}
	}
	return out
}

func TestQaMatrixCommandSizes(t *testing.T) {
	for _, c := range qaConfs() {
		room, lim := c.room(), c.limit()
		for _, n := range qaSizes(lim+1, 0, 4, 10, room, 2*room, 2*room+1, lim) {
			qaCell{conf: c, cmdLen: n, respLen: 2, budget: 30 * time.Second}.check(t)
		}
	}
}

func TestQaMatrixResponseSizes(t *testing.T) {
	for _, c := range qaConfs() {
		room := c.room()
		edges := []int{0, 2, 3, room, 2 * room, 3 * room, ccid.MaxResponseAPDU, 65536, ccid.MaxResponseAPDU + 1}
		for k := 1; k <= 3; k++ {
			edges = append(edges, k*c.mps-10, room+k*c.mps-10) // a message that is k whole packets, as the only one and as the end part
		}
		for _, n := range qaSizes(ccid.MaxResponseAPDU+2, edges...) {
			if qaShort() && n > 3*room+4 && (c.mps != 64 || c.mml != 271 || c.noZLP) {
				continue
			}
			qaCell{conf: c, cmdLen: 10, respLen: n, budget: 30 * time.Second}.check(t)
		}
	}
}

func TestQaMatrixCommandAndResponseTogether(t *testing.T) {
	for _, c := range qaConfs() {
		if (c.mps != 8 && c.mps != 64 && c.mps != 1024) || (c.mml != 271 && c.mml != 4096) {
			continue
		}
		room := c.room()
		for _, cmd := range []int{room + 1, 2*room + 3, c.limit()} {
			for _, resp := range []int{room + 1, 3*room + 5, ccid.MaxResponseAPDU} {
				qaCell{conf: c, cmdLen: cmd, respLen: resp, budget: 30 * time.Second}.check(t)
			}
		}
	}
}

func TestQaMatrixWaitsAndWriteCosts(t *testing.T) {
	const budget = 60 * time.Second
	waits := []time.Duration{0, 1, time.Second, 10*time.Second - 1, 10 * time.Second}
	costs := []time.Duration{0, 1, 3 * time.Millisecond, time.Second}
	for _, c := range qaConfs() {
		if (c.mps != 8 && c.mps != 64 && c.mps != 1024) || c.mml != 271 || c.noZLP {
			continue
		}
		room := c.room()
		for _, w := range waits {
			for _, cost := range costs {
				for _, sz := range [][2]int{{10, 2}, {2*room + 1, room + 7}} {
					qaCell{conf: c, cmdLen: sz[0], respLen: sz[1], wait: w, cost: cost, budget: budget}.check(t)
				}
			}
		}
	}
}

// A wait that passes the transfer timeout times the transfer out, and one that passes the budget times it out at the budget.
func TestQaMatrixTheEdgesOfTheTransferTimeoutAndTheBudget(t *testing.T) {
	for _, c := range []qaConf{{mps: 8, mml: 271}, {mps: 64, mml: 271}, {mps: 512, mml: 4096, noZLP: true}, {mps: 64, mml: 271, short: true}} {
		for _, sz := range [][2]int{{10, 2}, {10, 300}} {
			if c.short && sz[1] > c.room() {
				continue
			}
			// The transfer timeout is 10 s: a card that takes exactly that is heard, and one nanosecond more is a timeout of the transfer.
			for _, w := range []time.Duration{10*time.Second - 1, 10 * time.Second} {
				qaCell{conf: c, cmdLen: sz[0], respLen: sz[1], wait: w, budget: time.Minute}.check(t)
			}
			cell := qaCell{conf: c, cmdLen: sz[0], respLen: sz[1], wait: 10*time.Second + 1, budget: time.Minute}
			o := cell.run(t, qaStart)
			if !qaHas(o.err, ccid.ErrSessionLost, usbccid.ErrTimeout, syscall.ETIMEDOUT) || !qaHasNone(o.err, ccid.ErrBudgetExhausted) || o.delta != 10*time.Second {
				t.Errorf("%v: %v after %v, want a timeout of the transfer (not of the budget) after exactly 10 s", cell, o.err, o.delta)
			}
			if len(o.apdus) != 1 {
				t.Errorf("%v: the card saw %d commands", cell, len(o.apdus))
			}
			// The budget: a card that answers at the last instant is heard (an answer due at the deadline is inside the window), and
			// one nanosecond later the budget ends the session.
			for _, b := range []time.Duration{time.Second, 5 * time.Second} {
				qaCell{conf: c, cmdLen: sz[0], respLen: sz[1], wait: b - 1, budget: b}.check(t)
				// An answer due exactly at the deadline is delivered by the Port. The reader then has nothing left to ask a second read
				// with: a message that needs one (a header in two packets of 8, or a message longer than a packet) ends the session on the
				// budget, with no Port call, at exactly the budget. That is the reader's rule (an exhausted budget asks for no read), and
				// the clock shows it.
				if first := min(sz[1], c.room()) + 10; first <= c.mps && c.mps >= 10 {
					qaCell{conf: c, cmdLen: sz[0], respLen: sz[1], wait: b, budget: b}.check(t)
				} else {
					cell := qaCell{conf: c, cmdLen: sz[0], respLen: sz[1], wait: b, budget: b}
					o := cell.run(t, qaStart)
					if !qaHas(o.err, ccid.ErrSessionLost, ccid.ErrBudgetExhausted) || !qaHasNone(o.err, usbccid.ErrTimeout) || o.delta != b || len(o.apdus) != 1 {
						t.Errorf("%v: %v after %v, want the budget ended at exactly %v, by the reader and not by a timeout of the port", cell, o.err, o.delta, b)
					}
				}
				cell := qaCell{conf: c, cmdLen: sz[0], respLen: sz[1], wait: b + 1, budget: b}
				o := cell.run(t, qaStart)
				if !qaHas(o.err, ccid.ErrSessionLost, ccid.ErrBudgetExhausted, usbccid.ErrTimeout, syscall.ETIMEDOUT) || o.delta != b {
					t.Errorf("%v: %v after %v, want the budget ended exactly at %v", cell, o.err, o.delta, b)
				}
				if again := o; !qaHas(again.againErr, ccid.ErrSessionLost) || again.againOut != 0 {
					t.Errorf("%v: the session after the budget: %v, %d writes", cell, again.againErr, again.againOut)
				}
			}
		}
	}
	// The cost of a write eats the budget: one that ends exactly at the budget leaves nothing for the read, and the reader ends the
	// session itself before any read (no timeout is asked of the port). One nanosecond more, and the answer, due at once, is read.
	c := qaConf{mps: 64, mml: 271}
	cell := qaCell{conf: c, cmdLen: 10, respLen: 2, cost: time.Second, budget: time.Second}
	o := cell.run(t, qaStart)
	if !qaHas(o.err, ccid.ErrSessionLost, ccid.ErrBudgetExhausted) || !qaHasNone(o.err, usbccid.ErrTimeout) || o.delta != time.Second || o.ins != 0 {
		t.Errorf("%v: %v after %v with %d reads, want the budget gone with the write and no read", cell, o.err, o.delta, o.ins)
	}
	qaCell{conf: c, cmdLen: 10, respLen: 2, cost: time.Second, budget: time.Second + 1}.check(t)
}
