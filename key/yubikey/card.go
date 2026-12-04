package yubikey

import (
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/truvity/atoom/key/usbccid"
	"github.com/truvity/atoom/key/usbccid/ccid"
	"github.com/truvity/atoom/key/yubikey/internal/piv"
)

// VendorYubico is the USB vendor id of the cards this driver looks for.
const VendorYubico = 0x1050

// bus is where the driver finds the candidates of its card and opens one: the host's USB devices (hostBus), or a test's simulated ones.
type bus interface {
	// candidates lists the devices with a CCID interface, narrowed to a port path when one is given.
	candidates(portPath string) ([]usbccid.Candidate, error)
	// open opens one candidate: the device the candidate names, checked to be that device.
	open(c usbccid.Candidate) (usbccid.Port, error)
}

// hostBus is the machine's USB devices, read from sysfs and opened through usbfs (key/usbccid). Linux only.
type hostBus struct{}

func (hostBus) candidates(portPath string) ([]usbccid.Candidate, error) {
	return usbccid.DiscoverHost(usbccid.Filter{VendorID: VendorYubico, PortPath: portPath})
}

func (hostBus) open(c usbccid.Candidate) (usbccid.Port, error) {
	p, err := c.Open()
	if err != nil {
		return nil, err
	}
	return p, nil
}

// searchMu makes the search of a card one at a time within the process (record 0033, rule 7): two instances in one process never take
// each other's card while they look.
var searchMu sync.Mutex

// The errors of the search.
var (
	// errInterfaceBusy is a search that did not find the card among the candidates nobody holds, while another process (or another
	// instance) held at least one: the card may be that one. The driver does not retry.
	errInterfaceBusy = errors.New("yubikey: the card's interface is busy: another process holds a CCID interface, and the card was not among the free ones")
	// errNoCard is a search that found no card with the serial among the candidates.
	errNoCard = errors.New("yubikey: no card with the serial was found")
)

// session is one session with the card: from the claim of its interface and the power-on to the first error that loses it. Everything it
// holds is dropped with it.
type session struct {
	reader   *ccid.Reader
	card     *piv.Card
	serial   uint32
	firmware [3]byte
	verified bool // the driver verified the PIN in this session
}

// close ends the session: the reader is closed and the interface released. The card is not powered off and nothing is sent.
func (s *session) close() {
	if s != nil && s.reader != nil {
		_ = s.reader.Close()
	}
}

// find looks for the card with the serial (record 0033, rule 7). It tries each candidate that nobody holds: it claims the CCID interface,
// powers the card on, selects PIV and reads the serial, and keeps the card only when the serial is the one it was given. A card that is
// not its own gets those two commands and nothing else, and is released at once. A candidate whose interface another holder has is
// skipped; when the card is not found and one was skipped, the search is errInterfaceBusy, and nothing is retried.
func find(b bus, serial uint32, portPath string, budget time.Duration, o ccid.Options) (*session, error) {
	searchMu.Lock()
	defer searchMu.Unlock()
	cands, err := b.candidates(portPath)
	if err != nil {
		return nil, fmt.Errorf("yubikey: list the cards: %w", err)
	}
	busy := false
	var last error
	for _, cand := range cands {
		s, err := tryCandidate(b, cand, serial, budget, o)
		switch {
		case err == nil:
			return s, nil
		case errors.Is(err, usbccid.ErrBusy):
			busy = true
		case errors.Is(err, errNotThisCard):
		default:
			last = err
		}
	}
	if busy {
		return nil, errInterfaceBusy
	}
	if last != nil {
		return nil, fmt.Errorf("%w (a candidate failed: %w)", errNoCard, last)
	}
	return nil, errNoCard
}

var errNotThisCard = errors.New("yubikey: another card")

func tryCandidate(b bus, cand usbccid.Candidate, serial uint32, budget time.Duration, o ccid.Options) (*session, error) {
	port, err := b.open(cand)
	if err != nil {
		return nil, err
	}
	o.Candidate = &cand
	r, err := ccid.Open(port, o)
	if err != nil {
		if errors.Is(err, usbccid.ErrAlreadyClaimed) {
			_ = port.Close()
		}
		return nil, err
	}
	if _, err := r.PowerOn(budget); err != nil {
		_ = r.Close()
		return nil, err
	}
	card := piv.New(r)
	if err := card.Select(budget); err != nil {
		_ = r.Close()
		return nil, err
	}
	got, err := card.Serial(budget)
	if err != nil {
		_ = r.Close()
		return nil, err
	}
	if got != serial {
		_ = r.Close()
		return nil, errNotThisCard
	}
	fw, err := card.Version(budget)
	if err != nil {
		_ = r.Close()
		return nil, err
	}
	return &session{reader: r, card: card, serial: got, firmware: fw}, nil
}

// lost says whether an error ends the session: the reader lost it (a timeout, a protocol error, a budget spent in the middle) or the
// device is gone (unplugged, re-enumerated). The driver then drops the session, the PIN with it, and is locked again.
func lost(err error) bool {
	return errors.Is(err, ccid.ErrSessionLost) || errors.Is(err, usbccid.ErrGone) || errors.Is(err, usbccid.ErrClosed) ||
		errors.Is(err, ccid.ErrNotPowered) || errors.Is(err, ccid.ErrNoCard)
}
