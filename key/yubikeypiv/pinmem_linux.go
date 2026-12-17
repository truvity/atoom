//go:build linux

package yubikeypiv

import (
	"bytes"
	"errors"
	"fmt"
	"sync"
	"syscall"

	"github.com/truvity/atoom/common/harden"
)

// pinMemory holds the PIN in one page of anonymous memory that is locked into RAM (mlock: it is never swapped) and
// kept out of core dumps (MADV_DONTDUMP): a harden.Locked, the shared page code of record 0049. The PIN is written nowhere else by
// the driver.
//
// The PIN has to reach piv-go as a Go string at the moment the card asks for it, and that copy is on the Go heap,
// which cannot be wiped. The page is the resting place; the copy lives for one call. The host locks the Go heap with harden.Process.
type pinMemory struct {
	mu   sync.Mutex
	page *harden.Locked
	n    int
}

var errMemory = errors.New("driver: the PIN cannot be held in locked memory")

// set copies the PIN into the locked page. It fails, and holds nothing, when the memory cannot be locked.
func (m *pinMemory) set(pin []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(pin) == 0 || len(pin) > 64 {
		return errMemory
	}
	if m.page == nil {
		page, err := harden.NewLocked(syscall.Getpagesize())
		if err != nil {
			return fmt.Errorf("%w: %w", errMemory, err)
		}
		m.page = page
	}
	b := m.page.Bytes()
	clear(b)
	m.n = copy(b, pin)
	return nil
}

// held reports whether a PIN is held.
func (m *pinMemory) held() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.n > 0
}

// get returns a copy of the PIN for one call to the card, or false when none is held. The caller wipes the copy.
func (m *pinMemory) get() ([]byte, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.n == 0 {
		return nil, false
	}
	return bytes.Clone(m.page.Bytes()[:m.n]), true
}

// wipe overwrites the PIN. The page stays locked for the next unlock.
func (m *pinMemory) wipe() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.page != nil {
		m.page.Wipe()
	}
	m.n = 0
}

// release wipes the PIN and gives the page back.
func (m *pinMemory) release() {
	m.wipe()
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.page != nil {
		m.page.Release()
		m.page = nil
	}
}
