//go:build linux

package harden

import (
	"errors"
	"fmt"
	"sync"
	"syscall"
)

// Locked is a page-aligned anonymous mapping that is locked into RAM (mlock: it is never swapped) and kept out of core dumps
// (MADV_DONTDUMP). It is the resting place of a small secret that lives long, such as the PIN of a card, outside the Go heap, where a
// copy cannot be wiped. A Locked is safe for use by several goroutines; the slice that Bytes returns is not synchronised.
type Locked struct {
	mu   sync.Mutex
	m    []byte // the whole mapping, a multiple of the page size
	size int    // what the caller asked for
}

// NewLocked maps at least size octets, rounded up to whole pages, and locks them. The octets are zero. It fails, and holds no
// mapping, when the memory cannot be mapped, locked or kept out of dumps; the message names which. A failed mlock is usually
// RLIMIT_MEMLOCK. A Locked fits the default limit (8 MiB) for a few pages, so it needs no privilege; Process falls back to the no-swap
// path when the lock of the whole process is refused, and a Locked never does.
func NewLocked(size int) (*Locked, error) {
	if size <= 0 {
		return nil, errors.New("harden: a locked mapping needs a size above 0")
	}
	page := syscall.Getpagesize()
	if size > (1<<31-1)-page {
		return nil, errors.New("harden: the size of a locked mapping is too large")
	}
	m, err := syscall.Mmap(-1, 0, (size+page-1)/page*page, syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_ANON|syscall.MAP_PRIVATE)
	if err != nil {
		return nil, fmt.Errorf("harden: mmap: %w", err)
	}
	if err := syscall.Mlock(m); err != nil {
		_ = syscall.Munmap(m)
		return nil, fmt.Errorf("harden: mlock: %w", err)
	}
	if err := syscall.Madvise(m, madvDontDump); err != nil {
		_ = syscall.Munlock(m)
		_ = syscall.Munmap(m)
		return nil, fmt.Errorf("harden: madvise(MADV_DONTDUMP): %w", err)
	}
	return &Locked{m: m, size: size}, nil
}

// Bytes returns the octets of the mapping, as many as NewLocked was asked for. It returns nil after Release. The slice is valid until
// Release, and a use of it after Release is a fault of the program.
func (l *Locked) Bytes() []byte {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.m == nil {
		return nil
	}
	return l.m[:l.size:l.size]
}

// Wipe overwrites the whole mapping with zero. The mapping stays locked, for the next secret.
func (l *Locked) Wipe() {
	l.mu.Lock()
	defer l.mu.Unlock()
	clear(l.m)
}

// Release wipes the mapping, unlocks it and gives it back. A second Release does nothing.
func (l *Locked) Release() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.m == nil {
		return
	}
	clear(l.m)
	_ = syscall.Munlock(l.m)
	_ = syscall.Munmap(l.m)
	l.m = nil
}
