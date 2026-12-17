//go:build !linux

package harden

import "fmt"

// Process on a platform that is not Linux returns an error that wraps ErrUnsupported: the steps are Linux system calls. A development
// host decides for itself whether to run unhardened; a production host is Linux and treats any error as fatal.
func Process() (Report, error) {
	return Report{}, fmt.Errorf("%w (Process)", ErrUnsupported)
}

// Locked is the locked mapping of a platform that is not Linux: NewLocked never makes one.
type Locked struct{}

// NewLocked on a platform that is not Linux returns an error that wraps ErrUnsupported.
func NewLocked(_ int) (*Locked, error) {
	return nil, fmt.Errorf("%w (NewLocked)", ErrUnsupported)
}

// Bytes returns nil: there is no mapping.
func (*Locked) Bytes() []byte { return nil }

// Wipe does nothing.
func (*Locked) Wipe() {}

// Release does nothing.
func (*Locked) Release() {}
