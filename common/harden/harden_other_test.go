//go:build !linux

package harden

import (
	"errors"
	"testing"
)

func TestOnAPlatformThatIsNotLinuxNothingIsHardenedAndTheErrorSaysSo(t *testing.T) {
	if r, err := Process(); !errors.Is(err, ErrUnsupported) || len(r.Steps) != 0 {
		t.Fatalf("Process = %v, %v, want ErrUnsupported and no steps", r, err)
	}
	if l, err := NewLocked(16); !errors.Is(err, ErrUnsupported) || l != nil {
		t.Fatalf("NewLocked = %v, %v, want ErrUnsupported", l, err)
	}
	var l *Locked
	l.Wipe()
	l.Release()
	if l.Bytes() != nil {
		t.Fatal("Bytes of no mapping is not nil")
	}
}
