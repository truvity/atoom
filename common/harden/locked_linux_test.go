//go:build linux

package harden

import (
	"bytes"
	"math"
	"os"
	"strconv"
	"strings"
	"testing"
	"unsafe"
)

// newLockedOrSkip makes a mapping, or skips when this environment forbids locking memory (a container with a tiny RLIMIT_MEMLOCK).
// A skip is not a pass: it prints why.
func newLockedOrSkip(t *testing.T, size int) *Locked {
	t.Helper()
	l, err := NewLocked(size)
	if err != nil {
		if strings.Contains(err.Error(), "mlock") {
			t.Skipf("SKIP: mlock is not allowed here: %v", err)
		}
		t.Fatal(err)
	}
	return l
}

// mappingFlags finds the mapping of /proc/self/smaps that holds addr and returns its VmFlags line. found is false when no mapping
// holds it. ok is false when the kernel's answer cannot be read, or is an emulated kernel's (QEMU user mode has no VmFlags).
func mappingFlags(t *testing.T, addr uintptr) (flags string, found, ok bool) {
	t.Helper()
	b, err := os.ReadFile("/proc/self/smaps")
	if err != nil {
		return "", false, false
	}
	in := false
	for _, line := range strings.Split(string(b), "\n") {
		if f := strings.Fields(line); len(f) >= 2 && strings.Contains(f[0], "-") && len(f[1]) == 4 {
			lo, hi, cut := strings.Cut(f[0], "-")
			start, e1 := strconv.ParseUint(lo, 16, 64)
			end, e2 := strconv.ParseUint(hi, 16, 64)
			in = cut && e1 == nil && e2 == nil && uint64(addr) >= start && uint64(addr) < end
			continue
		}
		if in && strings.HasPrefix(line, "VmFlags:") {
			return line, true, strings.Contains(line, " me")
		}
	}
	return "", false, bytes.Contains(b, []byte("VmFlags:"))
}

func TestALockedMappingHoldsWhatIsWrittenAndWipesToZero(t *testing.T) {
	l := newLockedOrSkip(t, 100)
	defer l.Release()
	b := l.Bytes()
	if len(b) != 100 || cap(b) != 100 {
		t.Fatalf("len %d, cap %d, want 100 and 100", len(b), cap(b))
	}
	if !bytes.Equal(b, make([]byte, 100)) {
		t.Fatal("a new mapping is not zero")
	}
	copy(b, "a secret that is sixteen octets or more")
	if got := l.Bytes(); !bytes.HasPrefix(got, []byte("a secret")) {
		t.Fatalf("Bytes after a write = %q", got)
	}
	l.Wipe()
	if !bytes.Equal(b, make([]byte, 100)) {
		t.Fatal("the mapping still holds bytes after Wipe")
	}
	if l.Bytes() == nil {
		t.Fatal("Wipe released the mapping")
	}
}

func TestALockedMappingIsRoundedUpToWholePagesAndWipedWhole(t *testing.T) {
	l := newLockedOrSkip(t, 1)
	defer l.Release()
	if len(l.m) == 0 || len(l.m)%os.Getpagesize() != 0 {
		t.Fatalf("the mapping is %d octets, not whole pages", len(l.m))
	}
	// Octets beyond the size the caller asked for are in the mapping too, and Wipe clears them.
	l.m[len(l.m)-1] = 0xff
	l.Wipe()
	if !bytes.Equal(l.m, make([]byte, len(l.m))) {
		t.Fatal("Wipe left bytes in the tail of the mapping")
	}
}

func TestALockedMappingIsReallyLockedAndOutOfCoreDumps(t *testing.T) {
	l := newLockedOrSkip(t, 64)
	defer l.Release()
	// The kernel says so: the mapping is Locked (lo) and marked out of dumps (dd) in smaps.
	flags, found, ok := mappingFlags(t, uintptr(unsafe.Pointer(&l.Bytes()[0]))) //nolint:gosec // the address of the mapping, to find it in smaps
	if !ok || !found {
		t.Skip("SKIP: /proc/self/smaps has no flags for the mapping (an emulated kernel, as under QEMU, or no /proc)")
	}
	if !strings.Contains(flags, " lo") || !strings.Contains(flags, " dd") {
		t.Fatalf("the mapping has %q, want lo and dd", flags)
	}
}

func TestReleaseWipesUnmapsAndMayBeRepeated(t *testing.T) {
	l := newLockedOrSkip(t, 64)
	b := l.Bytes()
	addr := uintptr(unsafe.Pointer(&b[0])) //nolint:gosec // the address of the mapping, to look for it in smaps after Release
	if _, found, ok := mappingFlags(t, addr); !ok || !found {
		l.Release()
		t.Skip("SKIP: /proc/self/smaps has no flags for the mapping (an emulated kernel, as under QEMU, or no /proc)")
	}
	l.Release()
	if l.Bytes() != nil {
		t.Fatal("Bytes after Release is not nil")
	}
	if _, found, _ := mappingFlags(t, addr); found {
		t.Fatal("the mapping is still in /proc/self/smaps after Release")
	}
	l.Release() // a second Release does nothing
	l.Wipe()    // and neither does a Wipe
}

func TestALockedMappingNeedsASize(t *testing.T) {
	for _, size := range []int{0, -1, math.MaxInt} {
		if l, err := NewLocked(size); err == nil {
			l.Release()
			t.Errorf("NewLocked(%d) succeeded", size)
		}
	}
}
