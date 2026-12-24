//go:build linux || darwin

package file

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A watcher reads and hashes a file only when it may have changed: once its times are old enough to tell, an unchanged file is not read
// again, and every way of changing it is still seen.
func TestAWatchersLookReadsOnlyAFileThatMayHaveChanged(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "boundary"+Extension)
	write := func(p, data string) {
		t.Helper()
		if err := os.WriteFile(p, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	d, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	// later is a clock at which every file of the test is settled.
	later := time.Now().Add(time.Hour)
	var last sighting
	look := func(now time.Time, wantRead bool, wantData string) {
		t.Helper()
		s, wasRead, err := d.look("boundary", last, now)
		if err != nil {
			t.Fatal(err)
		}
		want := ""
		if wantData != "" {
			want = label([]byte(wantData))
		}
		if wasRead != wantRead || s.label != want || s.there != (wantData != "") {
			t.Fatalf("look: read %v, label %q; want read %v, label %q", wasRead, s.label, wantRead, want)
		}
		last = s
	}
	// tick lets the filesystem's coarse clock move, so that the next write has other times.
	tick := func() { time.Sleep(50 * time.Millisecond) }

	write(path, "one")
	look(time.Now(), true, "one")
	look(time.Now(), true, "one") // written just now: its times cannot be trusted yet
	look(later, true, "one")
	look(later, false, "one")
	look(later, false, "one")

	// Rewritten in place: the same inode, the same size, and the modification time put back. The change time still moves.
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	tick()
	write(path, "two")
	if err := os.Chtimes(path, before.ModTime(), before.ModTime()); err != nil {
		t.Fatal(err)
	}
	look(later, true, "two")
	look(later, false, "two")

	// Replaced by a rename, as an editor or a config-map swap does.
	tick()
	other := filepath.Join(dir, "next")
	write(other, "six")
	if err := os.Rename(other, path); err != nil {
		t.Fatal(err)
	}
	look(later, true, "six")

	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	look(later, false, "")
	write(path, "six")
	look(later, true, "six")

	// A file that looks unchanged is read again all the same: a write through a memory mapping need not move its times.
	look(later.Add(rereadAfter-time.Millisecond), false, "six")
	look(later.Add(rereadAfter), true, "six")
	look(later.Add(rereadAfter), false, "six")
	look(later, true, "six") // a clock that stepped back does not stop the reading
}
