package file

import (
	"io/fs"
	"syscall"
	"time"
)

// stamp is what tells a file apart from its earlier self without reading it: the device and inode, the size, and the modification and
// change times. The change time is the kernel's: a write that restores the modification time still moves it.
type stamp struct {
	dev, ino     uint64
	size         int64
	mtime, ctime syscall.Timespec
}

// stampOf is the stamp of a file and the time of its last change.
func stampOf(fi fs.FileInfo) (stamp, time.Time, bool) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return stamp{}, time.Time{}, false
	}
	return stamp{
		dev: uint64(st.Dev), ino: st.Ino, size: st.Size, mtime: st.Mtim, ctime: st.Ctim, //nolint:unconvert // Dev is not 64 bits everywhere
	}, time.Unix(st.Ctim.Unix()), true
}
