//go:build !linux && !darwin

package file

import (
	"io/fs"
	"time"
)

// stamp is empty where the driver does not know the file's change time: every look of a watcher reads the file.
type stamp struct{}

func stampOf(fs.FileInfo) (stamp, time.Time, bool) { return stamp{}, time.Time{}, false }
