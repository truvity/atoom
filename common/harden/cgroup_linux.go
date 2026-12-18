//go:build linux

package harden

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

// cgroup2SuperMagic is CGROUP2_SUPER_MAGIC of linux/magic.h, the f_type that statfs gives for a file of a cgroup2 file system.
const cgroup2SuperMagic = 0x63677270

// cgroupNoSwap returns nil only when the memory of this process cannot be swapped by its cgroup: the process is in a cgroup v2 unified
// hierarchy and in nothing else (/proc/self/cgroup has the one line "0::<path>"), its cgroup's directory is found under a cgroup2 mount of
// /proc/self/mountinfo, memory.swap.max of that cgroup or of an ancestor up to the root of the mount is 0, and memory.swap.current of the
// cgroup itself is 0. Anything else, a file that cannot be read or parsed included, is an error that names the check. It returns a line for
// the report: where the 0 was found.
func cgroupNoSwap() (string, error) {
	self, err := os.ReadFile(selfCgroupPath)
	if err != nil {
		return "", fmt.Errorf("cgroup: %w", err)
	}
	rel, err := unifiedCgroupPath(self)
	if err != nil {
		return "", err
	}
	mountinfo, err := os.ReadFile(mountinfoPath)
	if err != nil {
		return "", fmt.Errorf("cgroup: %w", err)
	}
	dir, top, err := cgroupDir(mountinfo, rel)
	if err != nil {
		return "", err
	}
	if err := cgroup2FS(dir); err != nil {
		return "", err
	}
	return cgroupSwapIn(dir, top)
}

// checkCgroupNoSwap is cgroupNoSwap for the watcher, which needs only the verdict.
func checkCgroupNoSwap() error {
	_, err := cgroupNoSwap()
	return err
}

// unifiedCgroupPath is the path of the process's cgroup in the cgroup v2 hierarchy, from the contents of /proc/self/cgroup. The file must
// hold exactly one line, "0::<path>", with an absolute and clean path: a line of a cgroup v1 hierarchy ("<id>:<controllers>:<path>")
// is a v1 or hybrid host, and a refusal, as the memory controller may then be on v1, where memory.swap.max does not exist. Under a cgroup
// namespace (a container) the path is "/", the root of the namespace.
func unifiedCgroupPath(content []byte) (string, error) {
	s := strings.TrimSuffix(string(content), "\n")
	if s == "" {
		return "", errors.New("cgroup: /proc/self/cgroup is empty")
	}
	var path string
	for _, l := range strings.Split(s, "\n") {
		f := strings.SplitN(l, ":", 3)
		if len(f) != 3 {
			return "", fmt.Errorf("cgroup: /proc/self/cgroup has a line that is not <id>:<controllers>:<path> (%q)", l)
		}
		if f[0] != "0" || f[1] != "" {
			return "", fmt.Errorf("cgroup: /proc/self/cgroup has a cgroup v1 line (%q): only a cgroup v2 unified hierarchy is accepted", l)
		}
		if path != "" {
			return "", errors.New("cgroup: /proc/self/cgroup has more than one 0:: line")
		}
		if !strings.HasPrefix(f[2], "/") || filepath.Clean(f[2]) != f[2] {
			return "", fmt.Errorf("cgroup: /proc/self/cgroup has a cgroup v2 path that is not absolute and clean (%q)", f[2])
		}
		path = f[2]
	}
	return path, nil
}

// cgroupDir finds, in the contents of /proc/self/mountinfo, a cgroup2 mount whose root holds the cgroup rel, and returns the directory of
// the cgroup under its mount point and the mount point itself. The mount point is read from the file, not assumed to be /sys/fs/cgroup. A
// mount's root is "/" when it was mounted in the process's cgroup namespace (a container); it is the path of a cgroup when an ancestor's
// hierarchy was bind-mounted, and then rel must be that path or under it. No cgroup2 mount, or none that holds rel, is a refusal.
func cgroupDir(mountinfo []byte, rel string) (dir, top string, err error) {
	seen := false
	for _, l := range strings.Split(string(mountinfo), "\n") {
		f := strings.Fields(l)
		// <id> <parent> <major:minor> <root> <mount point> <options> [optional fields] - <type> <source> <super options>
		sep := -1
		for i := 6; i < len(f); i++ {
			if f[i] == "-" {
				sep = i
				break
			}
		}
		if sep < 0 || sep+1 >= len(f) || f[sep+1] != "cgroup2" {
			continue
		}
		seen = true
		root, mnt := unescapeMountinfo(f[3]), unescapeMountinfo(f[4])
		var sub string
		switch {
		case root == "/":
			sub = rel
		case rel == root:
			sub = "/"
		case strings.HasPrefix(rel, root+"/"):
			sub = rel[len(root):]
		default:
			continue
		}
		top = filepath.Clean(mnt)
		return filepath.Join(top, sub), top, nil
	}
	if !seen {
		return "", "", errors.New("cgroup: /proc/self/mountinfo has no cgroup2 mount")
	}
	return "", "", fmt.Errorf("cgroup: no cgroup2 mount in /proc/self/mountinfo holds the cgroup %s", rel)
}

// unescapeMountinfo undoes the octal escapes of a field of /proc/self/mountinfo (a space is \040, a backslash \134).
func unescapeMountinfo(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) {
			if n, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(n))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// checkCgroup2FS refuses a directory that is not on a cgroup2 file system, so that a file system mounted over the cgroup mount cannot
// answer for it.
func checkCgroup2FS(dir string) error {
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return fmt.Errorf("cgroup: statfs %s: %w", dir, err)
	}
	if st.Type != cgroup2SuperMagic {
		return fmt.Errorf("cgroup: %s is not on a cgroup2 file system (f_type %#x)", dir, st.Type)
	}
	return nil
}

// cgroupSwapIn is the judgement over the files of the cgroup's directory dir, whose ancestors up to top are the cgroups above it in the
// mount. memory.swap.max of dir must be readable and parse; when it is not 0, an ancestor's memory.swap.max of 0 is enough, since the swap
// charge of a page is made against every ancestor and fails at the first that is at its limit. An ancestor whose file cannot be read (the
// root of a hierarchy has none) proves nothing and is passed over. memory.swap.current of dir itself must be 0: a page that is already in
// swap is not brought back by a later limit.
func cgroupSwapIn(dir, top string) (string, error) {
	own, err := readSwapValue(dir, "memory.swap.max")
	if err != nil {
		return "", err
	}
	at := ""
	if own == 0 {
		at = dir
	} else {
		for d := dir; d != top && len(d) > len(top); {
			d = filepath.Dir(d)
			if v, err := readSwapValue(d, "memory.swap.max"); err == nil && v == 0 {
				at = d
				break
			}
		}
	}
	if at == "" {
		return "", fmt.Errorf("cgroup: memory.swap.max of %s is %s and no ancestor up to %s has 0", dir, swapValueString(own), top)
	}
	cur, err := readSwapValue(dir, "memory.swap.current")
	if err != nil {
		return "", err
	}
	if cur != 0 {
		return "", fmt.Errorf("cgroup: memory.swap.current of %s is %s: some of the cgroup's memory is in swap", dir, swapValueString(cur))
	}
	return fmt.Sprintf("memory.swap.max 0 at %s, memory.swap.current 0 at %s", at, dir), nil
}

// swapMax stands for "max", the value of a memory.swap.max that sets no limit.
const swapMax = ^uint64(0)

// readSwapValue reads one value of a cgroup's file: a decimal number of octets, or "max", and one final newline at most. Anything else, and a
// file that cannot be read, is an error that names the file.
func readSwapValue(dir, name string) (uint64, error) {
	path := filepath.Join(dir, name)
	b, err := os.ReadFile(path) //nolint:gosec // a file of the process's own cgroup, under the cgroup2 mount that mountinfo names
	if err != nil {
		return 0, fmt.Errorf("cgroup: %w", err)
	}
	s := strings.TrimSuffix(string(b), "\n")
	if s == "max" {
		return swapMax, nil
	}
	n, err := strconv.ParseUint(s, 10, 64)
	if err != nil || n == swapMax {
		return 0, fmt.Errorf("cgroup: %s is not a number or \"max\" (%q)", path, s)
	}
	return n, nil
}

func swapValueString(v uint64) string {
	if v == swapMax {
		return `"max"`
	}
	return strconv.FormatUint(v, 10)
}
