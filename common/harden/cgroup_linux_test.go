//go:build linux

package harden

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// The tests of the cgroup-no-swap path run over a fake root: /proc/self/cgroup and /proc/self/mountinfo are files of the test's own, and
// the mountinfo names a cgroup2 mount at a directory of the test's own, whose files are memory.swap.max and memory.swap.current of the
// fake cgroups. The mount point has a space in its name, so every test also reads a mount point that mountinfo escapes (\040). The
// statfs check that the directory is on a cgroup2 file system is replaced by one that passes, except where a test asks for the real one.

// A real line of /proc/self/mountinfo for the cgroup2 mount, and other lines that are not it.
const (
	mountinfoRootLine  = "22 1 259:2 / / rw,relatime shared:1 - ext4 /dev/nvme0n1p2 rw\n"
	mountinfoProcLine  = "23 22 0:21 / /proc rw,nosuid,nodev,noexec,relatime shared:12 - proc proc rw\n"
	mountinfoV1Line    = "24 22 0:23 / /sys/fs/cgroup/memory rw,nosuid,nodev,noexec,relatime shared:9 - cgroup cgroup rw,memory\n"
	mountinfoCgroupFmt = "36 22 0:30 %s %s rw,nosuid,nodev,noexec,relatime shared:8 - cgroup2 cgroup2 rw,nsdelegate,memory_recursiveprot\n"
)

// noSwapCgroup is the files of a cgroup that cannot swap, as a pod's container under the kubelet's NoSwap has them.
var noSwapCgroup = map[string]string{"memory.swap.max": "0\n", "memory.swap.current": "0\n"}

// fakeCgroup writes /proc/self/cgroup with selfCgroup, a /proc/self/mountinfo with a cgroup2 mount of root mountRoot at a new directory,
// and the files under that directory (a key is a path under the mount point). It returns the mount point. The cgroup-no-swap path is
// then open to what the files say.
func (s *seams) fakeCgroup(t *testing.T, selfCgroup, mountRoot string, files map[string]string) string {
	t.Helper()
	mnt := filepath.Join(t.TempDir(), "sys fs cgroup")
	if err := os.MkdirAll(mnt, 0o700); err != nil {
		t.Fatal(err)
	}
	writeAtOnce(t, s.selfCgroup, selfCgroup)
	cgroupLine := fmt.Sprintf(mountinfoCgroupFmt, mountRoot, strings.ReplaceAll(mnt, " ", `\040`))
	writeAtOnce(t, s.mountinfo, mountinfoRootLine+mountinfoProcLine+mountinfoV1Line+cgroupLine)
	for name, content := range files {
		path := filepath.Join(mnt, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		writeAtOnce(t, path, content)
	}
	cgroup2FS = func(string) error { return nil }
	return mnt
}

func TestACgroupThatCannotSwapIsTheCgroupNoSwapPathWithItsWatcher(t *testing.T) {
	for _, errno := range []syscall.Errno{syscall.EPERM, syscall.ENOMEM} {
		// The host has swap (zram on the node), and the pod's cgroup is namespaced ("0::/") at memory.swap.max 0.
		s := newSeams(t, noSwapsFile+"/dev/zram0 partition 4096 0 100\n", swapMemory, errno)
		mnt := s.fakeCgroup(t, "0::/\n", "/", noSwapCgroup)
		path, what, err := keepOutOfSwap()
		if err != nil || path != MemoryCgroupNoSwap || s.watchers != 1 {
			t.Fatalf("%v: path %q, error %v, %d watchers; want %q, none and 1", errno, path, err, s.watchers, MemoryCgroupNoSwap)
		}
		if !strings.Contains(what, "memory.swap.max 0 at "+mnt) || !strings.Contains(what, errno.Error()) {
			t.Errorf("%v: the report line is %q", errno, what)
		}
		// The watcher re-checks the cgroup, not the host: its check passes now (the host still has swap) and fails once the cgroup may swap.
		if err := s.checks[0](); err != nil {
			t.Fatalf("%v: the watcher's check fails on a cgroup that cannot swap: %v", errno, err)
		}
		writeAtOnce(t, filepath.Join(mnt, "memory.swap.max"), "max\n")
		if err := s.checks[0](); err == nil || !strings.Contains(err.Error(), "memory.swap.max") {
			t.Errorf("%v: the watcher's check over memory.swap.max \"max\": %v", errno, err)
		}
	}
}

func TestTheExistingPathsComeFirst(t *testing.T) {
	// A host that passed before reports the path it had: mlockall first, then no swap on the host, then the cgroup.
	s := newSeams(t, noSwapsFile, noSwapMemory, nil)
	s.fakeCgroup(t, "0::/\n", "/", noSwapCgroup)
	if path, _, err := keepOutOfSwap(); err != nil || path != MemoryMlocked {
		t.Errorf("mlockall allowed: path %q, error %v; want %q", path, err, MemoryMlocked)
	}
	s = newSeams(t, noSwapsFile, noSwapMemory, syscall.EPERM)
	s.fakeCgroup(t, "0::/\n", "/", noSwapCgroup)
	if path, _, err := keepOutOfSwap(); err != nil || path != MemoryNoSwap || s.watchers != 1 {
		t.Errorf("no swap on the host: path %q, error %v, %d watchers; want %q", path, err, s.watchers, MemoryNoSwap)
	}
	// An mlockall error that is not EPERM or ENOMEM is a refusal, whatever the cgroup says.
	s = newSeams(t, swapsFile, swapMemory, syscall.EFAULT)
	s.fakeCgroup(t, "0::/\n", "/", noSwapCgroup)
	if path, _, err := keepOutOfSwap(); err == nil || path != "" || s.watchers != 0 {
		t.Errorf("EFAULT: path %q, error %v, %d watchers; want a refusal", path, err, s.watchers)
	}
}

func TestAnAncestorAtZeroIsEnough(t *testing.T) {
	for name, tc := range map[string]struct {
		self, root string
		files      map[string]string
		at         string // where the 0 is, under the mount point
	}{
		"the parent is at 0": {"0::/kubepods/pod1/ctr\n", "/", map[string]string{
			"kubepods/memory.swap.max":              "max\n",
			"kubepods/pod1/memory.swap.max":         "0\n",
			"kubepods/pod1/ctr/memory.swap.max":     "max\n",
			"kubepods/pod1/ctr/memory.swap.current": "0\n",
		}, "kubepods/pod1"},
		"the mount root is at 0, and an ancestor between has no file": {"0::/a/b/c\n", "/", map[string]string{
			"memory.swap.max":           "0\n",
			"a/memory.swap.max":         "max\n",
			"a/b/c/memory.swap.max":     "1048576\n",
			"a/b/c/memory.swap.current": "0\n",
		}, ""},
		"an ancestor that is garbage is passed over": {"0::/a/b\n", "/", map[string]string{
			"memory.swap.max":         "0\n",
			"a/memory.swap.max":       "garbage\n",
			"a/b/memory.swap.max":     "max\n",
			"a/b/memory.swap.current": "0\n",
		}, ""},
		"a mount whose root is a cgroup": {"0::/kubepods/pod1/ctr\n", "/kubepods/pod1", map[string]string{
			"memory.swap.max":         "0\n",
			"ctr/memory.swap.max":     "max\n",
			"ctr/memory.swap.current": "0\n",
		}, ""},
	} {
		s := newSeams(t, swapsFile, swapMemory, syscall.EPERM)
		mnt := s.fakeCgroup(t, tc.self, tc.root, tc.files)
		path, what, err := keepOutOfSwap()
		if err != nil || path != MemoryCgroupNoSwap {
			t.Errorf("%s: path %q, error %v; want %q", name, path, err, MemoryCgroupNoSwap)
			continue
		}
		if want := "memory.swap.max 0 at " + filepath.Join(mnt, tc.at) + ","; !strings.Contains(what, want) {
			t.Errorf("%s: the report line %q does not have %q", name, what, want)
		}
	}
}

func TestTheCgroupPathFailsClosedAndNamesTheCheck(t *testing.T) {
	podFiles := func(swapMax, current string) map[string]string {
		return map[string]string{"memory.swap.max": swapMax, "memory.swap.current": current}
	}
	for name, tc := range map[string]struct {
		self, root string
		files      map[string]string
		mountinfo  string // replaces the fake mountinfo when set
		want       string // what the error names
	}{
		"cgroup v1":                         {"12:memory:/docker/abc\n11:cpu,cpuacct:/docker/abc\n", "/", podFiles("0\n", "0\n"), "", "cgroup v1 line"},
		"hybrid (v1 and v2)":                {"12:memory:/x\n0::/\n", "/", podFiles("0\n", "0\n"), "", "cgroup v1 line"},
		"hybrid, v2 line first":             {"0::/\n1:name=systemd:/x\n", "/", podFiles("0\n", "0\n"), "", "cgroup v1 line"},
		"two 0:: lines":                     {"0::/\n0::/\n", "/", podFiles("0\n", "0\n"), "", "more than one 0:: line"},
		"an empty /proc/self/cgroup":        {"", "/", podFiles("0\n", "0\n"), "", "is empty"},
		"a garbage /proc/self/cgroup":       {"nonsense\n", "/", podFiles("0\n", "0\n"), "", "not <id>:<controllers>:<path>"},
		"a relative cgroup path":            {"0::pod\n", "/", podFiles("0\n", "0\n"), "", "not absolute and clean"},
		"a cgroup path that is not clean":   {"0::/a/../b\n", "/", podFiles("0\n", "0\n"), "", "not absolute and clean"},
		"no cgroup2 mount":                  {"0::/\n", "/", podFiles("0\n", "0\n"), mountinfoRootLine + mountinfoV1Line, "no cgroup2 mount"},
		"a garbage mountinfo":               {"0::/\n", "/", podFiles("0\n", "0\n"), "nonsense\n- cgroup2\n", "no cgroup2 mount"},
		"a mount that does not hold it":     {"0::/kubepods/pod1\n", "/other", podFiles("0\n", "0\n"), "", "holds the cgroup /kubepods/pod1"},
		"a mount root that is a sibling":    {"0::/kubepods/pod10\n", "/kubepods/pod1", podFiles("0\n", "0\n"), "", "holds the cgroup /kubepods/pod10"},
		"memory.swap.max is max":            {"0::/\n", "/", podFiles("max\n", "0\n"), "", `memory.swap.max of`},
		"memory.swap.max is not 0":          {"0::/\n", "/", podFiles("4096\n", "0\n"), "", "memory.swap.max of"},
		"memory.swap.current is not 0":      {"0::/\n", "/", podFiles("0\n", "4096\n"), "", "memory.swap.current of"},
		"memory.swap.current is max":        {"0::/\n", "/", podFiles("0\n", "max\n"), "", "memory.swap.current of"},
		"memory.swap.max is missing":        {"0::/\n", "/", map[string]string{"memory.swap.current": "0\n"}, "", "memory.swap.max: no such file"},
		"memory.swap.current is missing":    {"0::/\n", "/", map[string]string{"memory.swap.max": "0\n"}, "", "memory.swap.current: no such file"},
		"memory.swap.max is unreadable":     {"0::/\n", "/", map[string]string{"memory.swap.max/x": "0\n", "memory.swap.current": "0\n"}, "", "memory.swap.max: is a directory"},
		"memory.swap.current is unreadable": {"0::/\n", "/", map[string]string{"memory.swap.max": "0\n", "memory.swap.current/x": "0\n"}, "", "memory.swap.current: is a directory"},
		"memory.swap.max is empty":          {"0::/\n", "/", podFiles("", "0\n"), "", `memory.swap.max is not a number or "max"`},
		"memory.swap.max is garbage":        {"0::/\n", "/", podFiles("zero\n", "0\n"), "", `memory.swap.max is not a number or "max"`},
		"memory.swap.max has a space":       {"0::/\n", "/", podFiles(" 0\n", "0\n"), "", `memory.swap.max is not a number or "max"`},
		"memory.swap.max has two newlines":  {"0::/\n", "/", podFiles("0\n\n", "0\n"), "", `memory.swap.max is not a number or "max"`},
		"memory.swap.max is negative":       {"0::/\n", "/", podFiles("-0\n", "0\n"), "", `memory.swap.max is not a number or "max"`},
		"memory.swap.current is garbage":    {"0::/\n", "/", podFiles("0\n", "0 kB\n"), "", `memory.swap.current is not a number or "max"`},
		"an ancestor at 0, own current not": {"0::/pod\n", "/", map[string]string{"memory.swap.max": "0\n", "pod/memory.swap.max": "max\n", "pod/memory.swap.current": "1\n"}, "", "memory.swap.current of"},
		"own max garbage, an ancestor at 0": {"0::/pod\n", "/", map[string]string{"memory.swap.max": "0\n", "pod/memory.swap.max": "x\n", "pod/memory.swap.current": "0\n"}, "", "is not a number"},
	} {
		s := newSeams(t, swapsFile, swapMemory, syscall.EPERM)
		s.fakeCgroup(t, tc.self, tc.root, tc.files)
		if tc.mountinfo != "" {
			writeAtOnce(t, s.mountinfo, tc.mountinfo)
		}
		path, _, err := keepOutOfSwap()
		if err == nil || path != "" || s.watchers != 0 {
			t.Errorf("%s: path %q, error %v, %d watchers; want a refusal and no watcher", name, path, err, s.watchers)
			continue
		}
		msg := err.Error()
		if !strings.Contains(msg, "cgroup: ") || !strings.Contains(msg, tc.want) {
			t.Errorf("%s: the error %q does not name the check (%q)", name, msg, tc.want)
		}
		// The error still says what the host can give, and why the host's own swap closed the second path.
		if !strings.Contains(msg, "RLIMIT_MEMLOCK") || !strings.Contains(msg, "/proc/swaps lists a swap area") {
			t.Errorf("%s: the error is %q", name, msg)
		}
	}
}

func TestAMissingProcFileIsARefusal(t *testing.T) {
	for name, path := range map[string]func(*seams) string{
		"/proc/self/cgroup":    func(s *seams) string { return s.selfCgroup },
		"/proc/self/mountinfo": func(s *seams) string { return s.mountinfo },
	} {
		s := newSeams(t, swapsFile, swapMemory, syscall.EPERM)
		s.fakeCgroup(t, "0::/\n", "/", noSwapCgroup)
		if err := os.Remove(path(s)); err != nil {
			t.Fatal(err)
		}
		if _, _, err := keepOutOfSwap(); err == nil || s.watchers != 0 || !strings.Contains(err.Error(), "cgroup: open ") {
			t.Errorf("%s is missing: error %v, %d watchers; want a refusal that names the file", name, err, s.watchers)
		}
	}
}

func TestADirectoryThatIsNotOnACgroup2FileSystemIsARefusal(t *testing.T) {
	s := newSeams(t, swapsFile, swapMemory, syscall.EPERM)
	mnt := s.fakeCgroup(t, "0::/\n", "/", noSwapCgroup)
	cgroup2FS = checkCgroup2FS // the real statfs: the test's directory is not a cgroup2 file system
	_, _, err := keepOutOfSwap()
	if err == nil || s.watchers != 0 || !strings.Contains(err.Error(), mnt+" is not on a cgroup2 file system") {
		t.Fatalf("error %v, %d watchers; want a refusal that names the directory", err, s.watchers)
	}
	if err := checkCgroup2FS(filepath.Join(mnt, "absent")); err == nil || !strings.Contains(err.Error(), "statfs") {
		t.Fatalf("statfs of a directory that does not exist: %v", err)
	}
}

func TestTheCgroupOfThisHostIsFoundWhereItIsCgroupV2(t *testing.T) {
	// The parsers over the real files of the machine that runs the test, read only: where it is a cgroup v2 host, the cgroup's directory
	// is found under the cgroup2 mount and is on a cgroup2 file system. Whether the cgroup can swap is the machine's, and is not asserted.
	self, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		t.Skipf("SKIP: /proc/self/cgroup: %v", err)
	}
	rel, err := unifiedCgroupPath(self)
	if err != nil {
		t.Skipf("SKIP: not a cgroup v2 unified host: %v", err)
	}
	mountinfo, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		t.Fatal(err)
	}
	dir, top, err := cgroupDir(mountinfo, rel)
	if err != nil {
		t.Fatalf("cgroup %s: %v", rel, err)
	}
	if err := checkCgroup2FS(dir); err != nil {
		t.Fatalf("the directory %s (mount %s): %v", dir, top, err)
	}
	t.Logf("the cgroup %s is %s, under the cgroup2 mount %s", rel, dir, top)
}

func TestMountinfoEscapesAreUndone(t *testing.T) {
	for in, want := range map[string]string{
		`/sys/fs/cgroup`:       "/sys/fs/cgroup",
		`/a\040b`:              "/a b",
		`/a\011b\012c\134d`:    "/a\tb\nc\\d",
		`/trailing\04`:         `/trailing\04`,
		`/not\9octal`:          `/not\9octal`,
		`/too\777large`:        `/too\777large`,
		`\040`:                 " ",
		`/two\040\040spaces\\`: "/two  spaces\\\\",
	} {
		if got := unescapeMountinfo(in); got != want {
			t.Errorf("unescapeMountinfo(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestTheWatcherOfTheCgroupPathExitsWhenTheCgroupMaySwap(t *testing.T) {
	// The process is in /pod, at 0; the mount root and a sibling, /other, may swap.
	files := map[string]string{
		"memory.swap.max":           "max\n",
		"pod/memory.swap.max":       "0\n",
		"pod/memory.swap.current":   "0\n",
		"other/memory.swap.max":     "max\n",
		"other/memory.swap.current": "0\n",
	}
	for name, change := range map[string]func(t *testing.T, w *watcherSeams, pod string){
		"memory.swap.max is max": func(t *testing.T, _ *watcherSeams, pod string) {
			writeAtOnce(t, filepath.Join(pod, "memory.swap.max"), "max\n")
		},
		"memory.swap.max is not 0": func(t *testing.T, _ *watcherSeams, pod string) {
			writeAtOnce(t, filepath.Join(pod, "memory.swap.max"), "1048576\n")
		},
		"memory.swap.current is not 0": func(t *testing.T, _ *watcherSeams, pod string) {
			writeAtOnce(t, filepath.Join(pod, "memory.swap.current"), "4096\n")
		},
		"memory.swap.max is gone": func(_ *testing.T, _ *watcherSeams, pod string) {
			_ = os.Remove(filepath.Join(pod, "memory.swap.max"))
		},
		"memory.swap.current is garbage": func(t *testing.T, _ *watcherSeams, pod string) {
			writeAtOnce(t, filepath.Join(pod, "memory.swap.current"), "?\n")
		},
		"the process moved to a cgroup that may swap": func(t *testing.T, w *watcherSeams, _ string) {
			writeAtOnce(t, w.selfCgroup, "0::/other\n")
		},
		"the host turned to cgroup v1": func(t *testing.T, w *watcherSeams, _ string) {
			writeAtOnce(t, w.selfCgroup, "4:memory:/pod\n")
		},
		"mountinfo lost the cgroup2 mount": func(t *testing.T, w *watcherSeams, _ string) {
			writeAtOnce(t, w.mountinfo, mountinfoRootLine)
		},
	} {
		w := newWatcherSeams(t, func(error) {})
		w.write(t, swapsFile, swapMemory) // the host has swap all along: only the cgroup keeps the process out of it
		mnt := w.fakeCgroup(t, "0::/pod\n", "/", files)
		w.startWatchingWith(t, checkCgroupNoSwap)
		select {
		case code := <-w.exits:
			t.Fatalf("%s: the watcher exited (%d) while the cgroup could not swap", name, code)
		case <-time.After(60 * time.Millisecond):
		}
		change(t, w, filepath.Join(mnt, "pod"))
		w.wantExit(t, name)
		if !w.ranFirst.Load() {
			t.Errorf("%s: the process exited before the hook returned", name)
		}
		if reason := <-w.reasons; reason == nil || !strings.Contains(reason.Error(), "cgroup: ") {
			t.Errorf("%s: the hook was given %v", name, reason)
		}
	}
}
