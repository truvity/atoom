package units

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"
)

// root is the root of the repository, from the directory of this package.
const root = "../.."

// hardenImport is the import path of the hardening package: a Go main that imports it hardens its process.
const hardenImport = `"github.com/truvity/atoom/common/harden"`

// unitPatterns find the example units, at the depths where a driver, a block or a port keeps its docs.
var unitPatterns = []string{"*/docs/examples/*.service", "*/*/docs/examples/*.service", "*/*/*/docs/examples/*.service"}

// mains maps the executable of each row of tools/release/drivers.tsv (atoom-<id>) to the directory of its Go main package; a Rust row
// maps to "" (no Rust main hardens today: the hardening package is Go).
func mains(root string) (map[string]string, error) {
	f, err := os.Open(filepath.Join(root, "tools/release/drivers.tsv")) //nolint:gosec // a file of the repository
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	out := map[string]string{}
	s := bufio.NewScanner(f)
	for s.Scan() {
		line := s.Text()
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		cols := strings.Split(line, "\t")
		if len(cols) < 4 {
			return nil, fmt.Errorf("drivers.tsv: a row with fewer than 4 columns: %q", line)
		}
		dir := ""
		if cols[1] == "go" {
			dir = filepath.Join(cols[2], cols[3])
		}
		out["atoom-"+cols[0]] = dir
	}
	return out, s.Err()
}

// hardens says whether the Go main package in dir (relative to root) imports the hardening package in a file that is not a test.
func hardens(root, dir string) (bool, error) {
	files, err := filepath.Glob(filepath.Join(root, dir, "*.go"))
	if err != nil {
		return false, err
	}
	if len(files) == 0 {
		return false, fmt.Errorf("%s has no Go file", dir)
	}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, err := os.ReadFile(f) //nolint:gosec // a file of the repository
		if err != nil {
			return false, err
		}
		if strings.Contains(string(b), hardenImport) {
			return true, nil
		}
	}
	return false, nil
}

// directive returns the values of the directive name (name=value) on the lines of a unit that are not comments.
func directive(unit, name string) []string {
	var out []string
	for _, l := range strings.Split(unit, "\n") {
		l = strings.TrimSpace(l)
		if v, ok := strings.CutPrefix(l, name+"="); ok {
			out = append(out, strings.TrimSpace(v))
		}
	}
	return out
}

// executable is the base name of the program of an ExecStart value, without systemd's prefixes (-, @, +, !, :).
func executable(v string) string {
	f := strings.Fields(strings.TrimLeft(v, "-@+!:"))
	if len(f) == 0 {
		return ""
	}
	return filepath.Base(f[0])
}

// check returns one problem for each example unit under root that runs a main which hardens and does not set LimitMEMLOCK=infinity, and for each unit
// whose atoom executable is not a row of the release table. It returns the units it read, and those of them it found to run a main that
// hardens, by their path under root, so that a test can tell a pass from a check that looked at nothing.
func check(root string) (units, hardenedUnits, problems []string, err error) {
	table, err := mains(root)
	if err != nil {
		return nil, nil, nil, err
	}
	for _, p := range unitPatterns {
		m, err := filepath.Glob(filepath.Join(root, p))
		if err != nil {
			return nil, nil, nil, err
		}
		units = append(units, m...)
	}
	sort.Strings(units)
	for _, u := range units {
		b, err := os.ReadFile(u) //nolint:gosec // a file of the repository
		if err != nil {
			return nil, nil, nil, err
		}
		name, _ := filepath.Rel(root, u)
		hardened := false
		for _, v := range directive(string(b), "ExecStart") {
			exe := executable(v)
			if !strings.HasPrefix(exe, "atoom-") {
				continue
			}
			dir, ok := table[exe]
			if !ok {
				problems = append(problems, fmt.Sprintf("%s runs %s, which is not a row of tools/release/drivers.tsv", name, exe))
				continue
			}
			if dir == "" {
				continue
			}
			h, err := hardens(root, dir)
			if err != nil {
				return nil, nil, nil, err
			}
			hardened = hardened || h
		}
		if !hardened {
			continue
		}
		hardenedUnits = append(hardenedUnits, name)
		// The last value is the one systemd applies. Only infinity will do: mlockall(MCL_CURRENT) counts the whole address space of the
		// process against the limit, and a Go process reserves far more than any finite limit a unit would name (0 or 64M fails).
		limit := directive(string(b), "LimitMEMLOCK")
		if len(limit) == 0 || limit[len(limit)-1] != "infinity" {
			problems = append(problems, fmt.Sprintf("%s runs a main that hardens its process (common/harden) and does not set LimitMEMLOCK=infinity: "+
				"mlockall fails for a Go process under any finite limit, and the paths without the lock need /proc/swaps, /proc/meminfo and the "+
				"cgroup's files", name))
		}
	}
	return units, hardenedUnits, problems, nil
}

// cardUnit is the example unit of the card driver, whose main hardens: the real-tree test fails unless the check classed it as hardened.
const cardUnit = "key/yubikeypiv/docs/examples/atoom-key-yubikeypiv.service"

// Every example unit of the repository that runs a hardened main sets LimitMEMLOCK=infinity.
func TestTheExampleUnitsOfHardenedMainsSetLimitMEMLOCK(t *testing.T) {
	units, hardenedUnits, problems, err := check(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(units) == 0 {
		t.Fatal("no example unit found: the patterns no longer match the tree")
	}
	if !slices.Contains(hardenedUnits, cardUnit) {
		t.Fatalf("the check did not class %s as a unit of a hardened main (it found %v): it would pass without looking", cardUnit, hardenedUnits)
	}
	for _, p := range problems {
		t.Error(p)
	}
}

// The check itself: a unit of a hardened main without the limit is a problem, with it none, and a unit of a main that does not harden
// needs none.
func TestTheCheckFindsAMissingLimit(t *testing.T) {
	dir := t.TempDir()
	write := func(path, content string) {
		t.Helper()
		p := filepath.Join(dir, path)
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("tools/release/drivers.tsv", "# a comment\nkey-hard\tgo\tkey/hard\t./cmd/hard\nkey-soft\tgo\tkey/soft\t./cmd/soft\nstore-rs\trust\tstore/rs\tatoom-store-rs:store-rs\n")
	write("key/hard/cmd/hard/main.go", "package main\n\nimport "+hardenImport+"\n")
	write("key/soft/cmd/soft/main.go", "package main\n")
	write("key/soft/cmd/soft/main_test.go", "package main\n\nimport "+hardenImport+"\n")
	for name, c := range map[string]struct {
		unit string
		bad  bool
	}{
		"hardened without the limit":      {"[Service]\nExecStart=/usr/bin/atoom-key-hard serve\n#LimitMEMLOCK=infinity\n", true},
		"hardened with an empty limit":    {"[Service]\nExecStart=-/usr/bin/atoom-key-hard serve\nLimitMEMLOCK=\n", true},
		"hardened with the limit":         {"[Service]\nExecStart=/usr/bin/atoom-key-hard serve\nLimitMEMLOCK=infinity\n", false},
		"hardened with a finite limit":    {"[Service]\nExecStart=/usr/bin/atoom-key-hard serve\nLimitMEMLOCK=64M\n", true},
		"hardened with a zero limit":      {"[Service]\nExecStart=/usr/bin/atoom-key-hard serve\nLimitMEMLOCK=0\n", true},
		"infinity then a finite limit":    {"[Service]\nExecStart=/usr/bin/atoom-key-hard serve\nLimitMEMLOCK=infinity\nLimitMEMLOCK=64M\n", true},
		"a main that does not harden":     {"[Service]\nExecStart=/usr/bin/atoom-key-soft serve\n", false},
		"a Rust main":                     {"[Service]\nExecStart=/usr/bin/atoom-store-rs serve\n", false},
		"an executable that is not a row": {"[Service]\nExecStart=/usr/bin/atoom-key-gone serve\nLimitMEMLOCK=infinity\n", true},
	} {
		t.Run(name, func(t *testing.T) {
			write("key/hard/docs/examples/x.service", c.unit)
			units, _, problems, err := check(dir)
			if err != nil || len(units) != 1 || (len(problems) > 0) != c.bad {
				t.Fatalf("units %v, problems %v, err %v; want one unit and a problem: %t", units, problems, err, c.bad)
			}
		})
	}
}
