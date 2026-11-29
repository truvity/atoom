package usbccidtest_test

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// This file checks the SOURCE of the package as an allow-list. The package is TEST-ONLY support that runs on machines with real
// security keys plugged in, so what its non-test files may reach is written out: the packages they import, the identifiers they take
// from each, and what they may not do at all. A line that the list does not cover fails the test, and the author widens the list
// on purpose, in review.
//
// WHAT THE SCANNER IS. It is SYNTACTIC: it parses the files with go/parser and never resolves a type. It sees the imports, the
// selectors pkg.Name of an imported package, the writes to and the addresses of such selectors, a few kinds of statement and the
// string literals (also literals joined with +). It therefore cannot see which type an expression has, so it cannot see a METHOD of
// an allowed type (time.Time has Local, In and Location, which load a zone from disk), a field reached through an embedded type or a
// type alias, a path built from constants, from Sprintf or from bytes, or a call through a function value. Three things stand in for
// what it cannot see. The selectors that name such a method are refused by NAME wherever they stand (forbiddenSelectors; none is a
// name of this package). The import list is the real guard: no allowed identifier opens a file, makes a system call, reads the
// machine's clock or starts a goroutine, so a path or a method value that the scanner does not see has nothing to reach with. And
// the list of identifiers is short enough to read, and TestEveryAllowedIdentifierIsUsed keeps it from growing past use.

// policy is what the non-test files of the package may do.
type policy struct {
	// imports maps an import path to the identifiers that may be selected from it (pkg.Name).
	imports map[string][]string
	// forbiddenLiterals are the strings that no string literal may contain.
	forbiddenLiterals []string
	// forbiddenSelectors are the names that no selector x.Name may have, whatever x is: the methods of the allowed types that reach
	// beyond the process (the scanner does not resolve types, so it refuses them by name).
	forbiddenSelectors []string
	// folderNames are the names a file or folder of the package may have, besides the .go files.
	folderNames []string
}

// The allow-list of the package.
var allowList = policy{
	imports: map[string][]string{
		"encoding/binary": {"LittleEndian"},
		// Only Is: no Join, New or As (an error built here must wrap, with %w, a value of usbccid or syscall).
		"errors": {"Is"},
		// Errorf and Sprintf build strings; State is the type of the Format method. Nothing that writes to or reads from a stream of
		// the process (Print*, Fprint*, Scan*, Fscan*, Sscan*), and nothing that calls a user's String or Format on a payload.
		"fmt": {"Errorf", "Sprintf", "State"},
		// Only the mutex of the device and of the clock: no WaitGroup, Once, Cond, Pool or Map.
		"sync": {"Mutex"},
		// Only the errno constants that the errors wrap. Nothing that makes a system call.
		"syscall": {"EBUSY", "ETIMEDOUT", "EOVERFLOW"},
		// Durations and the date arithmetic of the virtual clock. Nothing that reads the machine's clock or waits: no Now, Since,
		// Until, Sleep, After, AfterFunc, Tick, NewTimer, NewTicker, Parse of a zone, LoadLocation.
		"time": {"Date", "Duration", "January", "Millisecond", "Minute", "Time", "UTC"},
		// The Port interface that is implemented, and the errors that it names.
		"github.com/truvity/atoom/key/usbccid": {
			"Port", "ErrAlreadyClaimed", "ErrBadEndpoint", "ErrBadLength", "ErrBusy", "ErrClosed", "ErrGone", "ErrNoSuchInterface",
			"ErrNotClaimed", "ErrStalled", "ErrTimeout",
		},
	},
	forbiddenLiterals: []string{"/dev", "/sys", "/proc", "/run"},
	// Time.Local, Time.In and Time.Location give a Time the zone of the machine or another, which is read from TZ and the disk; Zone and
	// ZoneBounds read it too. UnmarshalText, UnmarshalJSON, UnmarshalBinary and GobDecode parse an offset and look it up in the local zone,
	// which loads it from the machine (the doc of time.Parse says so).
	forbiddenSelectors: []string{"Local", "In", "Location", "Zone", "ZoneBounds", "UnmarshalText", "UnmarshalJSON", "UnmarshalBinary", "GobDecode"},
	folderNames:        []string{"README", "README.md", "testdata"},
}

// goFileName is the form of the name of every non-test file: lower-case letters and .go. A name with an underscore, a digit or another
// dot can be a file that the toolchain leaves out of the build on some system (x_linux.go, x_zos.go, x_riscv.go, x.go.orig), and the
// list of such words is not one to chase.
func goFileName(name string) bool {
	base, ok := strings.CutSuffix(name, ".go")
	if !ok || base == "" {
		return false
	}
	for _, c := range base {
		if c < 'a' || c > 'z' {
			return false
		}
	}
	return true
}

// writtenPkgSelector returns the selector pkg.Name of an imported package that e writes to, or nil: e is the selector itself, or is
// reached from it through parentheses, a dereference, an index, a slice or a field (so *time.UTC, usbccid.ErrBusy and
// pkg.V.field are found, and m[time.January] is not: there the selector is read).
func writtenPkgSelector(e ast.Expr, local map[string]string) *ast.SelectorExpr {
	for {
		switch x := e.(type) {
		case *ast.ParenExpr:
			e = x.X
		case *ast.StarExpr:
			e = x.X
		case *ast.IndexExpr:
			e = x.X
		case *ast.IndexListExpr:
			e = x.X
		case *ast.SliceExpr:
			e = x.X
		case *ast.SelectorExpr:
			if id, ok := x.X.(*ast.Ident); ok {
				if _, isPkg := local[id.Name]; isPkg {
					return x
				}
			}
			e = x.X
		default:
			return nil
		}
	}
}

// scanSource returns what the allow-list holds against one non-test source file: one line per violation, sorted.
func scanSource(name string, src []byte, p policy) []string {
	var bad []string
	add := func(format string, a ...any) { bad = append(bad, name+": "+fmt.Sprintf(format, a...)) }
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, name, src, parser.ParseComments)
	if err != nil {
		return []string{name + ": does not parse: " + err.Error()}
	}
	if base := path.Base(name); !goFileName(base) {
		why := ""
		if i := strings.LastIndex(strings.TrimSuffix(base, ".go"), "_"); i >= 0 {
			why = fmt.Sprintf(" (it ends in %s, which the toolchain may read as a system or an architecture)", strings.TrimSuffix(base, ".go")[i:])
		}
		add("the file name is not lower-case letters and .go only%s", why)
	}
	for _, g := range f.Comments {
		for _, c := range g.List {
			if text := strings.TrimSpace(strings.TrimPrefix(c.Text, "//")); strings.HasPrefix(c.Text, "//go:") || strings.HasPrefix(text, "+build") {
				add("the directive %q is not allowed (no build constraint, no linkname, no embed)", strings.SplitN(c.Text, " ", 2)[0])
			}
		}
	}

	// (a) the imports: each on the list, each once, with no name.
	local := map[string]string{} // the name a file uses -> the path
	seen := map[string]bool{}
	for _, imp := range f.Imports {
		ip, _ := strconv.Unquote(imp.Path.Value)
		switch {
		case ip == "C":
			add("import \"C\" (cgo)")
			continue
		case imp.Name != nil:
			add("the import %q has a name (%s): a renamed, dot or blank import is not allowed", ip, imp.Name.Name)
		case seen[ip]:
			add("%q is imported twice", ip)
		}
		seen[ip] = true
		if _, ok := p.imports[ip]; !ok {
			add("the import %q is not on the allow-list", ip)
			continue
		}
		local[path.Base(ip)] = ip
	}

	// (b), (c) and (d) in one walk.
	ast.Inspect(f, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.SelectorExpr:
			if slices.Contains(p.forbiddenSelectors, n.Sel.Name) {
				add("the selector .%s is not allowed (a method that reaches beyond the process; the scanner does not resolve types)", n.Sel.Name)
			}
			id, ok := n.X.(*ast.Ident)
			if !ok {
				break
			}
			ip, isPkg := local[id.Name]
			if isPkg && !slices.Contains(p.imports[ip], n.Sel.Name) {
				add("%s.%s is not on the allow-list of %q", id.Name, n.Sel.Name, ip)
			}
		case *ast.AssignStmt:
			for _, l := range n.Lhs {
				if sel := writtenPkgSelector(l, local); sel != nil {
					add("a write to %s", selName(sel))
				}
			}
		case *ast.IncDecStmt:
			if sel := writtenPkgSelector(n.X, local); sel != nil {
				add("an increment or a decrement of %s", selName(sel))
			}
		case *ast.RangeStmt:
			for _, l := range []ast.Expr{n.Key, n.Value} {
				if l != nil && n.Tok == token.ASSIGN {
					if sel := writtenPkgSelector(l, local); sel != nil {
						add("a write to %s (range)", selName(sel))
					}
				}
			}
		case *ast.GoStmt:
			add("a go statement")
		case *ast.SelectStmt:
			add("a select statement")
		case *ast.ChanType:
			add("a channel type")
		case *ast.SendStmt:
			add("a channel send")
		case *ast.UnaryExpr:
			if n.Op == token.ARROW {
				add("a channel receive")
			}
			if n.Op == token.AND {
				if sel := writtenPkgSelector(n.X, local); sel != nil {
					add("the address of %s", selName(sel))
				}
			}
		case *ast.BasicLit, *ast.BinaryExpr:
			if s, ok := constString(n.(ast.Expr)); ok {
				for _, bad := range p.forbiddenLiterals {
					if strings.Contains(s, bad) {
						add("a string literal holds %q", bad)
					}
				}
			}
		}
		return true
	})
	sort.Strings(bad)
	return slices.Compact(bad)
}

// selName names a selector for a message: pkg.Name.
func selName(sel *ast.SelectorExpr) string {
	if id, ok := sel.X.(*ast.Ident); ok {
		return id.Name + "." + sel.Sel.Name
	}
	return sel.Sel.Name
}

// constString returns the value of a string literal, or of literals joined with +.
func constString(e ast.Expr) (string, bool) {
	switch e := e.(type) {
	case *ast.BasicLit:
		if e.Kind != token.STRING {
			return "", false
		}
		s, err := strconv.Unquote(e.Value)
		return s, err == nil
	case *ast.BinaryExpr:
		if e.Op != token.ADD {
			return "", false
		}
		l, ok1 := constString(e.X)
		r, ok2 := constString(e.Y)
		return l + r, ok1 && ok2
	case *ast.ParenExpr:
		return constString(e.X)
	}
	return "", false
}

// scanDir scans the non-test .go files of a folder, and checks what else the folder holds (e).
func scanDir(dir string, p policy) []string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return []string{dir + ": " + err.Error()}
	}
	var bad []string
	for _, e := range entries {
		name := e.Name()
		switch {
		case slices.Contains(p.folderNames, name):
			continue
		case e.IsDir() || !strings.HasSuffix(name, ".go"):
			bad = append(bad, name+": the folder holds a file or a folder that is not a .go file, README, README.md or testdata")
		case strings.HasSuffix(name, "_test.go"):
			continue
		default:
			src, err := os.ReadFile(path.Join(dir, name)) //nolint:gosec // the folder of the package, or a temporary one of the test
			if err != nil {
				bad = append(bad, name+": "+err.Error())
				continue
			}
			bad = append(bad, scanSource(name, src, p)...)
		}
	}
	return bad
}

// TestPackageSourceIsOnTheAllowList is the check: the real folder of the package, the real allow-list.
func TestPackageSourceIsOnTheAllowList(t *testing.T) {
	for _, line := range scanDir(".", allowList) {
		t.Error(line)
	}
}

// TestEveryAllowedIdentifierIsUsed keeps the list from growing past what the package uses: an identifier nobody takes is a door that
// stands open for nothing.
func TestEveryAllowedIdentifierIsUsed(t *testing.T) {
	used := map[string]bool{}
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		f, err := parser.ParseFile(token.NewFileSet(), e.Name(), nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			if s, ok := n.(*ast.SelectorExpr); ok {
				if id, ok := s.X.(*ast.Ident); ok {
					used[id.Name+"."+s.Sel.Name] = true
				}
			}
			return true
		})
	}
	for ip, names := range allowList.imports {
		for _, n := range names {
			if !used[path.Base(ip)+"."+n] {
				t.Errorf("%s.%s is on the allow-list and no file uses it", path.Base(ip), n)
			}
		}
	}
}

// A clean source, and sources that each break one rule. Every one of them must be caught, by its rule and by no other message
// that hides it.
const cleanSource = `package usbccidtest

import (
	"fmt"
	"time"

	"github.com/truvity/atoom/key/usbccid"
)

func ok(d time.Duration) error { return fmt.Errorf("x %d: %w", d/time.Millisecond, usbccid.ErrBusy) }
`

func TestSourceCheckScansWhatItShould(t *testing.T) {
	if got := scanSource("clean.go", []byte(cleanSource), allowList); len(got) != 0 {
		t.Errorf("a clean source is refused: %v", got)
	}
	head := "package usbccidtest\n\n"
	tests := []struct {
		name string
		file string
		src  string
		want string // a part of the violation line
	}{
		{"an import that is not listed", "a.go", head + "import \"os\"\n\nvar _ = os.Args\n", `the import "os" is not on the allow-list`},
		{"an import of the reader", "a.go", head + "import \"github.com/truvity/atoom/key/usbccid/ccid\"\n\nvar _ = ccid.MaxATR\n", `"github.com/truvity/atoom/key/usbccid/ccid" is not on the allow-list`},
		{"cgo", "a.go", head + "import \"C\"\n", `import "C"`},
		{"a dot import", "a.go", head + "import . \"time\"\n\nvar _ = Second\n", "has a name"},
		{"a blank import", "a.go", head + "import _ \"time\"\n", "has a name"},
		{"a renamed import", "a.go", head + "import clk \"time\"\n\nvar _ = clk.Second\n", "has a name"},
		{"an import twice", "a.go", head + "import (\n\t\"time\"\n\t\"time\"\n)\n\nvar _ time.Duration\n", `"time" is imported twice`},
		{"the machine's clock", "a.go", head + "import \"time\"\n\nvar _ = time.Now\n", "time.Now is not on the allow-list"},
		{"a sleep", "a.go", head + "import \"time\"\n\nfunc f() { time.Sleep(1) }\n", "time.Sleep is not on the allow-list"},
		{"a timer", "a.go", head + "import \"time\"\n\nvar _ = time.After\n", "time.After is not on the allow-list"},
		{"a duration constant that is not listed", "a.go", head + "import \"time\"\n\nvar _ = time.Hour\n", "time.Hour is not on the allow-list"},
		{"a print to the process", "a.go", head + "import \"fmt\"\n\nfunc f() { fmt.Println(1) }\n", "fmt.Println is not on the allow-list"},
		{"a write to a stream", "a.go", head + "import \"fmt\"\n\nvar _ = fmt.Fprintf\n", "fmt.Fprintf is not on the allow-list"},
		{"a scan of a stream", "a.go", head + "import \"fmt\"\n\nvar _ = fmt.Scan\n", "fmt.Scan is not on the allow-list"},
		{"a system call", "a.go", head + "import \"syscall\"\n\nvar _ = syscall.Open\n", "syscall.Open is not on the allow-list"},
		{"an errno that is not listed", "a.go", head + "import \"syscall\"\n\nvar _ = syscall.EPIPE\n", "syscall.EPIPE is not on the allow-list"},
		{"a package of the module that is not listed", "a.go", head + "import \"github.com/truvity/atoom/key/usbccid\"\n\nvar _ = usbccid.Open\n", "usbccid.Open is not on the allow-list"},
		{"a go statement", "a.go", head + "func f() { go f() }\n", "a go statement"},
		{"a channel type", "a.go", head + "var c chan int\n", "a channel type"},
		{"a channel in a parameter", "a.go", head + "func f(c <-chan int) {}\n", "a channel type"},
		{"a select", "a.go", head + "func f() { select {} }\n", "a select statement"},
		{"a channel send", "a.go", head + "func f(c chan int) { c <- 1 }\n", "a channel send"},
		{"a channel receive", "a.go", head + "func f(c chan int) { <-c }\n", "a channel receive"},
		{"/dev", "a.go", head + "var p = \"/dev/bus/usb/001/002\"\n", `a string literal holds "/dev"`},
		{"/sys", "a.go", head + "var p = `/sys/bus/usb`\n", `a string literal holds "/sys"`},
		{"/proc", "a.go", head + "var p = \"x/proc\"\n", `a string literal holds "/proc"`},
		{"/run", "a.go", head + "var p = \"/run/pcscd\"\n", `a string literal holds "/run"`},
		{"/dev in pieces", "a.go", head + "var p = \"/de\" + \"v\"\n", `a string literal holds "/dev"`},
		{"/dev in parentheses", "a.go", head + "var p = (\"/de\" + (\"v\"))\n", `a string literal holds "/dev"`},
		{"a build constraint", "a.go", "//go:build linux\n\n" + head, "the directive"},
		{"an old build constraint", "a.go", "// +build linux\n\n" + head, "the directive"},
		{"a linkname", "a.go", head + "//go:linkname f runtime.f\nfunc f()\n", "the directive"},
		{"a file for one system", "x_linux.go", head, "ends in _linux"},
		{"a file for one architecture", "x_arm64.go", head, "ends in _arm64"},
		{"a file for a system that no list had", "x_zos.go", head, "not lower-case letters and .go only"},
		{"a file for an architecture that no list had", "x_riscv.go", head, "ends in _riscv"},
		{"a digit in the name", "x2.go", head, "not lower-case letters"},
		{"an upper-case letter in the name", "Port.go", head, "not lower-case letters"},
		{"a dot in the name", "x.y.go", head, "not lower-case letters"},
		{"no name", ".go", head, "not lower-case letters"},
		{"another suffix", "x.go.orig", head, "not lower-case letters"},
		{"a write to a sentinel", "a.go", head + "import \"github.com/truvity/atoom/key/usbccid\"\n\nfunc f() { usbccid.ErrBusy = nil }\n", "a write to usbccid.ErrBusy"},
		{"a write to a location", "a.go", head + "import \"time\"\n\nfunc f() { time.UTC = nil }\n", "a write to time.UTC"},
		{"a write through a pointer", "a.go", head + "import \"time\"\n\nfunc f() { *time.UTC = *time.UTC }\n", "a write to time.UTC"},
		{"a write in parentheses", "a.go", head + "import \"time\"\n\nfunc f() { (time.UTC) = nil }\n", "a write to time.UTC"},
		{"a write to a field", "a.go", head + "import \"time\"\n\nfunc f() { time.UTC.X = 1 }\n", "a write to time.UTC"},
		{"a write in a tuple", "a.go", head + "import \"time\"\n\nfunc f() { var a int; a, time.UTC = 1, nil }\n", "a write to time.UTC"},
		{"an operating assignment", "a.go", head + "import \"time\"\n\nfunc f() { time.Millisecond += 1 }\n", "a write to time.Millisecond"},
		{"an increment", "a.go", head + "import \"time\"\n\nfunc f() { time.Millisecond++ }\n", "an increment or a decrement of time.Millisecond"},
		{"a decrement", "a.go", head + "import \"time\"\n\nfunc f() { time.Millisecond-- }\n", "an increment or a decrement of time.Millisecond"},
		{"a write by range", "a.go", head + "import \"time\"\n\nfunc f(s []int) { for time.Millisecond = range s {} }\n", "a write to time.Millisecond (range)"},
		{"the address of a sentinel taken", "a.go", head + "import \"github.com/truvity/atoom/key/usbccid\"\n\nvar p = &usbccid.ErrTimeout\n", "the address of usbccid.ErrTimeout"},
		{"the address of a field", "a.go", head + "import \"time\"\n\nvar p = &time.UTC.X\n", "the address of time.UTC"},
		{"Local as a call", "a.go", head + "import \"time\"\n\nfunc f() int { return time.Date(1, 1, 1, 0, 0, 0, 0, time.UTC).Local().Hour() }\n", "the selector .Local"},
		{"Local as a method value", "a.go", head + "import \"time\"\n\nvar t time.Time\nvar _ = t.Local\n", "the selector .Local"},
		{"Local as a method expression", "a.go", head + "import \"time\"\n\nvar _ = time.Time.Local\n", "the selector .Local"},
		{"Local through an embedded field", "a.go", head + "import \"time\"\n\ntype X struct{ time.Time }\n\nfunc f(x X) { _ = x.Local() }\n", "the selector .Local"},
		{"In through a type alias", "a.go", head + "import \"time\"\n\ntype T = time.Time\n\nfunc f(x T) { _ = x.In(nil) }\n", "the selector .In"},
		{"Location", "a.go", head + "func f(x interface{ Location() int }) { _ = x.Location() }\n", "the selector .Location"},
		{"Zone", "a.go", head + "func f(x interface{ Zone() int }) { _ = x.Zone() }\n", "the selector .Zone"},
		{"UnmarshalText as a call", "a.go", head + "import \"time\"\n\nfunc f(t *time.Time) error { return t.UnmarshalText(nil) }\n", "the selector .UnmarshalText"},
		{"UnmarshalText as a method value", "a.go", head + "import \"time\"\n\nvar t time.Time\nvar _ = t.UnmarshalText\n", "the selector .UnmarshalText"},
		{"UnmarshalText as a method expression", "a.go", head + "import \"time\"\n\nvar _ = (*time.Time).UnmarshalText\n", "the selector .UnmarshalText"},
		{"UnmarshalJSON as a call", "a.go", head + "import \"time\"\n\nfunc f(t *time.Time) error { return t.UnmarshalJSON(nil) }\n", "the selector .UnmarshalJSON"},
		{"UnmarshalJSON as a method value", "a.go", head + "import \"time\"\n\nvar t time.Time\nvar _ = t.UnmarshalJSON\n", "the selector .UnmarshalJSON"},
		{"UnmarshalJSON as a method expression", "a.go", head + "import \"time\"\n\nvar _ = (*time.Time).UnmarshalJSON\n", "the selector .UnmarshalJSON"},
		{"UnmarshalBinary as a call", "a.go", head + "import \"time\"\n\nfunc f(t *time.Time) error { return t.UnmarshalBinary(nil) }\n", "the selector .UnmarshalBinary"},
		{"UnmarshalBinary as a method value", "a.go", head + "import \"time\"\n\nvar t time.Time\nvar _ = t.UnmarshalBinary\n", "the selector .UnmarshalBinary"},
		{"UnmarshalBinary as a method expression", "a.go", head + "import \"time\"\n\nvar _ = (*time.Time).UnmarshalBinary\n", "the selector .UnmarshalBinary"},
		{"GobDecode as a call", "a.go", head + "import \"time\"\n\nfunc f(t *time.Time) error { return t.GobDecode(nil) }\n", "the selector .GobDecode"},
		{"GobDecode as a method value", "a.go", head + "import \"time\"\n\nvar t time.Time\nvar _ = t.GobDecode\n", "the selector .GobDecode"},
		{"GobDecode as a method expression", "a.go", head + "import \"time\"\n\nvar _ = (*time.Time).GobDecode\n", "the selector .GobDecode"},
		{"ZoneBounds", "a.go", head + "func f(x interface{ ZoneBounds() int }) { _ = x.ZoneBounds() }\n", "the selector .ZoneBounds"},
		{"a file that does not parse", "a.go", "package", "does not parse"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := scanSource(tt.file, []byte(tt.src), allowList)
			found := false
			for _, line := range got {
				found = found || strings.Contains(line, tt.want)
			}
			if !found {
				t.Errorf("the scanner says %q, and none of it holds %q", got, tt.want)
			}
		})
	}
}

func TestSourceCheckAcceptsWhatTheListHolds(t *testing.T) {
	ok := []string{
		"package usbccidtest\n\nimport \"time\"\n\nvar _ = time.Date\nvar _ time.Time\nvar _ = time.UTC\n",
		"package usbccidtest\n\nvar s = \"devices\" + \"system\" + \"run\"\n",
		"package usbccidtest\n\n// a comment may name /dev and a go statement, and mention time.Now and a chan\nvar x = 1\n",
		"package usbccidtest\n\nimport \"sync\"\n\nvar _ sync.Mutex\n",
		"package usbccidtest\n\nfunc f(time int) int { return time }\n", // a local named like a package that is not imported
		// Reads of an allowed variable are not writes, and neither is a write to something that only holds one.
		"package usbccidtest\n\nimport \"github.com/truvity/atoom/key/usbccid\"\n\nvar e = usbccid.ErrBusy\n\nfunc f(err error) bool { return err == usbccid.ErrBusy }\n",
		"package usbccidtest\n\nimport \"time\"\n\nvar m = map[time.Duration]int{}\n\nfunc f() { m[time.Millisecond] = 1; x := time.UTC; _ = x }\n",
		"package usbccidtest\n\nimport \"time\"\n\ntype s struct{ d time.Duration }\n\nfunc f(v *s) { v.d = time.Millisecond; v.d++; _ = &v.d }\n",
		"package usbccidtest\n\ntype T struct{ Local int }\n", // a field or a method that is only DECLARED with such a name is no selector
	}
	for i, src := range ok {
		if got := scanSource("ok.go", []byte(src), allowList); len(got) != 0 {
			t.Errorf("source %d is refused: %v", i, got)
		}
	}
}

func TestSourceCheckFolderRule(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) {
		t.Helper()
		if err := os.WriteFile(path.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("a.go", "package usbccidtest\n")
	write("a_test.go", "package usbccidtest\n\nimport \"os\"\n\nvar _ = os.Args\n") // test files are not scanned
	write("README", "x")
	write("README.md", "x")
	if err := os.Mkdir(path.Join(dir, "testdata"), 0o700); err != nil {
		t.Fatal(err)
	}
	if got := scanDir(dir, allowList); len(got) != 0 {
		t.Errorf("a folder that holds what is allowed is refused: %v", got)
	}
	for _, extra := range []string{"notes.txt", "script.sh", "lib.c", "a.s", "go.mod", "Makefile", "x.go.orig"} {
		write(extra, "x")
		got := scanDir(dir, allowList)
		if len(got) != 1 || !strings.HasPrefix(got[0], extra+":") {
			t.Errorf("%s in the folder: %v, want one line that names it", extra, got)
		}
		if err := os.Remove(path.Join(dir, extra)); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(path.Join(dir, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	if got := scanDir(dir, allowList); len(got) != 1 || !strings.HasPrefix(got[0], "sub:") {
		t.Errorf("a folder in the folder: %v", got)
	}
	write("b.go", "package usbccidtest\n\nimport \"os\"\n\nvar _ = os.Args\n")
	if got := scanDir(dir, allowList); len(got) < 2 {
		t.Errorf("a bad .go file in the folder is not reported: %v", got)
	}
}
