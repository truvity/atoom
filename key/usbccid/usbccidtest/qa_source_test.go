package usbccidtest_test

import (
	"fmt"
	"go/ast"
	"go/build"
	"go/parser"
	"go/token"
	"go/types"
	"os"
	"path"
	"slices"
	"sort"
	"strings"
	"testing"
)

// F: the source check (sourcecheck_test.go) held up to forms that try to get past it. The forms the scanner catches are held here, as tests
// that stay green. The forms that get past are findings, and their tests are in qa_findings_test.go.

const qaHead = "package usbccidtest\n\n"

// Every form below must be refused, each with a line that says why.
func TestQaSourceCheckRefusesTheseForms(t *testing.T) {
	tests := []struct{ name, file, src, want string }{
		{"an alias of an allowed import", "a.go", qaHead + "import t \"time\"\nvar _ = t.Second\n", "has a name"},
		{"an alias of a forbidden one", "a.go", qaHead + "import t \"os\"\nvar _ = t.Args\n", "is not on the allow-list"},
		{"a doubled import in two groups", "a.go", qaHead + "import \"time\"\nimport (\n\t\"fmt\"\n\t\"time\"\n)\nvar _ time.Duration\nvar _ = fmt.Sprint\n", "imported twice"},
		{"a doubled import in a raw string", "a.go", qaHead + "import (\n\t\"time\"\n\t`time`\n)\nvar _ time.Duration\n", "imported twice"},
		{"a doubled import, once with a name", "a.go", qaHead + "import (\n\t\"time\"\n\tt \"time\"\n)\nvar _ time.Duration\n", "has a name"},
		{"a dot import of an allowed package", "a.go", qaHead + "import . \"errors\"\nvar _ = Is\n", "has a name"},
		{"cgo in a group", "a.go", qaHead + "import (\n\t\"C\"\n)\n", "cgo"},
		{"cgo with a blank name", "a.go", qaHead + "import _ \"C\"\n", "cgo"},
		{"the machine's clock through a call", "a.go", qaHead + "import \"time\"\nfunc f() time.Time { return time.Now() }\n", "time.Now is not on the allow-list"},
		{"the machine's clock through a parenthesis", "a.go", qaHead + "import \"time\"\nvar _ = (time.Now)\n", "time.Now"},
		{"the machine's clock through a method expression of time", "a.go", qaHead + "import \"time\"\nvar _ = time.Since\n", "time.Since"},
		{"the zone of the machine", "a.go", qaHead + "import \"time\"\nvar _ = time.Local\n", "time.Local"},
		{"a zone from the disk", "a.go", qaHead + "import \"time\"\nvar _, _ = time.LoadLocation(\"x\")\n", "time.LoadLocation"},
		{"a wait", "a.go", qaHead + "import \"time\"\nfunc f() { <-time.After(1) }\n", "time.After"},
		{"a tick", "a.go", qaHead + "import \"time\"\nvar _ = time.Tick\n", "time.Tick"},
		{"a timer that starts a goroutine", "a.go", qaHead + "import \"time\"\nfunc f() { time.AfterFunc(1, nil) }\n", "time.AfterFunc"},
		{"a call of the system", "a.go", qaHead + "import \"syscall\"\nfunc f() { syscall.Getpid() }\n", "syscall.Getpid"},
		{"a system call by number", "a.go", qaHead + "import \"syscall\"\nfunc f() { syscall.Syscall(0, 0, 0, 0) }\n", "syscall.Syscall"},
		{"an open", "a.go", qaHead + "import \"syscall\"\nvar _ = syscall.Open\n", "syscall.Open"},
		{"an errno that is a call", "a.go", qaHead + "import \"syscall\"\nvar _ = syscall.Errno(1)\n", "syscall.Errno"},
		{"a go statement in a closure", "a.go", qaHead + "func f() { func() { go f() }() }\n", "a go statement"},
		{"a go statement in a method", "a.go", qaHead + "type T struct{}\nfunc (T) m() { go func() {}() }\n", "a go statement"},
		{"a channel made in a generic", "a.go", qaHead + "func f[T any]() { _ = make(chan T) }\n", "a channel type"},
		{"a select with a default", "a.go", qaHead + "func f() { select { default: } }\n", "a select"},
		{"a file for one system only", "x_windows.go", qaHead, "ends in _windows"},
		{"a file for two", "x_linux_amd64.go", qaHead, "ends in _amd64"},
		{"a constraint after the package line", "a.go", qaHead + "//go:build ignore\n", "the directive"},
		{"a constraint of the old form", "a.go", "// +build ignore\n\n" + qaHead, "the directive"},
		{"a constraint of the old form with no space", "a.go", "//+build ignore\n\n" + qaHead, "the directive"},
		{"an embed", "a.go", qaHead + "import \"embed\"\n//go:embed x\nvar x embed.FS\n", "the directive"},
		{"a nosplit", "a.go", qaHead + "//go:nosplit\nfunc f() {}\n", "the directive"},
		{"a generate line", "a.go", qaHead + "//go:generate echo\n", "the directive"},
		{"a unicode escape in a path", "a.go", qaHead + "var p = \"\\x2fdev/null\"\n", "/dev"},
		{"a rune-escaped path", "a.go", qaHead + "var p = \"\\u002fsys\"\n", "/sys"},
		{"a raw path", "a.go", qaHead + "var p = `/run/x`\n", "/run"},
		{"a path in a constant list", "a.go", qaHead + "var p = []string{\"ok\", \"/proc/self\"}\n", "/proc"},
		{"a path in a struct tag", "a.go", qaHead + "type T struct{ X int `json:\"/dev\"` }\n", "/dev"},
	}
	for _, std := range []string{"os", "os/exec", "os/signal", "os/user", "io/ioutil", "io/fs", "net", "net/http", "unsafe", "reflect", "runtime", "runtime/debug",
		"testing", "context", "log", "crypto/rand", "math/rand", "math/rand/v2", "bufio", "bytes", "strings", "path/filepath", "internal/abi", "plugin",
		"golang.org/x/sys/unix", "github.com/truvity/atoom/key/usbccid/ccid", "github.com/truvity/atoom/key/usbccid/usbccidtest", "embed", "go/build",
		"sync/atomic", "iter", "slices", "maps", "strconv", "unicode/utf8", "encoding/hex", "encoding/json", "time/tzdata"} {
		tests = append(tests, struct{ name, file, src, want string }{"the import of " + std, "a.go", qaHead + fmt.Sprintf("import _ %q\n", std), ""})
		tests = append(tests, struct{ name, file, src, want string }{"the import of " + std + " by name", "a.go", qaHead + fmt.Sprintf("import x %q\nvar _ = x.A\n", std), ""})
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := scanSource(tt.file, []byte(tt.src), allowList)
			if len(got) == 0 {
				t.Fatalf("the scanner takes it:\n%s", tt.src)
			}
			if tt.want != "" && !strings.Contains(strings.Join(got, "\n"), tt.want) {
				t.Errorf("the scanner says %q, and none of it holds %q", got, tt.want)
			}
		})
	}
	// the same without a name: every import that is not on the list is refused, one line each
	for _, std := range []string{"os", "net", "unsafe", "runtime", "os/exec", "reflect"} {
		got := scanSource("a.go", []byte(qaHead+fmt.Sprintf("import %q\n", std)), allowList)
		if len(got) != 1 || !strings.Contains(got[0], "is not on the allow-list") {
			t.Errorf("import %q: %q", std, got)
		}
	}
}

// What the list holds, and that each entry is needed and pure. A test that fails here says that the list was widened: it is for review.
func TestQaAllowListIsMinimalAndEveryEntryIsHarmless(t *testing.T) {
	// The identifiers by kind. A function that is allowed does no input or output, reads no clock and starts nothing: Date, Errorf and
	// Sprintf build values from their arguments, and Is walks an error chain. A variable that is allowed is read, never written.
	kinds := map[string]string{
		"encoding/binary.LittleEndian": "var",
		"errors.Is":                    "func",
		"fmt.Errorf":                   "func",
		"fmt.Sprintf":                  "func",
		"fmt.State":                    "type",
		"sync.Mutex":                   "type",
		"syscall.EBUSY":                "const",
		"syscall.ETIMEDOUT":            "const",
		"syscall.EOVERFLOW":            "const",
		"time.Date":                    "func",
		"time.Duration":                "type",
		"time.January":                 "const",
		"time.Millisecond":             "const",
		"time.Minute":                  "const",
		"time.Time":                    "type",
		"time.UTC":                     "var",
	}
	for _, n := range allowList.imports["github.com/truvity/atoom/key/usbccid"] {
		kinds["usbccid."+n] = map[bool]string{true: "type", false: "var"}[n == "Port"]
	}
	got := map[string]bool{}
	for ip, names := range allowList.imports {
		for _, n := range names {
			key := path.Base(ip) + "." + n
			if ip == "encoding/binary" {
				key = "encoding/binary." + n
			}
			got[key] = true
			if _, ok := kinds[key]; !ok {
				t.Errorf("%s is allowed, and this test does not know what it is: a widened list is for review", key)
			}
		}
	}
	for k := range kinds {
		if !got[k] {
			t.Errorf("%s is no longer on the list", k)
		}
	}
	// Every entry is needed: without it the real source is refused.
	for ip, names := range allowList.imports {
		for _, n := range names {
			p := policy{imports: map[string][]string{}, forbiddenLiterals: allowList.forbiddenLiterals, folderNames: allowList.folderNames}
			for k, v := range allowList.imports {
				p.imports[k] = slices.Clone(v)
			}
			p.imports[ip] = slices.DeleteFunc(slices.Clone(names), func(s string) bool { return s == n })
			if len(scanDir(".", p)) == 0 {
				t.Errorf("%s.%s can leave the list and the package still passes: it is not needed", path.Base(ip), n)
			}
		}
	}
	// Variables are read and never written, and never have their address taken, in the real source.
	vars := map[string]bool{}
	for k, v := range kinds {
		if v == "var" {
			vars[k] = true
		}
	}
	writes := func(e ast.Expr) string {
		for {
			switch x := e.(type) {
			case *ast.StarExpr:
				e = x.X
			case *ast.ParenExpr:
				e = x.X
			case *ast.IndexExpr:
				e = x.X
			case *ast.SelectorExpr:
				if id, ok := x.X.(*ast.Ident); ok {
					key := id.Name + "." + x.Sel.Name
					if id.Name == "binary" {
						key = "encoding/binary." + x.Sel.Name
					}
					if vars[key] {
						return key
					}
					return ""
				}
				e = x.X
			default:
				return ""
			}
		}
	}
	for _, name := range qaSourceFiles(t) {
		f, err := parser.ParseFile(token.NewFileSet(), name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			var targets []ast.Expr
			switch n := n.(type) {
			case *ast.AssignStmt:
				targets = n.Lhs
			case *ast.IncDecStmt:
				targets = []ast.Expr{n.X}
			case *ast.UnaryExpr:
				if n.Op == token.AND {
					targets = []ast.Expr{n.X}
				}
			case *ast.RangeStmt:
				targets = []ast.Expr{n.Key, n.Value}
			}
			for _, e := range targets {
				if e != nil {
					if v := writes(e); v != "" {
						t.Errorf("%s writes or takes the address of %s", name, v)
					}
				}
			}
			return true
		})
	}
}

func qaSourceFiles(t *testing.T) []string {
	t.Helper()
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".go") && !strings.HasSuffix(e.Name(), "_test.go") {
			out = append(out, e.Name())
		}
	}
	return out
}

// What the package hands to Errorf and Sprintf. Package fmt calls the methods of what it is given (String, Error, Format) and prints
// bytes in full, so the arguments are the one place where a payload could be put into a text. The golden list holds all of them: a number,
// the text of the call, and errors that are the sentinels of the module, the errno values, or the first scripted error of a handle.
func TestQaEverythingGivenToErrorfAndSprintfIsANumberOrAnError(t *testing.T) {
	want := []string{
		`Errorf("%s of %d bytes: %w", what, n, usbccid.ErrBadLength)`,
		`Errorf("%s: %w", what, r.h.stalled)`,
		`Errorf("%s: %w", what, usbccid.ErrBadEndpoint)`,
		`Errorf("%s: %w", what, usbccid.ErrNotClaimed)`,
		`Errorf("%s: the direction does not fit the call: %w", what, usbccid.ErrBadEndpoint)`,
		`Errorf("usbccidtest: %w", r.h.gone)`,
		`Errorf("usbccidtest: bulk transfer on endpoint 0x%02X: %w", ep, syscall.EOVERFLOW)`,
		`Errorf("usbccidtest: bulk transfer on endpoint 0x%02X: %w: %w", ep, usbccid.ErrTimeout, syscall.ETIMEDOUT)`,
		`Errorf("usbccidtest: claim interface %d: %w", n, usbccid.ErrAlreadyClaimed)`,
		`Errorf("usbccidtest: claim interface %d: %w", n, usbccid.ErrNoSuchInterface)`,
		`Errorf("usbccidtest: claim interface %d: %w: %w", n, usbccid.ErrBusy, syscall.EBUSY)`,
		`Errorf("usbccidtest: the Device is the zero value, make it with NewDevice: %w", usbccid.ErrClosed)`,
		`Sprintf("usbccidtest: bulk transfer on endpoint 0x%02X", ep)`,
	}
	var got []string
	for _, name := range qaSourceFiles(t) {
		f, err := parser.ParseFile(token.NewFileSet(), name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			c, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			if s, ok := c.Fun.(*ast.SelectorExpr); ok {
				if id, ok := s.X.(*ast.Ident); ok && id.Name == "fmt" {
					var args []string
					for _, a := range c.Args {
						args = append(args, types.ExprString(a))
					}
					got = append(got, s.Sel.Name+"("+strings.Join(args, ", ")+")")
				}
			}
			return true
		})
	}
	sort.Strings(got)
	sort.Strings(want)
	if !slices.Equal(got, want) {
		t.Errorf("the calls of fmt that build a text changed:\n got  %q\n want %q", got, want)
	}
}

// The files of the folder are held to the rules of go/build itself, which know more systems and architectures than the scanner's list: no
// non-test file may be left out by the name or by a constraint on any system or architecture that Go builds for.
func TestQaNoFileIsLeftOutOnAnySystem(t *testing.T) {
	oses := []string{"aix", "android", "darwin", "dragonfly", "freebsd", "hurd", "illumos", "ios", "js", "linux", "nacl", "netbsd", "openbsd", "plan9", "solaris", "wasip1", "windows", "zos"}
	arches := []string{"386", "amd64", "amd64p32", "arm", "armbe", "arm64", "arm64be", "loong64", "mips", "mipsle", "mips64", "mips64le", "mips64p32", "mips64p32le", "ppc", "ppc64",
		"ppc64le", "riscv", "riscv64", "s390", "s390x", "sparc", "sparc64", "wasm"}
	files := qaSourceFiles(t)
	for _, goos := range oses {
		for _, arch := range arches {
			for _, cgo := range []bool{false, true} {
				ctx := build.Default
				ctx.GOOS, ctx.GOARCH, ctx.CgoEnabled = goos, arch, cgo
				for _, name := range files {
					if ok, err := ctx.MatchFile(".", name); err != nil || !ok {
						t.Errorf("%s is left out on %s/%s (cgo %v): %v", name, goos, arch, cgo, err)
					}
				}
			}
		}
	}
}

// The names that go/build takes for a system or an architecture, against the names that the scanner refuses: the scanner must refuse every one.
func TestQaScannerKnowsEveryNameThatGoBuildKnows(t *testing.T) {
	names := []string{"aix", "android", "darwin", "dragonfly", "freebsd", "hurd", "illumos", "ios", "js", "linux", "nacl", "netbsd", "openbsd", "plan9", "solaris", "wasip1", "windows", "zos",
		"386", "amd64", "amd64p32", "arm", "armbe", "arm64", "arm64be", "loong64", "mips", "mipsle", "mips64", "mips64le", "mips64p32", "mips64p32le", "ppc", "ppc64",
		"ppc64le", "riscv", "riscv64", "s390", "s390x", "sparc", "sparc64", "wasm"}
	dir := t.TempDir()
	var missed []string
	for _, n := range names {
		file := "x_" + n + ".go"
		if err := os.WriteFile(path.Join(dir, file), []byte(qaHead), 0o600); err != nil {
			t.Fatal(err)
		}
		// does go/build leave the file out on some system? then the scanner has to say so
		leftOut := false
		for _, goos := range []string{"linux", "darwin", "windows"} {
			for _, arch := range []string{"amd64", "arm64"} {
				ctx := build.Default
				ctx.GOOS, ctx.GOARCH = goos, arch
				if ok, _ := ctx.MatchFile(dir, file); !ok {
					leftOut = true
				}
			}
		}
		if got := scanSource(file, []byte(qaHead), allowList); leftOut && len(got) == 0 {
			missed = append(missed, n)
		}
	}
	if len(missed) > 0 {
		t.Logf("the scanner takes the files x_<name>.go that go/build leaves out on some system, for %v (the finding is in qa_findings_test.go)", missed)
	}
}
