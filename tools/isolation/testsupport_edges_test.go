package main

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// The tests in this file hold the rule about test support at its edges: the classification of a directory, how imports are read, what the
// walk skips, the exception file, the text of a problem and the wiring of main. They share writeTree and goFile with testsupport_test.go.

// calltestImport is the import of a test support package of the made-up trees below.
const calltestImport = modulePrefix + "common/call/calltest"

// problemsOf runs the rule on a made-up tree with the given exceptions (nil for none), and returns its problems.
func problemsOf(t *testing.T, files map[string]string, exceptions map[string]bool) []string {
	t.Helper()
	root := t.TempDir()
	writeTree(t, root, files)
	got, _, err := checkTestSupport(root, exceptions)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func TestClassificationEdges(t *testing.T) {
	exceptions := map[string]bool{"key/pivattest": true, "a/xtest": true}
	cases := []struct {
		dir  string
		want bool
	}{
		// the name itself
		{"test", true},
		{"a/test", true},
		{"calltest", true},
		{"latest", true}, // the rule is about the end of the name, not about the word
		{"a/protest/b", true},
		{"Test", false},
		{"TEST", false},
		{"a/CallTest", false},
		{"a/calltEst", false},
		{"testing", false},
		{"tests", false},
		{"test_", false},
		{"test-support", false},
		{"a/testdata", false},
		{"a/test.d", false},
		{"", false},
		{".", false},
		// an element in the middle of a path
		{"a/calltest/store/memory", true},
		{"store/rqlite/atest/cmd/server", true},
		{"calltest/calltest", true},
		// the exception holds for the directory itself, and for a path that starts at the root
		{"key/pivattest", false},
		{"key/pivattest/verify", false},
		{"key/pivattest/verify/deeper", false},
		{"key/pivattest/test", true},
		{"key/pivattest/Test", false},
		{"key/pivattest/verify/xtest", true},
		{"key/pivattest/xtest/verify", true},
		{"other/key/pivattest", true},
		{"pivattest", true},
		{"key/pivattest2", false},
		{"key/pivattestx", false},
		{"a/xtest", false},
		{"a/xtest/b", false},
		{"a/xtest/btest", true},
		{"a/xtest/b/ctest", true},
		{"b/a/xtest", true},
	}
	for _, c := range cases {
		if got := isTestSupport(c.dir, exceptions); got != c.want {
			t.Errorf("isTestSupport(%q) = %v, want %v", c.dir, got, c.want)
		}
	}
	// An exception that is the first of two elements that end in test does not cover the second.
	if !isTestSupport("a/xtest/ytest", map[string]bool{"a/xtest": true}) {
		t.Error("an exception for a/xtest must not cover a/xtest/ytest")
	}
	if isTestSupport("a/xtest/ytest", map[string]bool{"a/xtest": true, "a/xtest/ytest": true}) {
		t.Error("two exceptions, one for each directory, cover both")
	}
}

// TestImportsAreReadWhateverTheirForm holds the reading of imports: the form of the declaration does not matter.
func TestImportsAreReadWhateverTheirForm(t *testing.T) {
	const header = "package app\n\n"
	cases := []struct {
		name string
		src  string
		want int // the number of problems about imports
	}{
		{"single", header + "import \"" + calltestImport + "\"\n", 1},
		{"grouped", header + "import (\n\t\"fmt\"\n\t\"" + calltestImport + "\"\n)\n", 1},
		{"aliased", header + "import ct \"" + calltestImport + "\"\n", 1},
		{"dot", header + "import . \"" + calltestImport + "\"\n", 1},
		{"blank", header + "import _ \"" + calltestImport + "\"\n", 1},
		{"raw string", header + "import `" + calltestImport + "`\n", 1},
		{"an escape in the path", header + "import \"" + modulePrefix + "common/call/call\\x74est\"\n", 1},
		{"an escape of the slash", header + "import \"" + modulePrefix + "common\\u002fcall/calltest\"\n", 1},
		{"two declarations, the same import", header + "import \"" + calltestImport + "\"\nimport x \"" + calltestImport + "\"\n", 1},
		{"a name and a dot and a blank, the same import", header + "import (\n\ta \"" + calltestImport + "\"\n\t. \"" + calltestImport + "\"\n\t_ \"" + calltestImport + "\"\n)\n", 1},
		{"a constraint that never holds", "//go:build ignore && !ignore\n\n" + header + "import \"" + calltestImport + "\"\n", 1},
		{"a constraint on a system that is not this one", "//go:build plan9 && arm\n\n" + header + "import \"" + calltestImport + "\"\n", 1},
		{"the old constraint form", "// +build ignore\n\n" + header + "import \"" + calltestImport + "\"\n", 1},
		{"a doc comment and a cgo preamble", header + "/*\n#include <stdio.h>\n*/\nimport \"C\"\n\nimport \"" + calltestImport + "\"\n", 1},
		{"a cgo import alone", header + "/*\n#include <stdio.h>\n*/\nimport \"C\"\n", 0},
		{"a trailing slash in the path", header + "import \"" + calltestImport + "/\"\n", 1},
		{"code that does not parse after the imports", header + "import \"" + calltestImport + "\"\n\nfunc ( {{{ \n", 1},
		{"the import only in a comment", header + "// import \"" + calltestImport + "\"\n/* import \"" + calltestImport + "\" */\n", 0},
		{"the import only in a string", header + "var s = \"" + calltestImport + "\"\n", 0},
		{"a package of this repository that is not test support", header + "import \"" + modulePrefix + "common/call\"\n", 0},
		{"the standard library", header + "import (\n\t\"testing\"\n\t\"net/http/httptest\"\n\t\"testing/iotest\"\n)\n", 0},
		{"another module with the same tail", header + "import \"github.com/other/atoom/common/call/calltest\"\n", 0},
		{"a module whose name starts like this one", header + "import \"github.com/truvity/atoomx/common/call/calltest\"\n", 0},
		{"the module path without a package", header + "import \"github.com/truvity/atoom\"\n", 0},
		{"the module path with a slash and nothing after it", header + "import \"" + modulePrefix + "\"\n", 0},
		{"no import", header, 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := problemsOf(t, map[string]string{
				"common/call/calltest/calltest.go": goFile("calltest", nil),
				"app/app.go":                       c.src,
			}, nil)
			if len(got) != c.want {
				t.Fatalf("want %d problems, got:\n%s", c.want, strings.Join(got, "\n"))
			}
			for _, p := range got {
				if !strings.HasPrefix(p, "app (go file app.go): imports common/call/calltest") {
					t.Errorf("a problem that does not name the importer and the import: %q", p)
				}
			}
		})
	}
}

// TestFilesThatCannotBeRead pins what a file without a package clause is: a problem, never a silent pass.
func TestFilesThatCannotBeRead(t *testing.T) {
	cases := []struct {
		name string
		src  string
	}{
		{"empty", ""},
		{"only a comment", "// nothing\n"},
		{"no package clause", "import \"" + calltestImport + "\"\n"},
		{"a broken import group", "package app\n\nimport (\n\t\"" + calltestImport + "\"\n"},
		{"an import path that is not a string", "package app\n\nimport 42\n"},
		{"a name for a package without a path", "package app\n\nimport x\n"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := problemsOf(t, map[string]string{
				"common/call/calltest/calltest.go": goFile("calltest", nil),
				"app/app.go":                       c.src,
			}, nil)
			if len(got) != 1 || !strings.HasPrefix(got[0], "app (go file app.go): cannot read its imports: ") {
				t.Fatalf("want one problem that the imports cannot be read, got:\n%s", strings.Join(got, "\n"))
			}
		})
	}
}

// TestFileNames holds which names make a file a file of a package for the rule.
func TestFileNames(t *testing.T) {
	bad := goFile("app", []string{"common/call/calltest"})
	cases := []struct {
		file string
		read bool
	}{
		{"app.go", true},
		{"test.go", true},
		{"app_test.go", false},
		{"app_test_test.go", false},
		{"_test.go", false},
		{"_app.go", false},
		{".app.go", false},
		{".go", false},
		{"app_linux_amd64.go", true},
		{"app_windows.go", true},
		{"app.go.orig", false},
		{"app.GO", false},
		{"app.gox", false},
		{"app go.go", true},
		{"app-test.go", true},
		{"apptest.go", true},
		{"app_Test.go", true},
	}
	for _, c := range cases {
		t.Run(c.file, func(t *testing.T) {
			got := problemsOf(t, map[string]string{
				"common/call/calltest/calltest.go": goFile("calltest", nil),
				"app/" + c.file:                    bad,
			}, nil)
			if c.read && len(got) != 1 {
				t.Fatalf("a file of a package that was not read: %v", got)
			}
			if !c.read && len(got) != 0 {
				t.Fatalf("a file that is not a file of a package was read: %v", got)
			}
		})
	}
	t.Run("a directory whose name ends in .go", func(t *testing.T) {
		got := problemsOf(t, map[string]string{
			"common/call/calltest/calltest.go": goFile("calltest", nil),
			"app/inner.go/app.go":              bad,
		}, nil)
		if len(got) != 1 || !strings.HasPrefix(got[0], "app/inner.go (go file app.go):") {
			t.Fatalf("got %v", got)
		}
	})
	t.Run("a directory of test files only is not a package", func(t *testing.T) {
		root := t.TempDir()
		writeTree(t, root, map[string]string{"app/app_test.go": bad, "app/other_test.go": bad})
		got, pkgs, err := checkTestSupport(root, nil)
		if err != nil || len(got) != 0 || len(pkgs) != 0 {
			t.Fatalf("problems %v, packages %v, error %v", got, pkgs, err)
		}
	})
}

// TestWalkSkips holds which directories the rule reads as importers.
func TestWalkSkips(t *testing.T) {
	bad := goFile("x", []string{"common/call/calltest"})
	root := t.TempDir()
	files := map[string]string{
		"common/call/calltest/calltest.go": goFile("calltest", nil),
		"read/store/x.go":                  bad, // an ordinary directory
		"toolsx/x.go":                      bad, // starts like tools, is not tools
		"tool/x.go":                        bad,
		"store/tools/x.go":                 bad, // only the tools directory of the root is tooling
		"vendor/example/x.go":              bad, // read: the go tool reads it
		"skipped/tools/x.go":               bad,
		"tools/x.go":                       bad, // not read
		"tools/deep/er/x.go":               bad, // not read
		"a/testdata/x.go":                  bad, // not read
		"a/testdata/b/x.go":                bad,
		"testdata/x.go":                    bad,
		".git/x.go":                        bad,
		".hidden/x.go":                     bad,
		"a/.hidden/b/x.go":                 bad,
		"_under/x.go":                      bad,
		"a/_under/b/x.go":                  bad,
		"a/.x.go":                          bad,
		".devbox/x.go":                     bad,
		".direnv/x.go":                     bad,
		"a/node_modules/x/x.go":            "package x\n", // not read, and never a package
	}
	wantDirs := []string{"common/call/calltest", "read/store", "skipped/tools", "store/tools", "tool", "toolsx", "vendor/example"}
	// The name of tools is compared as it is: Tools is a directory that is read. A filesystem that does not tell the two apart cannot hold both.
	if fsTellsCase(t) {
		files["Tools/x.go"] = bad
		wantDirs = append([]string{"Tools"}, wantDirs...)
	}
	writeTree(t, root, files)
	got, pkgs, err := checkTestSupport(root, nil)
	if err != nil {
		t.Fatal(err)
	}
	var dirs []string
	for _, p := range pkgs {
		dirs = append(dirs, p.Dir)
	}
	if !reflect.DeepEqual(dirs, wantDirs) {
		t.Fatalf("packages read: %v, want %v", dirs, wantDirs)
	}
	if len(got) != len(wantDirs)-1 {
		t.Fatalf("problems:\n%s", strings.Join(got, "\n"))
	}
	for _, p := range got {
		for _, skipped := range []string{"tools/", "testdata", ".hidden", "_under", ".git", ".devbox", ".direnv"} {
			if strings.HasPrefix(p, skipped) || strings.Contains(p, "/"+skipped) {
				t.Errorf("a skipped directory was read: %s", p)
			}
		}
	}
	// The packages come back sorted by directory, and a package lists its files sorted.
	if !sort.StringsAreSorted(dirs) {
		t.Errorf("the packages are not sorted: %v", dirs)
	}
}

func TestPackagesListTheirFilesSorted(t *testing.T) {
	root := t.TempDir()
	files := map[string]string{"p/c.go": "package p\n", "p/a.go": "package p\n", "p/b_test.go": "package p\n", "p/b.go": "package p\n"}
	want := []goPackage{{Dir: "p", Files: []string{"a.go", "b.go", "c.go"}}}
	// Upper case sorts before lower case. A filesystem that does not tell B.go from b.go cannot hold both.
	if fsTellsCase(t) {
		files["p/B.go"] = "package p\n"
		want = []goPackage{{Dir: "p", Files: []string{"B.go", "a.go", "b.go", "c.go"}}}
	}
	writeTree(t, root, files)
	_, pkgs, err := checkTestSupport(root, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(pkgs, want) {
		t.Fatalf("got %+v, want %+v", pkgs, want)
	}
}

func TestRootFilesAreReadAsThePackageOfTheRoot(t *testing.T) {
	got := problemsOf(t, map[string]string{
		"common/call/calltest/calltest.go": goFile("calltest", nil),
		"main.go":                          goFile("main", []string{"common/call/calltest"}),
	}, nil)
	want := []string{"." + " (go file main.go): imports common/call/calltest: test support is for _test.go files only"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

// TestExceptionLines holds the shapes a line of the exception file may take, through readDirs and the check.
func TestExceptionLines(t *testing.T) {
	tree := map[string]string{
		"key/pivattest/verify.go": goFile("pivattest", nil),
		"key/driver/driver.go":    goFile("driver", []string{"key/pivattest"}),
	}
	cases := []struct {
		name string
		file string
		want []string // the problems about the exception file, by prefix; the import of key/pivattest is a problem too when no line holds
		held bool     // the import of key/pivattest passes
	}{
		{"one clean line", "key/pivattest\n", nil, true},
		{"spaces around the line", "   key/pivattest \t\n", nil, true},
		{"a carriage return", "key/pivattest\r\n", nil, true},
		{"the same line twice", "key/pivattest\nkey/pivattest\n", nil, true},
		{"a comment and a blank line", "# why\n\n   # still a comment\nkey/pivattest\n", nil, true},
		{"no newline at the end", "key/pivattest", nil, true},
		{"a trailing slash", "key/pivattest/\n", []string{"key/pivattest/ (go test-support exception): not a directory below the root"}, false},
		{"a leading dot and slash", "./key/pivattest\n", []string{"./key/pivattest (go test-support exception): not a directory below the root"}, false},
		{"a leading slash", "/key/pivattest\n", []string{"/key/pivattest (go test-support exception): not a directory below the root"}, false},
		{"a double slash", "key//pivattest\n", []string{"key//pivattest (go test-support exception): not a directory below the root"}, false},
		{"a dot element", "key/./pivattest\n", []string{"key/./pivattest (go test-support exception): not a directory below the root"}, false},
		{"the root", ".\n", []string{". (go test-support exception): not a directory below the root"}, false},
		{"above the root", "../key/pivattest\n", []string{"../key/pivattest (go test-support exception): not a directory below the root"}, false},
		{"a comment after the path", "key/pivattest # attest\n", []string{"key/pivattest # attest (go test-support exception): no such directory"}, false},
		{"a directory that is not there", "key/pivattest\nkey/gonetest\n", []string{"key/gonetest (go test-support exception): no such directory"}, true},
		{"a name that does not end in test", "key/pivattest\nkey/driver\n", []string{"key/driver (go test-support exception): the name does not end in test, so the directory needs no exception"}, true},
		{"the name in upper case: it does not end in test", "key/pivattest\nkey/DRIVERTEST\n", []string{"key/DRIVERTEST (go test-support exception): the name does not end in test, so the directory needs no exception"}, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			root := t.TempDir()
			writeTree(t, root, tree)
			writeTree(t, root, map[string]string{"list.txt": c.file})
			exceptions, err := readDirs(filepath.Join(root, "list.txt"))
			if err != nil {
				t.Fatal(err)
			}
			got, _, err := checkTestSupport(root, exceptions)
			if err != nil {
				t.Fatal(err)
			}
			var exc, imp []string
			for _, p := range got {
				if strings.Contains(p, "(go test-support exception)") {
					exc = append(exc, p)
				} else {
					imp = append(imp, p)
				}
			}
			if !reflect.DeepEqual(exc, c.want) {
				t.Errorf("exception problems:\n%s\nwant:\n%s", strings.Join(exc, "\n"), strings.Join(c.want, "\n"))
			}
			if c.held && len(imp) != 0 {
				t.Errorf("the exception did not hold: %v", imp)
			}
			if !c.held && len(imp) != 1 {
				t.Errorf("want the import of key/pivattest refused without a usable line, got %v", imp)
			}
		})
	}
}

func TestExceptionForALinkOrAFile(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"key/realtest/x.go": goFile("realtest", nil),
		"key/filetest":      "a file\n",
	})
	if err := os.Symlink(filepath.Join(root, "key", "realtest"), filepath.Join(root, "key", "linktest")); err != nil {
		t.Skipf("no symbolic links here: %v", err)
	}
	got, _, err := checkTestSupport(root, map[string]bool{"key/linktest": true, "key/filetest": true, "key/realtest": true})
	if err != nil {
		t.Fatal(err)
	}
	// The link is a problem of its own, and an exception does not name it: it is no directory.
	want := []string{
		"key (go directory linktest): a link: the rule follows no link, so a directory is never one",
		"key/filetest (go test-support exception): no such directory",
		"key/linktest (go test-support exception): no such directory",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// TestExceptionForADirectoryWithoutGoFiles pins that a line needs a directory and no Go file in it.
func TestExceptionForADirectoryWithoutGoFiles(t *testing.T) {
	got := problemsOf(t, map[string]string{"key/emptytest/README": "x\n"}, map[string]bool{"key/emptytest": true})
	if len(got) != 0 {
		t.Fatalf("got %v", got)
	}
}

// TestProblemLines holds the text of the problems, their order and their number.
func TestProblemLines(t *testing.T) {
	files := map[string]string{
		"common/call/calltest/calltest.go":  goFile("calltest", nil),
		"blocks/token/tokentest/support.go": goFile("tokentest", nil),
		"a/a.go":                            goFile("a", []string{"common/call/calltest", "blocks/token/tokentest"}),
		"a/b/b.go":                          goFile("b", []string{"common/call/calltest"}),
		"a-b/b.go":                          goFile("b", []string{"common/call/calltest"}),
		"a/z.go":                            goFile("a", []string{"common/call/calltest"}),
		"a/my file.go":                      goFile("a", []string{"common/call/calltest"}),
		"a/é.go":                            goFile("a", []string{"common/call/calltest"}),
		"a/x'y\"z.go":                       goFile("a", []string{"common/call/calltest"}),
	}
	const tail = ": test support is for _test.go files only"
	want := []string{
		"a (go file a.go): imports blocks/token/tokentest" + tail,
		"a (go file a.go): imports common/call/calltest" + tail,
		"a (go file my file.go): imports common/call/calltest" + tail,
		"a (go file x'y\"z.go): imports common/call/calltest" + tail,
		"a (go file z.go): imports common/call/calltest" + tail,
		"a (go file é.go): imports common/call/calltest" + tail,
		"a-b (go file b.go): imports common/call/calltest" + tail,
		"a/b (go file b.go): imports common/call/calltest" + tail,
	}
	// Z.go sorts before a.go and z.go. A filesystem that does not tell Z.go from z.go cannot hold both.
	if fsTellsCase(t) {
		files["a/Z.go"] = goFile("a", []string{"common/call/calltest"})
		want = append(want, "a (go file Z.go): imports common/call/calltest"+tail)
	}
	sort.Strings(want)
	first := problemsOf(t, files, nil)
	if !reflect.DeepEqual(first, want) {
		t.Fatalf("got:\n%s\nwant:\n%s", strings.Join(first, "\n"), strings.Join(want, "\n"))
	}
	for i := 0; i < 5; i++ {
		if again := problemsOf(t, files, nil); !reflect.DeepEqual(again, first) {
			t.Fatalf("the order changed between runs:\n%s\n---\n%s", strings.Join(first, "\n"), strings.Join(again, "\n"))
		}
	}
	for _, p := range first {
		if strings.ContainsAny(p, "\n\r\x00") {
			t.Errorf("a problem that spans lines: %q", p)
		}
	}
}

// TestExceptionAndImportProblemsAreOneSortedList holds that the problems of the exception file and of the imports come as one list.
func TestExceptionAndImportProblemsAreOneSortedList(t *testing.T) {
	got := problemsOf(t, map[string]string{
		"common/call/calltest/calltest.go": goFile("calltest", nil),
		"zz/zz.go":                         goFile("zz", []string{"common/call/calltest"}),
		"aa/aa.go":                         goFile("aa", []string{"common/call/calltest"}),
		"key/pivattest/x.go":               goFile("pivattest", nil),
	}, map[string]bool{"key/pivattest": true, "key/gonetest": true, "zz/nothing": true})
	if !sort.StringsAreSorted(got) || len(got) != 4 {
		t.Fatalf("not one sorted list of four:\n%s", strings.Join(got, "\n"))
	}
}

// TestNothingReadIsNotAnError pins today's behaviour: a root that holds no Go file gives no problem and no error, with no package read.
// The count of the packages read is the only trace of it, and main prints that count.
func TestNothingReadIsNotAnError(t *testing.T) {
	cases := map[string]map[string]string{
		"an empty directory":           {},
		"no Go file":                   {"README.md": "x\n", "src/data.json": "{}\n"},
		"test files only":              {"a/a_test.go": goFile("a", []string{"common/call/calltest"})},
		"Go files in skipped places":   {"tools/x.go": goFile("x", nil), "testdata/x.go": goFile("x", nil), "_a/x.go": goFile("x", nil), ".a/x.go": goFile("x", nil)},
		"Go files that the tool skips": {"_x.go": goFile("x", nil), ".x.go": goFile("x", nil)},
	}
	for name, files := range cases {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			writeTree(t, root, files)
			got, pkgs, err := checkTestSupport(root, nil)
			if err != nil || len(got) != 0 || len(pkgs) != 0 {
				t.Fatalf("problems %v, packages %v, error %v", got, pkgs, err)
			}
			if countTestSupport(pkgs) != 0 {
				t.Fatal("test support counted where nothing was read")
			}
		})
	}
}

func TestAWrongRootIsAnError(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "no-such-directory")
	if got, pkgs, err := checkTestSupport(missing, nil); err == nil {
		t.Fatalf("a root that does not exist read without an error: problems %v, packages %v", got, pkgs)
	} else if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("want a not-exist error, got %v", err)
	}
}

func TestAnUnreadableDirectoryIsAnError(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]string{"a/a.go": goFile("a", nil), "locked/b.go": goFile("b", nil)})
	locked := filepath.Join(root, "locked")
	if err := os.Chmod(locked, 0o000); err != nil {
		t.Skipf("cannot change modes here: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(locked, 0o750) }) // #nosec G302 -- the directory is made readable again so that the test directory can be removed
	if _, err := os.ReadDir(locked); err == nil {
		t.Skip("a mode of 000 does not stop this user from reading")
	}
	if got, pkgs, err := checkTestSupport(root, nil); err == nil {
		t.Fatalf("a directory that cannot be read gave no error: problems %v, packages %v", got, pkgs)
	}
}

// TestALinkedDirectoryIsNotEntered holds that a link to a directory is refused and not followed: what it points to is read at its own
// place only, and the link is not a package of its own.
func TestALinkedDirectoryIsNotEntered(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"common/call/calltest/calltest.go": goFile("calltest", nil),
		"real/x.go":                        goFile("x", []string{"common/call/calltest"}),
	})
	if err := os.Symlink(filepath.Join(root, "real"), filepath.Join(root, "store")); err != nil {
		t.Skipf("no symbolic links here: %v", err)
	}
	got, pkgs, err := checkTestSupport(root, nil)
	if err != nil {
		t.Fatal(err)
	}
	var dirs []string
	for _, p := range pkgs {
		dirs = append(dirs, p.Dir)
	}
	want := []string{
		". (go directory store): a link: the rule follows no link, so a directory is never one",
		"real (go file x.go): imports common/call/calltest: test support is for _test.go files only",
	}
	if !reflect.DeepEqual(dirs, []string{"common/call/calltest", "real"}) || !reflect.DeepEqual(got, want) {
		t.Fatalf("packages %v, problems:\n%s", dirs, strings.Join(got, "\n"))
	}
}

// The tests of main start the test binary again: with mainEnv set, TestMainProcess runs main with the arguments after "--" and exits as
// main does. main reads the Go modules with the go tool; it reads no Rust crate when the tree has no Cargo.toml, so no Rust toolchain is
// needed.
const mainEnv = "ATOOM_ISOLATION_TEST_RUN_MAIN"

func TestMainProcess(t *testing.T) {
	if os.Getenv(mainEnv) != "1" {
		t.Skip("only as the child of runMain")
	}
	i := 0
	for i < len(os.Args) && os.Args[i] != "--" {
		i++
	}
	os.Args = append([]string{"isolation"}, os.Args[i+1:]...)
	main()
	os.Exit(0)
}

// runMain runs main with the arguments, in a child process, and returns what it wrote and its exit code.
func runMain(t *testing.T, args ...string) (stdout, stderr string, code int) {
	t.Helper()
	return runMainIn(t, "", args...)
}

// runMainIn is runMain with the working directory dir ("" for the one of the test).
func runMainIn(t *testing.T, dir string, args ...string) (stdout, stderr string, code int) {
	t.Helper()
	if _, err := exec.LookPath("go"); err != nil {
		t.Skipf("main reads the Go modules with the go tool: %v", err)
	}
	cmd := exec.Command(os.Args[0], append([]string{"-test.run=^TestMainProcess$", "--"}, args...)...) // #nosec G204 G702 -- the test binary itself
	cmd.Dir = dir
	var env []string
	for _, e := range os.Environ() {
		if !strings.HasPrefix(e, "GOWORK=") && !strings.HasPrefix(e, "GOFLAGS=") && !strings.HasPrefix(e, "GOTOOLCHAIN=") {
			env = append(env, e)
		}
	}
	cmd.Env = append(env, mainEnv+"=1", "GOWORK=", "GOFLAGS=", "GOTOOLCHAIN=local")
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	var exit *exec.ExitError
	switch {
	case err == nil:
	case errors.As(err, &exit):
		code = exit.ExitCode()
	default:
		t.Fatal(err)
	}
	return out.String(), errb.String(), code
}

// mainTree is a made-up repository that the tool reads without a Rust toolchain: one Go module, lib, and the files given.
func mainTree(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"go.work":          "go 1.21\n\nuse ./lib\n",
		"lib/go.mod":       "module " + modulePrefix + "lib\n\ngo 1.21\n",
		"lib/lib.go":       goFile("lib", nil),
		"lib/libtest/x.go": goFile("libtest", nil),
	})
	writeTree(t, root, files)
	return root
}

func TestMainClean(t *testing.T) {
	root := mainTree(t, nil)
	stdout, stderr, code := runMain(t, "-root", root)
	want := "isolation: 1 libraries (1 Go, 0 Rust), no problem; test support: 2 Go packages read, 1 of them test support\n"
	if code != 0 || stdout != want || stderr != "" {
		t.Fatalf("exit %d\nstdout %q\nstderr %q\nwant stdout %q", code, stdout, stderr, want)
	}
}

func TestMainReportsAndExits1(t *testing.T) {
	root := mainTree(t, map[string]string{
		"lib/lib.go":            goFile("lib", []string{"lib/libtest"}),
		"lib/more/more.go":      goFile("more", []string{"lib/libtest"}),
		"lib/libtest/x_test.go": goFile("libtest", nil),
	})
	stdout, stderr, code := runMain(t, "-root", root)
	if code != 1 || stdout != "" {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	want := "isolation: lib (go file lib.go): imports lib/libtest: test support is for _test.go files only\n" +
		"isolation: lib/more (go file more.go): imports lib/libtest: test support is for _test.go files only\n" +
		"isolation: 2 problem(s)\n"
	if stderr != want {
		t.Fatalf("stderr:\n%s\nwant:\n%s", stderr, want)
	}
}

// TestMainSortsProblemsOfAllRulesTogether holds that a problem of the test support rule comes in the one list with the problems of the
// other rules, sorted, each with the prefix.
func TestMainSortsProblemsOfAllRulesTogether(t *testing.T) {
	root := mainTree(t, map[string]string{
		"lib/lib.go":      goFile("lib", []string{"lib/libtest"}),
		"zzz/go.mod":      "module " + modulePrefix + "zzz\n\ngo 1.21\n",
		"zzz/zzz.go":      goFile("zzz", nil),
		"aaa/go.mod":      "module " + modulePrefix + "aaa\n\ngo 1.21\n",
		"aaa/aaa.go":      goFile("aaa", nil),
		"not-listed/x.go": "package x\n",
	})
	_, stderr, code := runMain(t, "-root", root)
	if code != 1 {
		t.Fatalf("exit %d, stderr %q", code, stderr)
	}
	lines := strings.Split(strings.TrimSuffix(stderr, "\n"), "\n")
	if len(lines) < 4 {
		t.Fatalf("want the test support problem, two lines of go.work and a count:\n%s", stderr)
	}
	body := lines[:len(lines)-1]
	for _, l := range body {
		if !strings.HasPrefix(l, "isolation: ") {
			t.Errorf("a line without the prefix: %q", l)
		}
	}
	if !sort.StringsAreSorted(body) {
		t.Errorf("the problems are not sorted:\n%s", strings.Join(body, "\n"))
	}
	var support, work int
	for _, l := range body {
		if strings.Contains(l, "imports lib/libtest") {
			support++
		}
		if strings.Contains(l, "go.work does not list") {
			work++
		}
	}
	if support != 1 || work != 2 {
		t.Errorf("want one problem of test support and two of go.work, got %d and %d:\n%s", support, work, stderr)
	}
	if last := lines[len(lines)-1]; last != "isolation: "+strconv.Itoa(len(body))+" problem(s)" {
		t.Errorf("the last line is %q for %d problems", last, len(body))
	}
}

func TestMainExceptionFile(t *testing.T) {
	root2 := mainTree(t, map[string]string{
		"lib/attesttest/a.go": goFile("attesttest", nil),
		"lib/lib.go":          goFile("lib", []string{"lib/attesttest"}),
		"lib/lines.txt":       "# the directory\nlib/attesttest\n",
		"other.txt":           "\n",
	})
	t.Run("the default file is missing: an empty list", func(t *testing.T) {
		_, stderr, code := runMain(t, "-root", root2)
		if code != 1 || !strings.Contains(stderr, "isolation: lib (go file lib.go): imports lib/attesttest:") {
			t.Fatalf("exit %d: %s", code, stderr)
		}
	})
	t.Run("the flag names a file below the root", func(t *testing.T) {
		stdout, stderr, code := runMain(t, "-root", root2, "-not-test-support", "lib/lines.txt")
		if code != 0 || !strings.Contains(stdout, "no problem") || stderr != "" {
			t.Fatalf("exit %d: %q %q", code, stdout, stderr)
		}
	})
	t.Run("the flag names a missing file: an empty list", func(t *testing.T) {
		_, stderr, code := runMain(t, "-root", root2, "-not-test-support", "no/such/file.txt")
		if code != 1 || !strings.Contains(stderr, "imports lib/attesttest") {
			t.Fatalf("exit %d: %s", code, stderr)
		}
	})
	t.Run("a line that names no directory is a problem", func(t *testing.T) {
		writeTree(t, root2, map[string]string{"bad.txt": "lib/attesttest\nlib/gonetest\n"})
		_, stderr, code := runMain(t, "-root", root2, "-not-test-support", "bad.txt")
		want := "isolation: lib/gonetest (go test-support exception): no such directory\nisolation: 1 problem(s)\n"
		if code != 1 || stderr != want {
			t.Fatalf("exit %d: %q", code, stderr)
		}
	})
	t.Run("the exception file cannot be read", func(t *testing.T) {
		// A directory where the file should be: opening works, reading fails.
		_, stderr, code := runMain(t, "-root", root2, "-not-test-support", "lib")
		if code != 2 || !strings.HasPrefix(stderr, "isolation: ") {
			t.Fatalf("exit %d: %q", code, stderr)
		}
	})
}

func TestMainWrongRootExits2(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "nowhere")
	stdout, stderr, code := runMain(t, "-root", missing)
	if code != 2 || stdout != "" || !strings.HasPrefix(stderr, "isolation: ") || strings.Count(stderr, "\n") != 1 {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
}

// TestMainSaysHowManyPackagesItRead pins what a tree with no Go package prints: the run is clean, and the count is the only sign that
// nothing was read for the rule.
func TestMainSaysHowManyPackagesItRead(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]string{"go.work": "go 1.21\n"})
	stdout, stderr, code := runMain(t, "-root", root)
	want := "isolation: 0 libraries (0 Go, 0 Rust), no problem; test support: 0 Go packages read, 0 of them test support\n"
	if code != 0 || stdout != want || stderr != "" {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
}

// TestTestSupportOfThisRepositoryAgain holds two things about the real tree that testsupport_test.go does not: every directory whose name
// ends in "test" is test support or is in the exception file, and no more; and every line of the exception file is imported by a package
// that is not test support, so a dead line is noticed.
func TestTestSupportOfThisRepositoryAgain(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "go.work")); err != nil {
		t.Skipf("not in the repository: %v", err)
	}
	file := filepath.Join(root, "tools", "isolation", "not-test-support.txt")
	exceptions, err := readDirs(file)
	if err != nil {
		t.Fatal(err)
	}
	pkgs, err := readGoPackages(root, exceptions)
	if err != nil {
		t.Fatal(err)
	}
	read := map[string]goPackage{}
	for _, p := range pkgs {
		read[p.Dir] = p
	}

	// Every directory that the walk enters and whose name ends in "test" is test support, or is excepted, and an excepted one is not.
	var ending int
	err = filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if p != root && skipGoDir(rel, d.Name()) {
			return filepath.SkipDir
		}
		if !strings.HasSuffix(d.Name(), "test") {
			return nil
		}
		ending++
		if got, want := isTestSupport(rel, exceptions), !exceptions[rel]; got != want {
			t.Errorf("%s: test support %v, but excepted %v", rel, got, exceptions[rel])
		}
		if pkg, ok := read[rel]; ok && pkg.TestSupport == exceptions[rel] {
			t.Errorf("%s: read as a package with test support %v and excepted %v", rel, pkg.TestSupport, exceptions[rel])
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if ending == 0 {
		t.Fatal("no directory whose name ends in test: the walk read nothing")
	}

	// Every exception is imported by at least one package that is not test support.
	imported := map[string]bool{}
	for _, pkg := range pkgs {
		if pkg.TestSupport {
			continue
		}
		for _, name := range pkg.Files {
			deps, err := repoImports(filepath.Join(root, filepath.FromSlash(pkg.Dir), name))
			if err != nil {
				t.Fatal(err)
			}
			for _, dep := range deps {
				imported[dep] = true
			}
		}
	}
	for dir := range exceptions {
		if !imported[dir] {
			t.Errorf("%s: a line of the exception file that no package that is not test support imports; remove it", dir)
		}
	}

	// The reason is written beside each line: a comment line directly above it.
	data, err := os.ReadFile(file) // #nosec G304 -- a file of this repository
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(string(data), "\n")
	for i, l := range lines {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		if i == 0 || !strings.HasPrefix(strings.TrimSpace(lines[i-1]), "#") {
			t.Errorf("line %d, %q: write the reason in a comment line directly above it", i+1, l)
		}
	}
}
