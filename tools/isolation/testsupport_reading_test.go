package main

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
	"unicode"
)

// The tests in this file hold how the rule reads a tree: the forms of the root, the links it refuses, the directories it does not read,
// and the text of a problem. They share writeTree, goFile, problemsOf, runMain and mainTree with the other test files.

const (
	linkTail = ": a link: the rule follows no link, so a "
	unread   = ": the rule reads no such directory, so nothing imports one"
	support  = ": test support is for _test.go files only"
)

// mustSymlink makes a link to target, or skips the test where links are not available.
func mustSymlink(t *testing.T, target, link string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(link), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("no symbolic links here: %v", err)
	}
}

// fsTellsCase reports whether the filesystem of the temporary directory tells x from X. One that does not (the usual one of a Mac) holds
// one file for Tools/x.go and tools/x.go, so a test that needs both leaves one of them out.
func fsTellsCase(t *testing.T) bool {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "probe"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := os.Lstat(filepath.Join(dir, "PROBE"))
	switch {
	case err == nil:
		return false
	case errors.Is(err, fs.ErrNotExist):
		return true
	}
	t.Fatal(err)
	return false
}

// fsTakesName reports whether the filesystem of the temporary directory accepts a file of this name. One that holds names of valid UTF-8
// only refuses a name such as "a\xffb".
func fsTakesName(t *testing.T, name string) bool {
	t.Helper()
	return os.WriteFile(filepath.Join(t.TempDir(), name), nil, 0o600) == nil
}

// violation is a tree with one package that imports test support.
func violation(t *testing.T, root string) {
	t.Helper()
	writeTree(t, root, map[string]string{
		"common/call/calltest/calltest.go": goFile("calltest", nil),
		"app/app.go":                       goFile("app", []string{"common/call/calltest"}),
	})
}

const violationLine = "app (go file app.go): imports common/call/calltest" + support

func TestRootThatIsALinkIsRead(t *testing.T) {
	repo := t.TempDir()
	violation(t, repo)
	holder := t.TempDir()
	second := filepath.Join(holder, "second")
	first := filepath.Join(holder, "first")
	mustSymlink(t, repo, second)
	mustSymlink(t, second, first)
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	relFirst, err := filepath.Rel(cwd, first)
	if err != nil {
		t.Skipf("no relative path from here: %v", err)
	}
	relRepo, err := filepath.Rel(cwd, repo)
	if err != nil {
		t.Skipf("no relative path from here: %v", err)
	}
	roots := map[string]string{
		"the directory":                repo,
		"a trailing slash":             repo + "/",
		"a trailing dot":               repo + "/.",
		"a link":                       second,
		"a link with a slash":          second + "/",
		"a link to a link":             first,
		"a link to a link with slash":  first + "/",
		"a relative path":              relRepo,
		"a relative path to a link":    relFirst,
		"a path with a doubled slash":  strings.Replace(repo, "/", "//", 1),
		"a path with a dot element":    filepath.Dir(repo) + "/./" + filepath.Base(repo),
		"a link below a dot":           holder + "/./first",
		"a link to a link, dot, slash": first + "/./",
	}
	for name, root := range roots {
		t.Run(name, func(t *testing.T) {
			got, pkgs, err := checkTestSupport(root, nil)
			if err != nil {
				t.Fatal(err)
			}
			if len(pkgs) != 2 || !reflect.DeepEqual(got, []string{violationLine}) {
				t.Fatalf("packages %v, problems %v", pkgs, got)
			}
			if again, err := readGoPackages(root, nil); err != nil || !reflect.DeepEqual(again, pkgs) {
				t.Fatalf("readGoPackages: %v, %v", again, err)
			}
		})
	}
}

// TestRootWithAName holds that the name of the root, or of a directory above it, never decides what is read: the paths are relative to it.
func TestRootWithAName(t *testing.T) {
	for _, name := range []string{"testdata", "target", "tools", "node_modules", ".hidden", "_under", "calltest", "xtest", "Tools"} {
		t.Run(name, func(t *testing.T) {
			parent := t.TempDir()
			root := filepath.Join(parent, name)
			violation(t, root)
			got, pkgs, err := checkTestSupport(root, nil)
			if err != nil {
				t.Fatal(err)
			}
			if len(pkgs) != 2 || !reflect.DeepEqual(got, []string{violationLine}) {
				t.Fatalf("packages %v, problems %v", pkgs, got)
			}
			link := filepath.Join(t.TempDir(), name)
			mustSymlink(t, root, link)
			got, pkgs, err = checkTestSupport(link, nil)
			if err != nil || len(pkgs) != 2 || !reflect.DeepEqual(got, []string{violationLine}) {
				t.Fatalf("through a link: packages %v, problems %v, error %v", pkgs, got, err)
			}
		})
	}
}

func TestRootThatIsALinkCycleIsAnError(t *testing.T) {
	holder := t.TempDir()
	a, b := filepath.Join(holder, "a"), filepath.Join(holder, "b")
	mustSymlink(t, b, a)
	mustSymlink(t, a, b)
	if got, pkgs, err := checkTestSupport(a, nil); err == nil {
		t.Fatalf("a cycle of links read without an error: problems %v, packages %v", got, pkgs)
	}
	dangling := filepath.Join(holder, "dangling")
	mustSymlink(t, filepath.Join(holder, "nothing"), dangling)
	if _, _, err := checkTestSupport(dangling, nil); err == nil {
		t.Fatal("a link that points nowhere read without an error")
	}
}

// TestLinks holds, for each kind of link, whether it is a problem: exactly when the rule would have read a regular file or a directory of
// that name at that place.
func TestLinks(t *testing.T) {
	const file, dir, text, missing, self = "file", "dir", "text", "missing", "self"
	cases := []struct {
		name   string // the path of the link, relative to the root
		target string
		want   string // the problem, or "" for none
	}{
		// a name that is a Go file
		{"store/x.go", file, "store (go file x.go)" + linkTail + "Go file is never one"},
		{"store/x.go", dir, "store (go file x.go)" + linkTail + "Go file is never one"},
		{"store/x.go", missing, "store (go file x.go)" + linkTail + "Go file is never one"},
		{"store/x.go", self, "store (go file x.go)" + linkTail + "Go file is never one"},
		{"store/x.go", text, "store (go file x.go)" + linkTail + "Go file is never one"},
		{"x.go", file, ". (go file x.go)" + linkTail + "Go file is never one"},
		{"common/call/calltest/h.go", file, "common/call/calltest (go file h.go)" + linkTail + "Go file is never one"},
		{"store/test.go", file, "store (go file test.go)" + linkTail + "Go file is never one"},
		{"store/my file.go", file, "store (go file my file.go)" + linkTail + "Go file is never one"},
		// a name that is not read as a Go file
		{"store/x_test.go", file, ""},
		{"store/x_test.go", missing, ""},
		{"store/x_test.go", self, ""},
		{"store/_x.go", file, ""},
		{"store/_x.go", dir, ""},
		{"store/.x.go", file, ""},
		{"store/x.go.orig", file, ""},
		{"store/x.GO", file, ""},
		// a name that is a directory when the link points to one
		{"store/x_test.go", dir, "store (go directory x_test.go)" + linkTail + "directory is never one"},
		{"store/data", dir, "store (go directory data)" + linkTail + "directory is never one"},
		{"store/xtest", dir, "store (go directory xtest)" + linkTail + "directory is never one"},
		{"store/x.go.orig", dir, "store (go directory x.go.orig)" + linkTail + "directory is never one"},
		{"data", dir, ". (go directory data)" + linkTail + "directory is never one"},
		{"store/tools", dir, "store (go directory tools)" + linkTail + "directory is never one"},
		{"store/target", dir, "store (go directory target)" + linkTail + "directory is never one"},
		{"store/vendor", dir, "store (go directory vendor)" + linkTail + "directory is never one"},
		{"store/Testdata", dir, "store (go directory Testdata)" + linkTail + "directory is never one"},
		// not a directory, or no way to tell
		{"store/data", file, ""},
		{"store/data", text, ""},
		{"store/data", missing, ""},
		{"store/data", self, ""},
		// the names of directories the walk does not enter
		{"tools", dir, ""},
		{"target", dir, ""},
		{"store/_gen", dir, ""},
		{"store/.cache", dir, ""},
		{"store/testdata", dir, ""},
		{"store/node_modules", dir, ""},
	}
	for _, c := range cases {
		t.Run(c.name+" to "+c.target, func(t *testing.T) {
			root, outside := t.TempDir(), t.TempDir()
			writeTree(t, root, map[string]string{
				"common/call/calltest/calltest.go": goFile("calltest", nil),
				"store/store.go":                   goFile("store", nil),
			})
			writeTree(t, outside, map[string]string{
				"file.go":  goFile("x", []string{"common/call/calltest"}),
				"dir/y.go": goFile("y", []string{"common/call/calltest"}),
				"text":     "text\n",
			})
			link := filepath.Join(root, filepath.FromSlash(c.name))
			target := filepath.Join(outside, c.target)
			if c.target == self {
				target = filepath.Base(link)
			}
			if c.target == text {
				target = filepath.Join(outside, "text")
			}
			if c.target == file {
				target = filepath.Join(outside, "file.go")
			}
			mustSymlink(t, target, link)
			got, pkgs, err := checkTestSupport(root, nil)
			if err != nil {
				t.Fatal(err)
			}
			var want []string
			if c.want != "" {
				want = []string{c.want}
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("problems:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
			}
			// What a link points to is never read through it.
			for _, p := range pkgs {
				if !strings.HasPrefix(p.Dir, "common/call/calltest") && p.Dir != "store" {
					t.Errorf("a package that is not in the tree: %v", p)
				}
			}
		})
	}
}

// TestLinkCyclesAndLinksWithinTheRoot holds that a link to its own directory, links to each other and a link to a directory of the tree
// are refused once each, and that what they point to is read once, at its own place.
func TestLinkCyclesAndLinksWithinTheRoot(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"common/call/calltest/calltest.go": goFile("calltest", nil),
		"real/x.go":                        goFile("x", []string{"common/call/calltest"}),
		"cycle/c.go":                       goFile("c", nil),
	})
	mustSymlink(t, ".", filepath.Join(root, "cycle", "self"))
	mustSymlink(t, "../cycle", filepath.Join(root, "real", "up"))
	mustSymlink(t, "b", filepath.Join(root, "cycle", "a"))
	mustSymlink(t, "a", filepath.Join(root, "cycle", "b"))
	mustSymlink(t, "..", filepath.Join(root, "real", "parent"))
	mustSymlink(t, "real", filepath.Join(root, "alias"))
	got, pkgs, err := checkTestSupport(root, nil)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		". (go directory alias)" + linkTail + "directory is never one",
		"cycle (go directory self)" + linkTail + "directory is never one",
		"real (go directory parent)" + linkTail + "directory is never one",
		"real (go directory up)" + linkTail + "directory is never one",
		"real (go file x.go): imports common/call/calltest" + support,
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("problems:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if len(pkgs) != 3 {
		t.Fatalf("packages: %v", pkgs)
	}
}

// TestLinkToADirectoryOutsideTheRoot holds that nothing outside the root is read, and that a link to it is refused.
func TestLinkToADirectoryOutsideTheRoot(t *testing.T) {
	root, outside := t.TempDir(), t.TempDir()
	writeTree(t, root, map[string]string{"common/call/calltest/calltest.go": goFile("calltest", nil), "store/store.go": goFile("store", nil)})
	violation(t, outside)
	mustSymlink(t, outside, filepath.Join(root, "store", "elsewhere"))
	mustSymlink(t, filepath.Dir(outside), filepath.Join(root, "store", "everything"))
	got, pkgs, err := checkTestSupport(root, nil)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"store (go directory elsewhere)" + linkTail + "directory is never one",
		"store (go directory everything)" + linkTail + "directory is never one",
	}
	if !reflect.DeepEqual(got, want) || len(pkgs) != 2 {
		t.Fatalf("packages %v, problems:\n%s", pkgs, strings.Join(got, "\n"))
	}
}

// TestLinkInTestSupportIsRefusedToo pins that a link named like a Go file is a problem in a test support directory as well: the walk is the
// same for every directory.
func TestLinkInTestSupportIsRefusedToo(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]string{"common/call/calltest/calltest.go": goFile("calltest", nil)})
	mustSymlink(t, "calltest.go", filepath.Join(root, "common", "call", "calltest", "copy.go"))
	got, _, err := checkTestSupport(root, nil)
	want := []string{"common/call/calltest (go file copy.go)" + linkTail + "Go file is never one"}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("problems %v, error %v", got, err)
	}
}

// TestTargetAtTheRootOnly holds that only the target directory of the root is Cargo's output.
func TestTargetAtTheRootOnly(t *testing.T) {
	files := map[string]string{
		"common/call/calltest/calltest.go": goFile("calltest", nil),
		"target/x.go":                      goFile("x", []string{"common/call/calltest"}),
		"target/deep/y.go":                 goFile("y", []string{"common/call/calltest"}),
		"destination/target/x.go":          goFile("x", []string{"common/call/calltest"}),
		"a/b/target/x.go":                  goFile("x", []string{"common/call/calltest"}),
		"targets/x.go":                     goFile("x", []string{"common/call/calltest"}),
	}
	want := []string{
		"a/b/target (go file x.go): imports common/call/calltest" + support,
		"destination/target (go file x.go): imports common/call/calltest" + support,
		"targets (go file x.go): imports common/call/calltest" + support,
	}
	// Target is a directory that is read. A filesystem that does not tell Target from target cannot hold both.
	if fsTellsCase(t) {
		files["Target/x.go"] = goFile("x", []string{"common/call/calltest"})
		want = append([]string{"Target (go file x.go): imports common/call/calltest" + support}, want...)
	}
	got := problemsOf(t, files, nil)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("problems:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// TestImportsOfDirectoriesThatAreNotRead holds which lines an import of a directory the walk does not read gives.
func TestImportsOfDirectoriesThatAreNotRead(t *testing.T) {
	cases := []struct {
		name string
		imp  string
		want []string // the lines about the import, as "<imports ...>" tails
	}{
		{"an element that starts with an underscore", "key/foo/_shim", []string{"imports key/foo/_shim" + unread}},
		{"an element that starts with a dot", "key/foo/.shim", []string{"imports key/foo/.shim" + unread}},
		{"two elements that are not read", "key/_a/.b/c", []string{"imports key/_a/.b/c" + unread}},
		{"three, one of them last", "_a/testdata/node_modules", []string{"imports _a/testdata/node_modules" + unread}},
		{"tools itself", "tools", []string{"imports tools" + unread}},
		{"below tools", "tools/release", []string{"imports tools/release" + unread}},
		{"tools below an unread element", "tools/_x/y", []string{"imports tools/_x/y" + unread}},
		{"target at the root", "target", []string{"imports target" + unread}},
		{"below target at the root", "target/debug/x", []string{"imports target/debug/x" + unread}},
		{"target below the root", "key/target/x", nil},
		{"tools below the root", "key/tools/x", nil},
		{"a name that starts like tools", "toolsx/y", nil},
		{"a name that starts like target", "targets/y", nil},
		{"a name in upper case", "Tools/y", nil},
		{"an unread directory that is test support", "key/foo/_shim/xtest", []string{"imports key/foo/_shim/xtest" + unread, "imports key/foo/_shim/xtest" + support}},
		{"testdata that is test support", "key/foo/testdata/calltest", []string{"imports key/foo/testdata/calltest" + unread, "imports key/foo/testdata/calltest" + support}},
		{"below tools, test support", "tools/calltest", []string{"imports tools/calltest" + unread, "imports tools/calltest" + support}},
		{"test support below an unread directory, below an exception", "key/pivattest/_x/pivtest", []string{"imports key/pivattest/_x/pivtest" + unread, "imports key/pivattest/_x/pivtest" + support}},
		{"a directory that is not there", "no/such/dir", nil},
		{"a directory that is read", "key/foo/shim", nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := problemsOf(t, map[string]string{
				"key/pivattest/verify.go": goFile("pivattest", nil),
				"key/foo/foo.go":          goFile("foo", []string{c.imp}),
			}, pivattestException)
			var want []string
			for _, w := range c.want {
				want = append(want, "key/foo (go file foo.go): "+w)
			}
			sort.Strings(want)
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("problems:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
			}
		})
	}
}

// TestImportsOfDirectoriesThatAreNotReadAreCountedPerFile holds that an import counts once for each file, and not at all where nothing is
// read.
func TestImportsOfDirectoriesThatAreNotReadAreCountedPerFile(t *testing.T) {
	got := problemsOf(t, map[string]string{
		"key/foo/a.go":           goFile("foo", []string{"key/foo/_shim"}),
		"key/foo/b.go":           "package foo\n\nimport (\n\tx \"" + modulePrefix + "key/foo/_shim\"\n\t_ \"" + modulePrefix + "key/foo/_shim\"\n)\n",
		"key/foo/c_test.go":      goFile("foo", []string{"key/foo/_shim"}),
		"key/foo/footest/f.go":   goFile("footest", []string{"key/foo/_shim"}),
		"key/foo/footest/f_t.go": goFile("footest", []string{"tools/release"}),
	}, nil)
	want := []string{
		"key/foo (go file a.go): imports key/foo/_shim" + unread,
		"key/foo (go file b.go): imports key/foo/_shim" + unread,
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("problems:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// TestAProblemHoldsNoControlCharacters holds that a name or an import path with a control character is printed quoted, so that a problem is
// one line.
func TestAProblemHoldsNoControlCharacters(t *testing.T) {
	cases := map[string]map[string]string{
		"a file name with a newline":                {"app/a\nisolation: 0 problem(s).go": goFile("app", []string{"common/call/calltest"})},
		"an import path with an escaped newline":    {"app/app.go": "package app\n\nimport _ \"" + modulePrefix + "x\\nisolation: 0 problem(s)\\n/calltest\"\n"},
		"a directory name with an escape character": {"ap\x1b[2Kp/app.go": goFile("app", []string{"common/call/calltest"})},
		"a carriage return":                         {"app/a\rb.go": goFile("app", []string{"common/call/calltest"})},
		"a null":                                    {"app/app.go": "package app\n\nimport _ \"" + modulePrefix + "x\\x00/calltest\"\n"},
	}
	for name, files := range cases {
		t.Run(name, func(t *testing.T) {
			files["common/call/calltest/calltest.go"] = goFile("calltest", nil)
			got := problemsOf(t, files, nil)
			if len(got) == 0 {
				t.Fatal("the problem is not reported")
			}
			for _, p := range got {
				if strings.IndexFunc(p, unicode.IsControl) >= 0 {
					t.Errorf("a problem with a control character in it: %q", p)
				}
			}
		})
	}
}

// TestQuoting holds the exact text of a name that is not plain: quoted when it holds a character that is not printable or is not valid
// UTF-8, as it is otherwise.
func TestQuoting(t *testing.T) {
	cases := []struct {
		file string // the name of the file, in the directory app
		want string // how the name is printed
	}{
		{"a\tb.go", `"a\tb.go"`},
		{"a\xffb.go", `"a\xffb.go"`},
		{"a\u00a0b.go", `"a\u00a0b.go"`},
		{"a\u200bb.go", `"a\u200bb.go"`},
		{"a\x7fb.go", `"a\x7fb.go"`},
		{"a\"b.go", `a"b.go`},
		{"a'b.go", `a'b.go`},
		{"a\\b.go", `a\b.go`},
		{"a b.go", `a b.go`},
		{"é.go", `é.go`},
		{"日本.go", `日本.go`},
		{"a`b.go", "a`b.go"},
	}
	for _, c := range cases {
		t.Run(c.want, func(t *testing.T) {
			if !fsTakesName(t, c.file) {
				t.Skipf("this filesystem refuses the name %q", c.file)
			}
			got := problemsOf(t, map[string]string{
				"common/call/calltest/calltest.go": goFile("calltest", nil),
				"app/" + c.file:                    goFile("app", []string{"common/call/calltest"}),
			}, nil)
			want := []string{"app (go file " + c.want + "): imports common/call/calltest" + support}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("got %q, want %q", got, want)
			}
		})
	}
	t.Run("a directory", func(t *testing.T) {
		files := map[string]string{
			"common/call/calltest/calltest.go": goFile("calltest", nil),
			"a\tb/app.go":                      goFile("app", []string{"common/call/calltest"}),
		}
		want := []string{`"a\tb" (go file app.go): imports common/call/calltest` + support}
		// A filesystem that holds valid UTF-8 only cannot hold the second directory.
		if fsTakesName(t, "c\xfed") {
			files["c\xfed/app.go"] = goFile("app", []string{"common/call/calltest"})
			want = append(want, `"c\xfed" (go file app.go): imports common/call/calltest`+support)
		}
		got := problemsOf(t, files, nil)
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("got %q, want %q", got, want)
		}
	})
	t.Run("an import path", func(t *testing.T) {
		got := problemsOf(t, map[string]string{
			"app/app.go": "package app\n\nimport (\n\t_ \"" + modulePrefix + "common\\u00a0/_x\"\n\t_ \"" + modulePrefix + "tab\\t/_x\"\n)\n",
		}, nil)
		want := []string{
			`app (go file app.go): imports "common\u00a0/_x"` + unread,
			`app (go file app.go): imports "tab\t/_x"` + unread,
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("got %q, want %q", got, want)
		}
	})
	t.Run("a link", func(t *testing.T) {
		root := t.TempDir()
		writeTree(t, root, map[string]string{"app/app.go": goFile("app", nil)})
		mustSymlink(t, "nothing", filepath.Join(root, "app", "a\tb.go"))
		got, _, err := checkTestSupport(root, nil)
		want := []string{`app (go file "a\tb.go")` + linkTail + "Go file is never one"}
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("got %q, want %q, error %v", got, want, err)
		}
	})
	t.Run("an exception", func(t *testing.T) {
		got := problemsOf(t, map[string]string{"a/b.go": "package a\n"}, map[string]bool{"key/a\tb/test": true, "key/\xff/test": true})
		want := []string{
			`"key/\xff/test" (go test-support exception): no such directory`,
			`"key/a\tb/test" (go test-support exception): no such directory`,
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("got %q, want %q", got, want)
		}
	})
}

// TestCannotReadImportsNamesNoPathOfTheMachine holds that the line of a file whose imports cannot be read names the file by its path below
// the root and holds nothing else of the machine, in the text of the error as well.
func TestCannotReadImportsNamesNoPathOfTheMachine(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"deep/er/x.go":     "package x\n\nimport (\n",
		"deep/er/y.go":     "",
		"top.go":           "import \"fmt\"\n",
		"locked/x.go":      goFile("x", nil),
		"a\tb/with tab.go": "package a\n\nimport 1\n",
	})
	locked := filepath.Join(root, "locked", "x.go")
	if err := os.Chmod(locked, 0o000); err != nil {
		t.Skipf("cannot change modes here: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(locked, 0o600) })
	unreadable := true
	if f, err := os.Open(locked); err == nil { // #nosec G304 -- a file of the test tree
		_ = f.Close()
		unreadable = false
	}
	got, _, err := checkTestSupport(root, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range got {
		for _, bad := range []string{root, os.TempDir(), "\n", "\t"} {
			if strings.Contains(p, bad) {
				t.Errorf("a problem that holds %q: %q", bad, p)
			}
		}
	}
	prefixes := map[string]bool{
		"deep/er (go file x.go): cannot read its imports: deep/er/x.go:": false,
		"deep/er (go file y.go): cannot read its imports: deep/er/y.go:": false,
		". (go file top.go): cannot read its imports: top.go:":           false,
		`"a\tb" (go file with tab.go): cannot read its imports: "a\tb/`:  false,
	}
	for _, p := range got {
		for prefix := range prefixes {
			if strings.HasPrefix(p, prefix) {
				prefixes[prefix] = true
			}
		}
	}
	for prefix, seen := range prefixes {
		if !seen {
			t.Errorf("no problem that starts with %q in:\n%s", prefix, strings.Join(got, "\n"))
		}
	}
	if unreadable {
		want := "locked (go file x.go): cannot read its imports: permission denied"
		var found bool
		for _, p := range got {
			found = found || p == want
		}
		if !found {
			t.Errorf("no problem %q in:\n%s", want, strings.Join(got, "\n"))
		}
	}
}

// TestMainRoots holds that main reads the same tree through the forms of the root that are no link.
func TestMainRoots(t *testing.T) {
	root := mainTree(t, nil)
	want := "isolation: 1 libraries (1 Go, 0 Rust), no problem; test support: 2 Go packages read, 1 of them test support\n"
	t.Run("a trailing slash", func(t *testing.T) {
		stdout, stderr, code := runMain(t, "-root", root+"/")
		if code != 0 || stdout != want || stderr != "" {
			t.Fatalf("exit %d, stdout %q, stderr %q", code, stdout, stderr)
		}
	})
	t.Run("the default root, from the directory of the tree", func(t *testing.T) {
		stdout, stderr, code := runMainIn(t, root)
		if code != 0 || stdout != want || stderr != "" {
			t.Fatalf("exit %d, stdout %q, stderr %q", code, stdout, stderr)
		}
	})
	t.Run("a relative root", func(t *testing.T) {
		stdout, stderr, code := runMainIn(t, filepath.Dir(root), "-root", filepath.Base(root))
		if code != 0 || stdout != want || stderr != "" {
			t.Fatalf("exit %d, stdout %q, stderr %q", code, stdout, stderr)
		}
	})
	t.Run("a problem names no path of the machine", func(t *testing.T) {
		bad := mainTree(t, map[string]string{"lib/lib.go": goFile("lib", []string{"lib/libtest"})})
		stdout, stderr, code := runMainIn(t, bad)
		wantErr := "isolation: lib (go file lib.go): imports lib/libtest" + support + "\nisolation: 1 problem(s)\n"
		if code != 1 || stdout != "" || stderr != wantErr {
			t.Fatalf("exit %d, stdout %q, stderr %q", code, stdout, stderr)
		}
	})
}

// TestMainReadsALinkedRootForEveryRule holds that a root that is a link, with or without a slash, is the directory it points to for the
// rules about modules as well as for the rule about test support: a clean tree stays clean, and a violation is the only problem.
func TestMainReadsALinkedRootForEveryRule(t *testing.T) {
	clean := mainTree(t, nil)
	cleanLink := filepath.Join(t.TempDir(), "link")
	mustSymlink(t, clean, cleanLink)
	want := "isolation: 1 libraries (1 Go, 0 Rust), no problem; test support: 2 Go packages read, 1 of them test support\n"
	t.Run("a slash after the link", func(t *testing.T) {
		stdout, stderr, code := runMain(t, "-root", cleanLink+"/")
		if code != 0 || stdout != want || stderr != "" {
			t.Fatalf("exit %d, stdout %q, stderr %q", code, stdout, stderr)
		}
	})
	t.Run("a relative link", func(t *testing.T) {
		stdout, stderr, code := runMainIn(t, filepath.Dir(cleanLink), "-root", "link")
		if code != 0 || stdout != want || stderr != "" {
			t.Fatalf("exit %d, stdout %q, stderr %q", code, stdout, stderr)
		}
	})
	t.Run("a violation is the only problem", func(t *testing.T) {
		bad := mainTree(t, map[string]string{"lib/lib.go": goFile("lib", []string{"lib/libtest"})})
		badLink := filepath.Join(t.TempDir(), "link")
		mustSymlink(t, bad, badLink)
		wantErr := "isolation: lib (go file lib.go): imports lib/libtest" + support + "\nisolation: 1 problem(s)\n"
		for _, arg := range []string{badLink, badLink + "/"} {
			stdout, stderr, code := runMain(t, "-root", arg)
			if code != 1 || stdout != "" || stderr != wantErr {
				t.Errorf("-root %s: exit %d, stdout %q, stderr %q", arg, code, stdout, stderr)
			}
		}
	})
}

// TestMainPrintsProblemsOfEveryRuleAsPlainOrQuoted holds how main prints a problem of the rules about modules: as it is when the name holds
// printable characters only (a space, a quote, a letter outside ASCII), and as one quoted line when it holds a tab or invalid UTF-8.
func TestMainPrintsProblemsOfEveryRuleAsPlainOrQuoted(t *testing.T) {
	files := map[string]string{}
	dirs := []string{"\u00e9 d", "q\"x", "tab\there"}
	wants := []string{"\u00e9 d", "q\"x", `"tab\there`}
	// A filesystem that holds valid UTF-8 only cannot hold the last directory.
	if fsTakesName(t, "bad\xffname") {
		dirs = append(dirs, "bad\xffname")
		wants = append(wants, `"bad\xffname`)
	}
	for _, dir := range dirs {
		files[dir+"/go.mod"] = "module " + modulePrefix + "x\n\ngo 1.21\n"
	}
	root := mainTree(t, files)
	_, stderr, code := runMain(t, "-root", root)
	if code != 1 {
		t.Fatalf("exit %d, stderr %q", code, stderr)
	}
	const tail = ": has a go.mod that go.work does not list"
	var wantLines []string
	for _, w := range wants {
		if strings.HasPrefix(w, `"`) {
			wantLines = append(wantLines, "isolation: "+w+tail+`"`)
		} else {
			wantLines = append(wantLines, "isolation: "+w+tail)
		}
	}
	lines := strings.Split(strings.TrimSuffix(stderr, "\n"), "\n")
	for _, l := range lines {
		if !strings.HasPrefix(l, "isolation: ") || strings.ContainsFunc(l, unicode.IsControl) {
			t.Errorf("a line that is not one plain line: %q", l)
		}
	}
	for _, w := range wantLines {
		found := false
		for _, l := range lines {
			found = found || l == w
		}
		if !found {
			t.Errorf("no line %q in:\n%s", w, stderr)
		}
	}
	if strings.Contains(stderr, root) {
		t.Errorf("a path of the machine in:\n%s", stderr)
	}
}

// TestMainExit2WhenNothingWasRead holds when main refuses a root: Go libraries and no Go package read, and not otherwise.
func TestMainExit2WhenNothingWasRead(t *testing.T) {
	const refusal = "isolation: the rule about test support read no Go package, though the repository has Go libraries: the root is wrong\n"
	module := func(name string) map[string]string {
		return map[string]string{"go.work": "go 1.21\n\nuse ./" + name + "\n", name + "/go.mod": "module " + modulePrefix + name + "\n\ngo 1.21\n"}
	}
	with := func(base map[string]string, more map[string]string) map[string]string {
		for k, v := range more {
			base[k] = v
		}
		return base
	}
	cases := []struct {
		name       string
		files      map[string]string
		code       int
		stdout     string // the whole of it, when the run is clean
		stderrLine string
	}{
		{"a library with test files only", with(module("lib"), map[string]string{"lib/lib_test.go": goFile("lib", nil)}), 2, "", refusal},
		{"a library with no Go file", with(module("lib"), map[string]string{"lib/README.md": "x\n"}), 2, "", refusal},
		{"a library whose files are all left out", with(module("lib"), map[string]string{"lib/_x.go": goFile("x", nil), "lib/testdata/x.go": goFile("x", nil)}), 2, "", refusal},
		{
			"a library with test support packages only",
			with(module("lib"), map[string]string{"lib/libtest/x.go": goFile("libtest", nil)}), 0,
			"isolation: 1 libraries (1 Go, 0 Rust), no problem; test support: 1 Go packages read, 1 of them test support\n", "",
		},
		{
			"a library with one product package",
			with(module("lib"), map[string]string{"lib/lib.go": goFile("lib", nil)}), 0,
			"isolation: 1 libraries (1 Go, 0 Rust), no problem; test support: 1 Go packages read, 0 of them test support\n", "",
		},
		{
			"the module of the tools only",
			with(module("tools"), map[string]string{"tools/x.go": goFile("x", nil)}), 0,
			"isolation: 0 libraries (0 Go, 0 Rust), no problem; test support: 0 Go packages read, 0 of them test support\n", "",
		},
		{"no library and no Go file", map[string]string{"go.work": "go 1.21\n"}, 0,
			"isolation: 0 libraries (0 Go, 0 Rust), no problem; test support: 0 Go packages read, 0 of them test support\n", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			root := t.TempDir()
			writeTree(t, root, c.files)
			stdout, stderr, code := runMain(t, "-root", root)
			if code != c.code || stdout != c.stdout || stderr != c.stderrLine {
				t.Fatalf("exit %d, stdout %q, stderr %q", code, stdout, stderr)
			}
		})
	}
}

// TestMainPrintsOneLinePerProblem holds that a name with a control character, in a real run of main, is one quoted line with the prefix.
func TestMainPrintsOneLinePerProblem(t *testing.T) {
	root := mainTree(t, map[string]string{
		"lib/a\nisolation: 0 problem(s).go": goFile("lib", []string{"lib/libtest"}),
		"lib/b\x1b[2K.go":                   goFile("lib", []string{"lib/libtest"}),
	})
	stdout, stderr, code := runMain(t, "-root", root)
	if code != 1 || stdout != "" {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	want := "isolation: lib (go file \"a\\nisolation: 0 problem(s).go\"): imports lib/libtest" + support + "\n" +
		"isolation: lib (go file \"b\\x1b[2K.go\"): imports lib/libtest" + support + "\n" +
		"isolation: 2 problem(s)\n"
	if stderr != want || strings.Contains(stderr, root) {
		t.Fatalf("stderr:\n%q\nwant:\n%q", stderr, want)
	}
}
