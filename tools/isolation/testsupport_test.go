package main

import (
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
)

// writeTree writes a made-up tree under dir: the key is a path with slashes, the value the content of the file.
func writeTree(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for name, content := range files {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// goFile is the text of a Go file of package name that imports the atoom packages (directories relative to the root) and the others
// as they are written.
func goFile(name string, atoom []string, others ...string) string {
	var b strings.Builder
	b.WriteString("package " + name + "\n\nimport (\n")
	for _, a := range atoom {
		b.WriteString("\t\"" + modulePrefix + a + "\"\n")
	}
	for _, o := range others {
		b.WriteString("\t\"" + o + "\"\n")
	}
	b.WriteString(")\n")
	return b.String()
}

// pivattestException is the exception file of the repository, as a set.
var pivattestException = map[string]bool{"key/pivattest": true}

func TestTestSupportClassification(t *testing.T) {
	cases := []struct {
		dir  string
		want bool
	}{
		{"blocks/token/internal/tokentest", true},
		{"common/call/calltest", true},
		{"key/pivattest/attesttest", true},
		{"key/pivattest/pivtest", true},
		{"key/usbccid/usbccidtest", true},
		{"key/yubikeypiv/internal/card/cardtest", true},
		{"transport/nats/internal/natstest", true},
		{"transport/nats/internal/natstest/cmd/natsserver", true},
		{"transport/nats/internal/natstest/cmd/tokentest", true},
		{"key/pivattest", false},
		{"key/usbccid", false},
		{"key/usbccid/ccid", false},
		{"key/yubikeypiv", false},
		{"key/testing", false},
		{"testdata", false},
		{"store", false},
	}
	for _, c := range cases {
		if got := isTestSupport(c.dir, pivattestException); got != c.want {
			t.Errorf("isTestSupport(%q) = %v, want %v", c.dir, got, c.want)
		}
	}
	// Without the exception the check of an attestation reads as test support, and so does everything below it.
	if !isTestSupport("key/pivattest", nil) {
		t.Error("key/pivattest is not test support only because of the exception")
	}
}

// TestTestSupportRule is the rule on named cases of a made-up tree: what it refuses and what it lets pass.
func TestTestSupportRule(t *testing.T) {
	cases := []struct {
		name  string
		files map[string]string
		want  []string // the problems, in order
	}{
		{
			name: "a product file imports pivtest",
			files: map[string]string{
				"key/pivattest/pivtest/pivtest.go": goFile("pivtest", nil),
				"key/yubikeypiv/driver.go":         goFile("yubikeypiv", []string{"key/pivattest/pivtest"}),
			},
			want: []string{"key/yubikeypiv (go file driver.go): imports key/pivattest/pivtest: test support is for _test.go files only"},
		},
		{
			name: "key/usbccid/ccid imports usbccidtest from a file that is not a test file",
			files: map[string]string{
				"key/usbccid/usbccidtest/clock.go": goFile("usbccidtest", nil),
				"key/usbccid/ccid/reader.go":       goFile("ccid", []string{"key/usbccid/usbccidtest"}),
			},
			want: []string{"key/usbccid/ccid (go file reader.go): imports key/usbccid/usbccidtest: test support is for _test.go files only"},
		},
		{
			name: "key/usbccid/ccid imports usbccidtest from its test file",
			files: map[string]string{
				"key/usbccid/usbccidtest/clock.go": goFile("usbccidtest", nil),
				"key/usbccid/ccid/reader.go":       goFile("ccid", nil),
				"key/usbccid/ccid/reader_test.go":  goFile("ccid", []string{"key/usbccid/usbccidtest"}),
			},
		},
		{
			name: "key/yubikeypiv imports key/pivattest, the exception",
			files: map[string]string{
				"key/pivattest/verify.go":              goFile("pivattest", nil),
				"key/pivattest/pivtest/pivtest.go":     goFile("pivtest", nil),
				"key/pivattest/attesttest/attest.go":   goFile("attesttest", []string{"key/pivattest"}),
				"key/yubikeypiv/driver.go":             goFile("yubikeypiv", []string{"key/pivattest"}),
				"key/yubikeypiv/internal/card/card.go": goFile("card", []string{"key/pivattest"}),
			},
		},
		{
			name: "a package below the exception whose name ends in test is still test support",
			files: map[string]string{
				"key/pivattest/pivtest/pivtest.go": goFile("pivtest", nil),
				"key/pivattest/verify.go":          goFile("pivattest", []string{"key/pivattest/pivtest"}),
			},
			want: []string{"key/pivattest (go file verify.go): imports key/pivattest/pivtest: test support is for _test.go files only"},
		},
		{
			name: "test support imports test support, and a main below it too",
			files: map[string]string{
				"transport/nats/internal/natstest/natstest.go":                   goFile("natstest", []string{"common/call/calltest"}),
				"transport/nats/internal/natstest/cmd/natsserver/main.go":        goFile("main", []string{"transport/nats/internal/natstest"}),
				"transport/nats/internal/natstest/cmd/tokentest/main.go":         goFile("main", []string{"blocks/token/internal/tokentest"}),
				"common/call/calltest/calltest.go":                               goFile("calltest", []string{"blocks/token/internal/tokentest"}),
				"blocks/token/internal/tokentest/tokentest.go":                   goFile("tokentest", nil),
				"transport/nats/internal/natstest/cmd/natsserver/helper_test.go": goFile("main", nil),
			},
		},
		{
			name: "a main of a product imports test support",
			files: map[string]string{
				"transport/nats/internal/natstest/natstest.go": goFile("natstest", nil),
				"transport/nats/cmd/server/main.go":            goFile("main", []string{"transport/nats/internal/natstest"}),
			},
			want: []string{"transport/nats/cmd/server (go file main.go): imports transport/nats/internal/natstest: test support is for _test.go files only"},
		},
		{
			name: "a file behind a build constraint is read",
			files: map[string]string{
				"key/yubikeypiv/internal/card/cardtest/cardtest.go": goFile("cardtest", nil),
				"key/yubikeypiv/internal/card/card_cgo.go":          "//go:build atoom_card\n\n" + goFile("card", []string{"key/yubikeypiv/internal/card/cardtest"}),
			},
			want: []string{"key/yubikeypiv/internal/card (go file card_cgo.go): imports key/yubikeypiv/internal/card/cardtest: test support is for _test.go files only"},
		},
		{
			name: "tools is not read as an importer",
			files: map[string]string{
				"common/call/calltest/calltest.go": goFile("calltest", nil),
				"tools/release/main.go":            goFile("main", []string{"common/call/calltest"}),
			},
		},
		{
			name: "a standard library package that ends in test is outside the rule",
			files: map[string]string{
				"transport/http/serve.go": goFile("http", nil, "net/http/httptest", "testing/fstest", "github.com/other/module/thingtest"),
			},
		},
		{
			name: "two files, two imports, one problem each, once",
			files: map[string]string{
				"common/call/calltest/calltest.go":             goFile("calltest", nil),
				"blocks/token/internal/tokentest/tokentest.go": goFile("tokentest", nil),
				"blocks/token/token.go":                        goFile("token", []string{"blocks/token/internal/tokentest", "common/call/calltest"}),
				"blocks/token/other.go":                        "package token\n\nimport (\n\ta \"" + modulePrefix + "common/call/calltest\"\n\tb \"" + modulePrefix + "common/call/calltest\"\n)\n",
			},
			want: []string{
				"blocks/token (go file other.go): imports common/call/calltest: test support is for _test.go files only",
				"blocks/token (go file token.go): imports blocks/token/internal/tokentest: test support is for _test.go files only",
				"blocks/token (go file token.go): imports common/call/calltest: test support is for _test.go files only",
			},
		},
		{
			name: "directories the go tool and the repository leave out are not read",
			files: map[string]string{
				"common/call/calltest/calltest.go": goFile("calltest", nil),
				"store/testdata/x/x.go":            goFile("x", []string{"common/call/calltest"}),
				"store/_scratch/x.go":              goFile("x", []string{"common/call/calltest"}),
				"store/.hidden/x.go":               goFile("x", []string{"common/call/calltest"}),
				"store/node_modules/x.go":          goFile("x", []string{"common/call/calltest"}),
				"target/x.go":                      goFile("x", []string{"common/call/calltest"}),
				"store/_ignored.go":                goFile("store", []string{"common/call/calltest"}),
				"store/store.go":                   goFile("store", nil),
			},
		},
		{
			name: "a file whose imports cannot be read",
			files: map[string]string{
				"store/store.go": "package store\n\nimport (\n",
			},
			want: []string{"store (go file store.go): cannot read its imports:"},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			root := t.TempDir()
			writeTree(t, root, c.files)
			// The exception names a directory, which every tree must hold, or the exception would be reported as stale.
			if _, ok := c.files["key/pivattest/verify.go"]; !ok {
				writeTree(t, root, map[string]string{"key/pivattest/verify.go": goFile("pivattest", nil)})
			}
			got, _, err := checkTestSupport(root, pivattestException)
			if err != nil {
				t.Fatal(err)
			}
			if len(got) != len(c.want) {
				t.Fatalf("problems:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(c.want, "\n"))
			}
			for i := range got {
				if !strings.HasPrefix(got[i], c.want[i]) {
					t.Errorf("problem %d:\n got %s\nwant %s", i, got[i], c.want[i])
				}
			}
		})
	}
}

func TestTestSupportExceptionsAreChecked(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"key/pivattest/verify.go": goFile("pivattest", nil),
		"key/slotplan/plan.go":    goFile("slotplan", nil),
		"key/filetest":            "a file, not a directory\n",
	})
	exceptions := map[string]bool{
		"key/pivattest": true, // fine
		"key/gonetest":  true, // no such directory
		"key/slotplan":  true, // the name does not end in test
		"key/filetest":  true, // a file
		"key/../x/test": true, // not a clean path
		"/abs/test":     true,
	}
	got, _, err := checkTestSupport(root, exceptions)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"/abs/test (go test-support exception): not a directory below the root",
		"key/../x/test (go test-support exception): not a directory below the root",
		"key/filetest (go test-support exception): no such directory",
		"key/gonetest (go test-support exception): no such directory",
		"key/slotplan (go test-support exception): the name does not end in test, so the directory needs no exception",
	}
	sort.Strings(want)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("problems:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestTestSupportLinksAreRefused(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	writeTree(t, root, map[string]string{
		"common/call/calltest/calltest.go": goFile("calltest", nil),
		"app/app.go":                       goFile("app", nil),
		"app/notes.txt":                    "text\n",
		"app/_ignored/x.go":                goFile("x", nil),
	})
	writeTree(t, outside, map[string]string{"x.go": goFile("x", []string{"common/call/calltest"}), "dir/y.go": goFile("y", nil), "notes.txt": "t\n"})
	links := map[string]string{
		"app/shared.go":      filepath.Join(outside, "x.go"),            // a link named like a Go file
		"app/shared_test.go": filepath.Join(outside, "x.go"),            // a test file: ignored
		"app/data":           filepath.Join(outside, "dir"),             // a link to a directory
		"app/_linked":        filepath.Join(outside, "dir"),             // a name the walk leaves out
		"app/notes":          filepath.Join(outside, "notes.txt"),       // a link to a file that is no Go file
		"app/dangling":       filepath.Join(outside, "nothing-here"),    // a dangling link
		"app/dangling.go":    filepath.Join(outside, "nothing-here.go"), // a dangling link named like a Go file
	}
	for name, target := range links {
		if err := os.Symlink(target, filepath.Join(root, filepath.FromSlash(name))); err != nil {
			t.Skipf("no symbolic links here: %v", err)
		}
	}
	got, pkgs, err := checkTestSupport(root, nil)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"app (go directory data): a link: the rule follows no link, so a directory is never one",
		"app (go file dangling.go): a link: the rule follows no link, so a Go file is never one",
		"app (go file shared.go): a link: the rule follows no link, so a Go file is never one",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("problems:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if len(pkgs) != 2 {
		t.Fatalf("a link was followed: packages %v", pkgs)
	}
}

func TestTestSupportRootThatIsALinkIsRead(t *testing.T) {
	repo := t.TempDir()
	writeTree(t, repo, map[string]string{
		"common/call/calltest/calltest.go": goFile("calltest", nil),
		"app/app.go":                       goFile("app", []string{"common/call/calltest"}),
	})
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(repo, link); err != nil {
		t.Skipf("no symbolic links here: %v", err)
	}
	got, pkgs, err := checkTestSupport(link, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(pkgs) != 2 || len(got) != 1 || !strings.HasPrefix(got[0], "app (go file app.go): imports common/call/calltest") {
		t.Fatalf("a root that is a link: packages %v, problems %v", pkgs, got)
	}
	if pkgs, err := readGoPackages(link, nil); err != nil || len(pkgs) != 2 {
		t.Fatalf("readGoPackages of a link: %v, %v", pkgs, err)
	}
}

func TestTestSupportDirectoriesThatAreRead(t *testing.T) {
	got := problemsOf(t, map[string]string{
		"common/call/calltest/calltest.go": goFile("calltest", nil),
		"destination/target/target.go":     goFile("target", []string{"common/call/calltest"}),
		"vendor/x/x.go":                    goFile("x", []string{"common/call/calltest"}),
		"target/x/x.go":                    goFile("x", []string{"common/call/calltest"}), // the root's target: Cargo's output
		"toolsx/x.go":                      goFile("x", []string{"common/call/calltest"}),
		"store/tools/x.go":                 goFile("x", []string{"common/call/calltest"}),
	}, nil)
	want := []string{
		"destination/target (go file target.go): imports common/call/calltest: test support is for _test.go files only",
		"store/tools (go file x.go): imports common/call/calltest: test support is for _test.go files only",
		"toolsx (go file x.go): imports common/call/calltest: test support is for _test.go files only",
		"vendor/x (go file x.go): imports common/call/calltest: test support is for _test.go files only",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("problems:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestTestSupportImportOfAnUnreadDirectory(t *testing.T) {
	files := map[string]string{
		"key/foo/foo.go":     goFile("foo", []string{"key/foo/_shim", "key/foo/.hidden", "key/foo/testdata/x", "key/foo/node_modules/y", "key/foo/shim"}),
		"key/foo/_shim/s.go": goFile("shim", nil),
		"key/foo/shim/s.go":  goFile("shim", nil),
	}
	got := problemsOf(t, files, nil)
	const tail = ": the rule reads no such directory, so nothing imports one"
	want := []string{
		"key/foo (go file foo.go): imports key/foo/.hidden" + tail,
		"key/foo (go file foo.go): imports key/foo/_shim" + tail,
		"key/foo (go file foo.go): imports key/foo/node_modules/y" + tail,
		"key/foo (go file foo.go): imports key/foo/testdata/x" + tail,
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("problems:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	// The root's tools and target are not read either, so an import of them is a problem; target elsewhere is read.
	got = problemsOf(t, map[string]string{
		"app/app.go":        goFile("app", []string{"tools/release", "target/debug", "app/target/x", "toolsx"}),
		"app/target/x/x.go": goFile("x", nil),
	}, nil)
	want = []string{
		"app (go file app.go): imports target/debug" + tail,
		"app (go file app.go): imports tools/release" + tail,
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("problems:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	// A test file may import what it likes: it is not read.
	got = problemsOf(t, map[string]string{"key/foo/foo_test.go": goFile("foo", []string{"key/foo/_shim"})}, nil)
	if len(got) != 0 {
		t.Fatalf("a test file was read: %v", got)
	}
}

// TestTestSupportAProblemIsOneLine holds that a name that is not printable is quoted, and a plain name is not.
func TestTestSupportAProblemIsOneLine(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"common/call/calltest/calltest.go": goFile("calltest", nil),
		"app/a\nb.go":                      goFile("app", []string{"common/call/calltest"}),
		"ap\x1b[2Kp/app.go":                goFile("app", []string{"common/call/calltest"}),
		"plain/my file.go":                 goFile("app", []string{"common/call/calltest"}),
		"imp/imp.go":                       "package imp\n\nimport _ \"" + modulePrefix + "x\\ny/_z\"\n",
		"bad/bad.go":                       "package bad\n\nimport (\n",
	})
	got, _, err := checkTestSupport(root, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range got {
		if strings.ContainsAny(p, "\n\r\x1b") || strings.Contains(p, root) {
			t.Errorf("a problem that is not one plain line, or that names a path of the machine: %q", p)
		}
	}
	const tail = ": imports common/call/calltest: test support is for _test.go files only"
	want := []string{
		`"ap\x1b[2Kp" (go file app.go)` + tail,
		`app (go file "a\nb.go")` + tail,
		`imp (go file imp.go): imports "x\ny/_z": the rule reads no such directory, so nothing imports one`,
		`plain (go file my file.go)` + tail,
	}
	var lines []string
	for _, p := range got {
		if !strings.HasPrefix(p, "bad (go file bad.go): cannot read its imports: bad/bad.go:") {
			lines = append(lines, p)
		}
	}
	if len(lines) != len(got)-1 || !reflect.DeepEqual(lines, want) {
		t.Fatalf("problems:\n%s\nwant:\n%s\nand one about bad/bad.go under its path relative to the root", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// TestMainRefusesARootThatReadsNothing holds the exit 2 of a root that has Go libraries and no Go package that the rule reads.
func TestMainRefusesARootThatReadsNothing(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"go.work":       "go 1.21\n\nuse ./lib\n",
		"lib/go.mod":    "module " + modulePrefix + "lib\n\ngo 1.21\n",
		"lib/_gen/x.go": goFile("gen", nil),
	})
	stdout, stderr, code := runMain(t, "-root", root)
	want := "isolation: the rule about test support read no Go package, though the repository has Go libraries: the root is wrong\n"
	if code != 2 || stdout != "" || stderr != want {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
}

func TestReadDirs(t *testing.T) {
	root := t.TempDir()
	file := filepath.Join(root, "list.txt")
	writeTree(t, root, map[string]string{"list.txt": "# a comment\n\nkey/pivattest\n  key/other  \n# key/commented\n"})
	got, err := readDirs(file)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, map[string]bool{"key/pivattest": true, "key/other": true}) {
		t.Fatalf("read %v", got)
	}
	missing, err := readDirs(filepath.Join(root, "missing.txt"))
	if err != nil || len(missing) != 0 {
		t.Fatalf("a missing file is an empty list: %v, %v", missing, err)
	}
}

// TestTestSupportOfThisRepository runs the rule over the repository the tool is in.
func TestTestSupportOfThisRepository(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "go.work")); err != nil {
		t.Skipf("not in the repository: %v", err)
	}
	exceptions, err := readDirs(filepath.Join(root, "tools", "isolation", "not-test-support.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(exceptions, pivattestException) {
		t.Fatalf("the exception file lists %v, want only key/pivattest", exceptions)
	}
	problems, pkgs, err := checkTestSupport(root, exceptions)
	if err != nil {
		t.Fatal(err)
	}
	if len(problems) != 0 {
		t.Fatalf("test support is imported:\n%s", strings.Join(problems, "\n"))
	}
	kind := map[string]bool{}
	for _, p := range pkgs {
		kind[p.Dir] = p.TestSupport
	}
	for _, dir := range []string{"key/pivattest/pivtest", "key/pivattest/attesttest", "key/usbccid/usbccidtest", "common/call/calltest"} {
		if support, ok := kind[dir]; !ok || !support {
			t.Errorf("%s: want a package read and classified as test support (read %v, test support %v)", dir, ok, support)
		}
	}
	for _, dir := range []string{"key/pivattest", "key/usbccid/ccid", "key/yubikeypiv"} {
		if support, ok := kind[dir]; !ok || support {
			t.Errorf("%s: want a package read and classified as product (read %v, test support %v)", dir, ok, support)
		}
	}
	for dir := range kind {
		if isTool(dir) {
			t.Errorf("%s: tooling is not read", dir)
		}
	}
}

// TestMainReadsALinkedRootAsOneTree holds that every rule reads the directory a linked root points to.
func TestMainReadsALinkedRootAsOneTree(t *testing.T) {
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(mainTree(t, nil), link); err != nil {
		t.Skipf("no symbolic links here: %v", err)
	}
	want := "isolation: 1 libraries (1 Go, 0 Rust), no problem; test support: 2 Go packages read, 1 of them test support\n"
	stdout, stderr, code := runMain(t, "-root", link)
	if code != 0 || stdout != want || stderr != "" {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
}

// TestMainPrintsEveryProblemAsOneLine holds that a problem of an older rule with a control character in a directory name is printed
// quoted, as one line.
func TestMainPrintsEveryProblemAsOneLine(t *testing.T) {
	root := mainTree(t, map[string]string{"odd\nname/go.mod": "module " + modulePrefix + "odd\n\ngo 1.21\n"})
	_, stderr, code := runMain(t, "-root", root)
	if code != 1 {
		t.Fatalf("exit %d, stderr %q", code, stderr)
	}
	lines := strings.Split(strings.TrimSuffix(stderr, "\n"), "\n")
	for _, l := range lines {
		if !strings.HasPrefix(l, "isolation: ") {
			t.Errorf("a line that does not start with the prefix (a problem over several lines): %q", l)
		}
	}
	if !strings.Contains(stderr, `isolation: "odd\nname: has a go.mod that go.work does not list"`) {
		t.Fatalf("the problem is not one quoted line:\n%s", stderr)
	}
}
