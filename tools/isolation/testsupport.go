package main

import (
	"errors"
	"fmt"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

// The rule about test support works on Go packages, not on modules: no package of the repository that is not test support, and no main,
// imports a package that is. Test support is for the _test.go files of a package, which may import it. What the rule does and does not do,
// exactly:
//
//   - A package is test support when the last element of its directory ends in "test" (tokentest, usbccidtest, pivtest), or when it sits
//     below such a directory (a main below natstest). The rule goes by the name. A package that is test support is taken for what its
//     name says and is not checked as an importer. A program must not be named that way, because the rule cannot see one that is.
//   - The exception file lists the few directories whose name ends in "test" and that are not test support (key/pivattest, the check
//     of an attestation). An exception holds for that directory and not for what is below it, so key/pivattest/pivtest is test support.
//   - Every .go file is read for its imports, whatever its build tag, except a test file (_test.go) and a file whose name starts with "."
//     or "_" (the go tool ignores it). Nothing is built and no package is loaded. Only an import of a package of this repository counts,
//     so net/http/httptest is outside the rule.
//   - These directories are not read: one whose name starts with "." or "_" and testdata (the go tool leaves them out of ./...),
//     node_modules (this rule's own choice: a tree of another language's packages), tools at the root, and target at the root (Cargo's
//     build output). A directory named target anywhere else is read. A file that is read and imports a package of this repository below
//     one of these directories (tools and target at the root included) is a problem. A program built from a directory that is not read is
//     outside the rule: nothing imports a program, so the rule has nothing to report.
//   - The rule reads nothing through a link; it only asks what the target of a link is. A link is a problem exactly when the rule would
//     have read a regular file or a directory of that name at that place: a link named like a Go file (a dangling one too), and a link to
//     any directory, wherever it points, when the link's name is not one of a skipped directory. Any other link is ignored: one to a file
//     that is no Go file, a dangling one that is not named like a Go file, one named _x.go, and one named like a directory that is not
//     read (an import of that is a problem). A root that is a link is resolved first.
//   - A helper whose name does not end in "test" (a port's conformance kit, for example) is outside this rule.
//   - Rust has no such rule here.
//
// A problem is one line. A name, a directory or an import path that holds anything but printable characters is printed quoted.

// testSupportSuffix ends the last element of the directory of a test support package.
const testSupportSuffix = "test"

// isTestSupport reports whether the package at dir (relative to the root, with slashes) is test support. An exception names a directory
// that is not test support although its name ends in "test".
func isTestSupport(dir string, exceptions map[string]bool) bool {
	parts := strings.Split(dir, "/")
	for i := range parts {
		if !strings.HasSuffix(parts[i], testSupportSuffix) {
			continue
		}
		if !exceptions[strings.Join(parts[:i+1], "/")] {
			return true
		}
	}
	return false
}

// goPackage is one Go package as the rule sees it: a directory with at least one Go file that is not a test file.
type goPackage struct {
	Dir         string   // relative to the root, with slashes
	TestSupport bool     // see isTestSupport
	Files       []string // the names of its Go files that are not test files
}

// skipGoDir reports whether the walk for Go packages stays out of the directory, given its path relative to the root and its name: what the
// go tool leaves out of ./... (a name that starts with "." or "_", and testdata), node_modules, tools at the root (the repository's own
// tooling), and target at the root (Cargo's build output, where no Go package lives).
func skipGoDir(rel, name string) bool {
	return strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_") || name == "testdata" || name == "node_modules" ||
		isTool(rel) || rel == "target"
}

// isGoSourceName reports whether a file of this name is a Go file of a package for the rule: it ends in .go, it is not a test file, and
// the go tool does not ignore it (a name that starts with "." or "_").
func isGoSourceName(name string) bool {
	return strings.HasSuffix(name, ".go") && !strings.HasSuffix(name, "_test.go") && !strings.HasPrefix(name, ".") && !strings.HasPrefix(name, "_")
}

// unreadDir reports whether the walk does not read the package directory dir (relative to the root, with slashes), because it does not
// enter dir or a directory above it: the same predicate as the walk's, so that an import of such a directory is a problem and the two
// cannot drift apart.
func unreadDir(dir string) bool {
	elements := strings.Split(dir, "/")
	for i, element := range elements {
		if skipGoDir(strings.Join(elements[:i+1], "/"), element) {
			return true
		}
	}
	return false
}

// plain returns s as it is when it holds printable characters only, and quoted otherwise, so that a problem is always one line.
func plain(s string) string {
	if utf8.ValidString(s) && !strings.ContainsFunc(s, func(r rune) bool { return !strconv.IsPrint(r) }) {
		return s
	}
	return strconv.Quote(s)
}

// readGoPackages lists the Go packages of the tree. It reads nothing through a symbolic link, and resolves the root first: a root that is a link reads
// as the directory it points to. A file that the go tool ignores (a name that starts with "." or "_") is not a file of a package. A build
// constraint does not matter: a file behind a tag counts.
func readGoPackages(root string, exceptions map[string]bool) ([]goPackage, error) {
	pkgs, _, err := scanGoPackages(root, exceptions)
	return pkgs, err
}

// scanGoPackages is readGoPackages with the links it refused as problems.
func scanGoPackages(root string, exceptions map[string]bool) ([]goPackage, []string, error) {
	root, err := filepath.EvalSymlinks(root)
	if err != nil {
		return nil, nil, err
	}
	var problems []string
	files := map[string][]string{}
	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			if p != root && skipGoDir(rel, d.Name()) {
				return filepath.SkipDir
			}
			return nil
		}
		name := d.Name()
		dir := path.Dir(rel)
		if d.Type()&fs.ModeSymlink != 0 {
			problems = append(problems, refuseLink(p, dir, name)...)
			return nil
		}
		if !d.Type().IsRegular() || !isGoSourceName(name) {
			return nil
		}
		files[dir] = append(files[dir], name)
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	pkgs := make([]goPackage, 0, len(files))
	for dir, names := range files {
		sort.Strings(names)
		pkgs = append(pkgs, goPackage{Dir: dir, TestSupport: isTestSupport(dir, exceptions), Files: names})
	}
	sort.Slice(pkgs, func(i, j int) bool { return pkgs[i].Dir < pkgs[j].Dir })
	return pkgs, problems, nil
}

// refuseLink returns the problem of a symbolic link in a directory that is read, if it is one. A link is a problem exactly when the rule
// would have read a regular file or a directory of that name at that place: a Go file that is not a test file and that the go tool does
// not ignore, or a directory that the walk enters. The rule reads nothing through a link; os.Stat only says what the target is. A dangling
// link that is not named like a Go file, and a link to another kind of file, are ignored.
func refuseLink(p, dir, name string) []string {
	switch {
	case isGoSourceName(name):
		return []string{fmt.Sprintf("%s (go file %s): a link: the rule follows no link, so a Go file is never one", plain(dir), plain(name))}
	case skipGoDir(path.Join(dir, name), name):
		return nil
	}
	if st, err := os.Stat(p); err == nil && st.IsDir() {
		return []string{fmt.Sprintf("%s (go directory %s): a link: the rule follows no link, so a directory is never one", plain(dir), plain(name))}
	}
	return nil
}

// repoImports returns the directories, relative to the root, of the packages of this repository that the file imports. It reads the
// import declarations only.
func repoImports(file string) ([]string, error) {
	return parseImports(file, file)
}

// parseImports is repoImports for the file at path, with shown as the name the parser reports its errors under.
func parseImports(file, shown string) ([]string, error) {
	src, err := os.ReadFile(file) // #nosec G304 -- a file the walk found below the root
	if err != nil {
		var pe *fs.PathError
		if errors.As(err, &pe) {
			err = pe.Err
		}
		return nil, err
	}
	f, err := parser.ParseFile(token.NewFileSet(), shown, src, parser.ImportsOnly)
	if err != nil {
		return nil, err
	}
	var out []string
	seen := map[string]bool{}
	for _, spec := range f.Imports {
		p, err := strconv.Unquote(spec.Path.Value)
		if err != nil {
			return nil, err
		}
		rest, ok := strings.CutPrefix(p, modulePrefix)
		if !ok || rest == "" || seen[rest] {
			continue
		}
		seen[rest] = true
		out = append(out, rest)
	}
	return out, nil
}

// checkTestSupport holds every package that is not test support to the rule: none of its files that are not test files imports a package
// that is, or one below a directory that the rule does not read. It returns the problems, and the packages it read, test support among
// them. exceptions is the list of directories that end in "test" and are not test support; a line of it that names no directory, or one
// whose name does not end in "test", is a problem too. A root that is a link is resolved first.
func checkTestSupport(root string, exceptions map[string]bool) ([]string, []goPackage, error) {
	root, err := filepath.EvalSymlinks(root)
	if err != nil {
		return nil, nil, err
	}
	problems := checkExceptions(root, exceptions)
	pkgs, linkProblems, err := scanGoPackages(root, exceptions)
	if err != nil {
		return nil, nil, err
	}
	problems = append(problems, linkProblems...)
	for _, pkg := range pkgs {
		if pkg.TestSupport {
			continue
		}
		for _, name := range pkg.Files {
			rel := path.Join(pkg.Dir, name)
			imports, err := parseImports(filepath.Join(root, filepath.FromSlash(pkg.Dir), name), rel)
			if err != nil {
				problems = append(problems, fmt.Sprintf("%s (go file %s): cannot read its imports: %s", plain(pkg.Dir), plain(name), plain(err.Error())))
				continue
			}
			for _, dep := range imports {
				if unreadDir(dep) {
					problems = append(problems, fmt.Sprintf("%s (go file %s): imports %s: the rule reads no such directory, so nothing imports one",
						plain(pkg.Dir), plain(name), plain(dep)))
				}
				if isTestSupport(dep, exceptions) {
					problems = append(problems, fmt.Sprintf("%s (go file %s): imports %s: test support is for _test.go files only",
						plain(pkg.Dir), plain(name), plain(dep)))
				}
			}
		}
	}
	sort.Strings(problems)
	return problems, pkgs, nil
}

// checkExceptions reports the lines of the exception file that must not stay: a directory that does not exist, a name that does not end
// in "test" (it needs no exception), and a path that is not a directory below the root.
func checkExceptions(root string, exceptions map[string]bool) []string {
	var out []string
	for dir := range exceptions {
		label := plain(dir) + " (go test-support exception)"
		switch {
		case path.Clean(dir) != dir || dir == "." || strings.HasPrefix(dir, "/") || strings.HasPrefix(dir, ".."):
			out = append(out, label+": not a directory below the root")
		case !strings.HasSuffix(path.Base(dir), testSupportSuffix):
			out = append(out, label+": the name does not end in "+testSupportSuffix+", so the directory needs no exception")
		default:
			if st, err := os.Lstat(filepath.Join(root, filepath.FromSlash(dir))); err != nil || !st.IsDir() {
				out = append(out, label+": no such directory")
			}
		}
	}
	sort.Strings(out)
	return out
}

// countTestSupport returns how many of the packages are test support.
func countTestSupport(pkgs []goPackage) int {
	n := 0
	for _, p := range pkgs {
		if p.TestSupport {
			n++
		}
	}
	return n
}
