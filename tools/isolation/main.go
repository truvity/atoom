// Command isolation holds the repository to its dependency rules (docs/archive/extraction-plan.md, section 5; decision 0003).
//
//	go run ./tools/isolation [-root .] [-shared tools/isolation/shared.txt] [-not-test-support tools/isolation/not-test-support.txt]
//
// A library may require atoom libraries only as the rules allow: the common types, its own port, its port's conformance kit and the
// libraries listed in the shared file; a block and a library around an engine (policy) may also require the ports. A port requires nothing outside the ConnectRPC and Protobuf runtimes. A committed go.mod never
// replaces an atoom module. Every go.mod is listed in go.work, and every Cargo.toml is a member of the workspace. The rules run over
// the Go modules (from go.work and go.mod) and the Rust crates (from `cargo metadata`).
//
// A second rule works on Go packages: no package and no main of the repository imports a test support package, and only _test.go files
// may. A package is test support when its directory name ends in "test" or when it sits below such a directory (usbccidtest, pivtest).
// The file given by -not-test-support lists the few directories whose name ends in "test" and that are not test support (key/pivattest).
// What the rule does not do, exactly:
//
//   - It does not read the directories whose name starts with "." or "_" and testdata (the go tool leaves them out of ./...), nor
//     node_modules (this rule's own choice: a tree of another language's packages), tools at the root and target at the root. A file that
//     is read and imports a package below one of them (tools and target included) is a problem. A program built from a directory that is
//     not read is outside the rule: nothing imports a program, so the rule has nothing to report. A directory named target anywhere
//     else is read.
//   - It reads nothing through a link; it only asks what the target of a link is. A link is a problem exactly when the rule would have
//     read a regular file or a directory of that name at that place: a link named like a Go file (a dangling one too), and a link to
//     any directory, wherever it points, when the link's name is not one of a skipped directory. Any other link is ignored: one to a
//     file that is no Go file, a dangling one that is not named like a Go file, one named _x.go, and one named like a directory that is
//     not read. A root that is a link is resolved first, for every rule.
//   - It goes by the name. A package whose directory name ends in "test", or that sits below such a directory, is taken for test support
//     and is not checked as an importer. A program must not be named that way, because the rule cannot see one that is.
//   - A helper whose name does not end in "test" (a port's conformance kit, for example) is outside the rule.
//   - Rust has no such rule here.
//
// It exits 1 with one line per problem (a name that holds a character that is not printable is printed quoted), and 2 when it cannot read the repository.
package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

func main() {
	root := flag.String("root", ".", "the root of the repository")
	sharedFile := flag.String("shared", "tools/isolation/shared.txt", "libraries that several drivers of one port may use, one directory per line (relative to the root)")
	exceptionFile := flag.String("not-test-support", "tools/isolation/not-test-support.txt", "directories whose name ends in test and that are not test support, one per line (relative to the root)")
	flag.Parse()

	abs, err := filepath.Abs(*root)
	if err != nil {
		fatal(err)
	}
	// One root for every rule: a root that is a link reads as the directory it points to.
	abs, err = filepath.EvalSymlinks(abs)
	if err != nil {
		fatal(err)
	}
	s, err := readShared(filepath.Join(abs, *sharedFile))
	if err != nil {
		fatal(err)
	}
	exceptions, err := readDirs(filepath.Join(abs, *exceptionFile))
	if err != nil {
		fatal(err)
	}
	goLibs, problems, err := goLibraries(abs)
	if err != nil {
		fatal(err)
	}
	rustLibs, rustProblems, err := rustLibraries(abs)
	if err != nil {
		fatal(err)
	}
	problems = append(problems, rustProblems...)
	libs := append(goLibs, rustLibs...)
	problems = append(problems, checkAll(libs, s)...)
	supportProblems, pkgs, err := checkTestSupport(abs, exceptions)
	if err != nil {
		fatal(err)
	}
	problems = append(problems, supportProblems...)
	if len(pkgs) == 0 && count(goLibs) > 0 {
		fatal(errors.New("the rule about test support read no Go package, though the repository has Go libraries: the root is wrong"))
	}
	sort.Strings(problems)
	if len(problems) > 0 {
		for _, p := range problems {
			fmt.Fprintln(os.Stderr, "isolation: "+plain(p))
		}
		fmt.Fprintf(os.Stderr, "isolation: %d problem(s)\n", len(problems))
		os.Exit(1)
	}
	n := 0
	for _, l := range libs {
		if !isTool(l.Dir) {
			n++
		}
	}
	fmt.Printf("isolation: %d libraries (%d Go, %d Rust), no problem; test support: %d Go packages read, %d of them test support\n",
		n, count(goLibs), count(rustLibs), len(pkgs), countTestSupport(pkgs))
}

func count(libs []lib) int {
	n := 0
	for _, l := range libs {
		if !isTool(l.Dir) {
			n++
		}
	}
	return n
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "isolation: "+err.Error())
	os.Exit(2)
}

// readShared reads the list of shared libraries. A missing file is an empty list; lines starting with # and blank lines are ignored.
func readShared(file string) (shared, error) {
	return readDirs(file)
}

// readDirs reads a file of directories, one per line. A missing file is an empty list; lines starting with # and blank lines are ignored.
func readDirs(file string) (map[string]bool, error) {
	s := map[string]bool{}
	f, err := os.Open(file) // #nosec G304 -- the path is the tool's own flag
	if os.IsNotExist(err) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		s[line] = true
	}
	return s, sc.Err()
}
