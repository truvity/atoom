# 0061. Go modules are `atoom.id/<dir>`, and Rust takes `https://atoom.id/git`

Status: accepted, 2026-12-24 (owner decision). Partly supersedes [0015](0015-versioning-and-consumption.md): the module path and the git address under "Consuming". The rest of 0015 stands.

## Context

The path of a Go module and the address of a Rust git dependency were the address of the repository, `github.com/truvity/atoom`. Every importer writes that address: in its `go.mod`, in each import of a Go file and in its `Cargo.toml`. A move of the repository to another organisation or another host would then be a change in every importer.

A name of atoom's own separates the two. Go reads the location of a repository from a `go-import` tag that the site of the name serves, and Cargo follows a redirect of a git address.

## Decision

- **A Go module is `atoom.id/<dir>`.** The directory is the one in the repository, and the tags stay `<dir>/vX.Y.Z`. The root of the repository is no module, as before.
- **A Rust consumer takes `git = "https://atoom.id/git"`** at the tag. The crate names do not change.
- **The repository stays at <https://github.com/truvity/atoom>.** Issues, releases, images and the `repository` field of `Cargo.toml` keep that address. The site `atoom.id` serves the `go-import` tag for Go and the redirect of `/git` for Cargo.
- **The change is in one release**, for every library at once, as one version for the whole repository asks ([0005](0005-one-version-for-the-repository.md)).

## Consequences

- A move of the repository changes what the site serves, and no importer.
- A release made before this one keeps working under the old path, for ever: its tags do not move.
- **A program cannot hold atoom under both paths.** Both copies register the same proto files, and the program stops at start because a proto file is already registered (tested). So a consumer moves atoom and every library of theirs that uses atoom in one step. `truvity/audit` is one such library.
- A build that does not go through a module proxy depends on the site `atoom.id` being reachable. That is a Go build with `GOPROXY=direct` or a private pattern that covers `atoom.id`, and every Cargo build that fetches the repository. The release itself depends on it too: the public proxy asks the site where a new version is.
- pkg.go.dev shows two sets of modules, the old paths up to the last release under them and the new ones from then on.

## Roads not taken

| Road | Why not |
| --- | --- |
| Keep the path of GitHub | The name of every library stays tied to where the repository happens to be |
| Change the path at 1.0 | More importers to move by then, and more libraries between them that hold atoom |
| crates.io for the Rust crates | A registry release still waits for a consumer outside the organisation (0015), and it does nothing for Go |
| A Cargo registry of atoom's own | A service to run and to keep available, where a redirect of a git address is enough |
