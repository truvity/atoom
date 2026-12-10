# 0045. Release tags are cut by the release bot, annotated and unsigned

Status: accepted, 2026-12-10 (owner decision). Partly supersedes [0007](0007-release-management.md): its lines "the maintainer makes and signs the release tag by hand" and "a tag ruleset lets only the owner create `v*` and `*/v*`". The rest of 0007 stands.

## Context

Until 0.16.1 a release needed a person at a keyboard after the release pull request merged: `just release-tag X.Y.Z` made 33 signed tags (the root tag and one for each of the 32 Go libraries), and the person pushed the library tags first and the root tag alone last, because the release workflow starts on the root tag and GitHub starts no workflow for a push of more than three tags. The other repositories of the organisation are released by a bot instead: a shared workflow reads the version that a person wrote in the first heading of `CHANGELOG.md`, waits for the checks of the merge commit and cuts exactly that tag. That workflow cuts one tag, the root tag; it knows no Go modules, and it cuts annotated, unsigned tags, because the tag is made by a GitHub App through the API of a job that holds no signing key.

What the check on the tags protects is that the set is whole and on one commit (`tools/release/verify-tags.sh`); it never checked a signature. What protects the tags themselves is the pair of tag rulesets (`v*` and `*/v*`): nobody updates or deletes a tag, and only named identities create one.

## Decision

- **From v0.16.1 the release tag is cut by the release bot**, the shared auto-release workflow, called from `.github/workflows/auto-release.yaml`. The tag is **annotated and unsigned**. A person declares a release by merging the pull request of `just release-prepare X.Y.Z`, titled `chore: release vX.Y.Z`; when it merges, the bot waits for the checks of the merge commit, the candidate among them, and cuts `vX.Y.Z` on that commit. No tag is pushed by hand.
- **The heading of a release in `CHANGELOG.md` is `## vX.Y.Z - <date>`**, with the `v`, because the bot reads the version from the second word of the first heading. `release-prepare` writes it so. Headings of earlier releases keep their form (`## X.Y.Z - <date>`); the scripts that read a heading accept both.
- **The bot takes only the declared lane.** The shared workflow can also cut a patch by itself every week or after a `fix:` merge; atoom does not use it, because a tag that no release pull request prepared has no candidate and a tree whose version is the previous one, and the release would be refused with the version spent. The workflow runs only for a push that changes `CHANGELOG.md`, has no schedule and no manual run, and a first job asks `tools/release/candidate-scope.sh`, the question that starts the candidate, before it calls the bot.
- **The tags of the Go libraries are made by `release.yaml`**, in a job `tag-modules` that runs after the gate and before everything that needs them (the tag set check, the `go get` through the public proxy, the images, the release). The job runs `tools/release/tag-modules.sh`: the libraries are the `go.mod` files of the repository (the same list as `just release-tag` and `verify-tags.sh`, one source), each gets an annotated, unsigned tag `<dir>/vX.Y.Z` on the commit that the root tag names, and the tags are pushed together (all or none). A tag that already exists on that commit is kept, one on another commit fails the job, so the job can be run again. The push uses an installation token of the release App, exchanged for the job's identity token (no key in the repository); the App is a bypass actor of both tag rulesets, which GitHub Actions' own token cannot be.
- **Provenance comes from the identity that creates the tag and from the release, not from a signature.** Only the release App (and, for the break-glass way, the owners) can create a release tag; nobody can move or delete one; the release is made by `release.yaml` from the bytes of a candidate that was built and smoked on the same commit, with a GitHub artifact attestation of `SHA256SUMS`, a BuildKit provenance attestation in every image, and an immutable GitHub release. A consumer verifies those, as before.
- **The hand-made path stays as break-glass.** `just release-tag X.Y.Z` still makes the 33 signed tags and prints the two pushes; `tag-modules` then finds every tag in place and does nothing. It is for a release that the bot cannot cut, and is run by an owner.

## Consequences

- A release needs no person after the merge of its pull request. The version number is spent by the bot's tag, so a release that fails afterwards is repaired with the next patch, as before.
- Git no longer shows a signature on the tag. A consumer that relied on `git tag -v` has the identity of the creator (the App, as GitHub shows it on the tag) and the attestation of the files.
- Three things must be in place in the estate before the first bot release, and the workflows fail loudly, not silently, when they are not: the repository sees the organisation's variables of the issuer and of the arming switch; the issuer grants `release.yaml` and the bot's job a token of the App for this repository with `contents: write`; the App is a bypass actor of both tag rulesets (it is).
- The first release by the bot is the one that follows the newest tag: the shared workflow refuses a version that skips one, so v0.16.1, which was prepared and never tagged, is cut by the bot (its heading is `## v0.16.1`) before v0.16.2.

## Roads not taken

- **The bot makes the module tags too.** The shared workflow is the same for every repository and knows no modules; teaching it atoom's layout would put one repository's list in all of them. The job in `release.yaml` derives the list from the tree.
- **GITHUB_TOKEN pushes the module tags.** A ruleset can name an App as a bypass actor but not GitHub Actions, and a ruleset that lets Actions create tags lets any workflow on any branch do so.
- **The bot's weekly and fix lanes.** See above: a patch that no release pull request prepared is refused by the release and cannot be taken back.
- **Keep signing the tags and let the bot only prepare.** The bot cannot sign: the job holds no key, and a key in a CI job is a larger exposure than the unsigned tag that the rulesets already protect.
