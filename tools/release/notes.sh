#!/usr/bin/env bash
# The release notes of a version: its section of CHANGELOG.md, without the heading (the heading is `## vX.Y.Z - <date>`, or `## X.Y.Z - <date>`
# for a release before 0.16.2). The release workflow gives them to the GitHub release; it refuses an empty section.
#
#   tools/release/notes.sh X.Y.Z
set -euo pipefail
cd "$(dirname "$0")/../.."
# shellcheck source=tools/release/common.sh
. tools/release/common.sh
version=${1:-}
valid_version "$version" || die "usage: notes.sh X.Y.Z (got '${version}')"
notes=$(changelog_section "$version")
[ -n "$notes" ] || die "refused: CHANGELOG.md has no section for $version"
printf '%s\n' "$notes"
