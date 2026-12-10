#!/usr/bin/env bash
# Publishes the GitHub release of a tag, in the order that immutable releases need: a DRAFT with every asset, the draft checked, then made
# public, then the published release checked for immutability (docs/release.md). It is the body of the step "Draft, check, publish" of
# .github/workflows/release.yaml, a script so that a test can run it against a stand-in for `gh`.
#
# The draft is made with the notes only, and the assets are uploaded after it in batches with a pause between them: about 400 uploads in
# one burst hit GitHub's secondary rate limit (HTTP 403, "You have exceeded a secondary rate limit", on v0.16.0, 2026-12-10, twice, with a
# half-filled draft left behind). A batch that is answered with that limit is waited for and tried once more, with --clobber so that an
# asset the failed try did upload is replaced and not duplicated; a second failure, or any other error, fails the script, and the draft
# is then deleted by its id and the job run again (docs/release.md, "When the release step fails"). Settings, all optional:
#   RELEASE_UPLOAD_BATCH  files per `gh release upload` (default 40)
#   RELEASE_UPLOAD_PAUSE  seconds between two batches (default 45)
#   RELEASE_UPLOAD_RETRY_WAIT  seconds to wait before the one retry of a rate-limited batch (default 120)
#
#   tools/release/publish.sh <tag> <notes-file> <asset>...
#
# Needs `gh` authenticated (GH_TOKEN) with contents: write, and GITHUB_REPOSITORY. It refuses an asset name that appears twice, a draft that
# is not a draft or does not hold exactly the assets given, and a published release that is not immutable. Immutable releases are a
# repository setting that a GITHUB_TOKEN cannot read (the settings endpoint needs Administration read), so it is checked on the result: the
# release object carries `immutable`. A false there means the setting is off and this release can still be changed: the script fails, so
# that someone checks the release by hand.
set -euo pipefail
tag=${1:?usage: publish.sh <tag> <notes-file> <asset>...}
notes=${2:?usage: publish.sh <tag> <notes-file> <asset>...}
shift 2
[ "$#" -gt 0 ] || { echo "release: refused: no asset to publish" >&2; exit 1; }
repo=${GITHUB_REPOSITORY:?release: GITHUB_REPOSITORY is not set}
[ -s "$notes" ] || { echo "release: refused: $notes is missing or empty" >&2; exit 1; }
[[ "$tag" =~ ^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]] || { echo "release: refused: $tag is not a release tag (vX.Y.Z)" >&2; exit 1; }

names=$(for a in "$@"; do [ -f "$a" ] || { echo "release: refused: $a is not a file" >&2; exit 1; }; basename "$a"; done | LC_ALL=C sort)
dup=$(uniq -d <<<"$names")
[ -z "$dup" ] || { echo "release: refused: more than one asset is named $(tr '\n' ' ' <<<"$dup")" >&2; exit 1; }

batch=${RELEASE_UPLOAD_BATCH:-40}
pause=${RELEASE_UPLOAD_PAUSE:-45}
retry_wait=${RELEASE_UPLOAD_RETRY_WAIT:-120}
[[ "$batch" =~ ^[1-9][0-9]*$ ]] || { echo "release: refused: RELEASE_UPLOAD_BATCH '$batch' is not a positive number" >&2; exit 1; }
[[ "$pause" =~ ^[0-9]+$ ]] || { echo "release: refused: RELEASE_UPLOAD_PAUSE '$pause' is not a number of seconds" >&2; exit 1; }
[[ "$retry_wait" =~ ^[0-9]+$ ]] || { echo "release: refused: RELEASE_UPLOAD_RETRY_WAIT '$retry_wait' is not a number of seconds" >&2; exit 1; }

# A draft first: a release that is public cannot be changed once immutable, so every asset is attached before it is made public.
gh release create "$tag" --draft --verify-tag --title "atoom ${tag#v}" --notes-file "$notes"

errfile=$(mktemp)
trap 'rm -f "$errfile"' EXIT
fail_upload() { # message
    echo "release: $1" >&2
    echo "release: the draft of $tag is half filled: delete the draft by its id, then re-run the failed job (docs/release.md, \"When the release step fails\")" >&2
    exit 1
}
# upload_batch LABEL ARG...: one `gh release upload`; gh's stderr is kept in $errfile and then shown.
upload_batch() {
    local label=$1 rc=0
    shift
    echo "release: uploading batch $label"
    gh release upload "$tag" "$@" 2>"$errfile" || rc=$?
    cat "$errfile" >&2
    return "$rc"
}
total=$#
nbatches=$(((total + batch - 1) / batch))
files=("$@")
for ((i = 0, n = 1; i < total; i += batch, n++)); do
    [ "$n" -eq 1 ] || sleep "$pause"
    chunk=("${files[@]:i:batch}")
    if ! upload_batch "$n/$nbatches, ${#chunk[@]} files" "${chunk[@]}"; then
        if grep -qi 'secondary rate limit' "$errfile"; then
            echo "release: batch $n/$nbatches hit the secondary rate limit: waiting ${retry_wait}s, then one retry with --clobber" >&2
            sleep "$retry_wait"
            upload_batch "$n/$nbatches, ${#chunk[@]} files, retry" --clobber "${chunk[@]}" ||
                fail_upload "batch $n/$nbatches failed again: giving up"
        else
            fail_upload "batch $n/$nbatches failed with an error that is not the secondary rate limit: not retried"
        fi
    fi
done
state=$(gh release view "$tag" --json isDraft,tagName --jq '"\(.isDraft) \(.tagName)"')
[ "$state" = "true $tag" ] || { echo "release: refused: the draft is '$state'" >&2; exit 1; }
have=$(gh release view "$tag" --json assets --jq '.assets[].name' | LC_ALL=C sort)
[ "$have" = "$names" ] || {
    echo "release: refused: the draft does not hold exactly the assets given; missing or extra:" >&2
    diff <(echo "$names") <(echo "$have") >&2 || true
    exit 1
}
gh release edit "$tag" --draft=false --latest
immutable=$(gh api "repos/$repo/releases/tags/$tag" --jq .immutable) ||
    { echo "release: the release $tag is published but its immutability cannot be read: check it by hand" >&2; exit 1; }
[ "$immutable" = true ] || {
    echo "release: the release $tag is published but is NOT immutable ('$immutable'): immutable releases are off for this repository (plan R9); check the published release by hand" >&2
    exit 1
}
echo "release: $tag is published and immutable, with $# assets"
