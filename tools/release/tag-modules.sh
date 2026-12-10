#!/usr/bin/env bash
# The module tags of a release, made by the release workflow once the root tag exists (decision 0045).
#
#   tools/release/tag-modules.sh [--dry-run] vX.Y.Z
#
# The release bot cuts the root tag vX.Y.Z and nothing else (the shared auto-release workflow knows no modules). A Go library in a
# subdirectory is released by a tag that carries its directory (`store/dynamodb/vX.Y.Z` is how `go get github.com/truvity/atoom/store/dynamodb@vX.Y.Z`
# finds it), so the release workflow makes them: one annotated, unsigned tag for every Go library, on the commit that the root tag names, and
# pushes them together (`git push --atomic`: all or none). The libraries are the ones of tools/release/common.sh `go_libraries`, the list that
# `just release-tag` and verify-tags.sh use, so there is one list.
#
# It refuses, and makes nothing, unless: the root tag exists and names the checked-out commit; the tree is a prepared release of X.Y.Z
# (tree_problems in common.sh: the Cargo version, the sibling requires, the changelog, no replace); and no module tag of this version exists at
# another commit, here or on origin. A tag of the set that already exists at the root tag's commit is kept (a re-run of the job, or a set that a
# person began with `just release-tag`, signed or not), so the job can be run again. A tag is never moved or deleted.
#
# The push needs the right to create a tag that the rulesets (`*/v*`) leave to the release App only: the workflow passes the App's installation token
# in GH_TOKEN, and the script hands it to git as an Authorization header for this one push, never writing it to a file. Without GH_TOKEN the
# push goes as git is configured (the rehearsal pushes to a bare repository of its own). The tagger is GIT_COMMITTER_NAME and GIT_COMMITTER_EMAIL.
#
# --dry-run runs every check and prints the tags that it would make, and makes and pushes none.
set -euo pipefail
cd "$(dirname "$0")/../.."
# shellcheck source=tools/release/common.sh
. tools/release/common.sh

dry=0
if [ "${1:-}" = "--dry-run" ]; then
    dry=1
    shift
fi
tag=${1:-}
version=${tag#v}
if [[ "$tag" != v* ]] || ! valid_version "$version"; then die "usage: tag-modules.sh [--dry-run] vX.Y.Z (got '${tag}')"; fi

problems=0
refuse() { echo "tag-modules: refused: $*" >&2; problems=$((problems + 1)); }

head=$(git rev-parse HEAD)
root=$(git rev-parse --verify --quiet "refs/tags/$tag^{commit}") || die "the root tag $tag is not in this clone (fetch the tags)"
[ "$root" = "$head" ] || refuse "the tag $tag names $root, not the checked-out commit $head"
while IFS= read -r problem; do
    [ -z "$problem" ] || refuse "$problem"
done < <(tree_problems "$version")

# An origin that cannot be read gives an empty list here (it fails open). That is harmless: a tag that is there at another commit is then not seen,
# and the atomic push below is rejected by origin for it (a tag is never moved), so nothing is overwritten and the job fails.
remote_tags=$(git ls-remote --tags origin 2>/dev/null || true)
new=()
for dir in $(go_libraries); do
    t="$dir/$tag"
    # The commit of the tag here and on origin (an annotated or a signed tag is an object of its own: `^{}` is the commit it names).
    local_at=$(git rev-parse --verify --quiet "refs/tags/$t^{commit}" || true)
    remote_at=$(awk -v r="refs/tags/$t^{}" '$2 == r { print $1 }' <<<"$remote_tags")
    [ -n "$remote_at" ] || remote_at=$(awk -v r="refs/tags/$t" '$2 == r { print $1 }' <<<"$remote_tags")
    if [ -n "$local_at" ] && [ "$local_at" != "$head" ]; then refuse "the tag $t names $local_at in this clone, not $head"; continue; fi
    if [ -n "$remote_at" ] && [ "$remote_at" != "$head" ]; then refuse "the tag $t names $remote_at on origin, not $head"; continue; fi
    # Already there at this commit, here or on origin: kept. One that origin has and this clone has not was fetched by `git fetch --tags` in the
    # job; a clone that did not fetch it is refused below rather than guessed at.
    if [ -n "$remote_at" ] && [ -z "$local_at" ]; then refuse "the tag $t is on origin but not in this clone (fetch the tags)"; continue; fi
    [ -n "$local_at" ] && [ -n "$remote_at" ] && continue
    new+=("$t")
done
[ "$problems" -eq 0 ] || exit 1

total=$(go_libraries | grep -c . || true)
if [ "$dry" -eq 1 ]; then
    echo "tag-modules (dry run): every check passed; on $head it would make and push ${#new[@]} of the $total annotated module tags:"
    [ "${#new[@]}" -eq 0 ] || printf '  %s\n' "${new[@]}"
    exit 0
fi
if [ "${#new[@]}" -eq 0 ]; then
    echo "tag-modules: all $total module tags of $tag are on origin at $head already"
    exit 0
fi

# Make the tags that are not in this clone (a tag that is here but not on origin is only pushed), annotated and never signed: the identity
# that cuts it is the App's, and what the trust rests on is the ruleset that lets only that identity create it (decision 0045).
made=()
rollback() {
    for t in "${made[@]}"; do git tag -d "$t" >/dev/null; done
    echo "tag-modules: a tag failed; the tags made so far were deleted: nothing was pushed" >&2
}
trap rollback ERR
for t in "${new[@]}"; do
    if ! git rev-parse --verify --quiet "refs/tags/$t" >/dev/null; then
        git -c tag.gpgsign=false tag -a -m "atoom $version" "$t" "$head"
        made+=("$t")
    fi
done
trap - ERR

refs=()
for t in "${new[@]}"; do refs+=("refs/tags/$t"); done
if [ -n "${GH_TOKEN:-}" ]; then
    # What actions/checkout does: the credential is an environment-borne header for this push, and is masked in the log.
    auth=$(printf 'x-access-token:%s' "$GH_TOKEN" | base64 -w0)
    [ -z "${GITHUB_ACTIONS:-}" ] || echo "::add-mask::$auth"
    GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0="http.https://github.com/.extraheader" GIT_CONFIG_VALUE_0="AUTHORIZATION: basic $auth" \
        git push --atomic origin "${refs[@]}"
else
    git push --atomic origin "${refs[@]}"
fi
echo "tag-modules: pushed ${#new[@]} annotated module tags of $tag at $head"
