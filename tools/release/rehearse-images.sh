#!/usr/bin/env bash
# The push of the images, rehearsed against a throw-away registry on a loopback port (`just release-images-rehearsal`): the tag run pushes to
# ghcr.io for the first time on a real release, so the candidate pushes the same images, with the same script, to a registry that it starts
# and throws away. It checks what the release checks: a multi-architecture manifest with every platform of the release and a provenance
# attestation, every image pullable by digest with no credential, a second push from the same commit that keeps the digests, an SBOM for
# every image, and the refusal of a tag that holds another image: one whose revision label names another commit, and three whose label
# names this commit but whose executable, entrypoint or environment is not the release's.
#
#   tools/release/rehearse-images.sh <version>
#
# Needs docker, syft, and the files of dist/release (the images are made from the tarballs). It pushes nothing outside the container.
set -euo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=tools/release/drivers.sh
. "$here/drivers.sh"
root=$(atoom_root)
cd "$root"
version=${1:?usage: rehearse-images.sh <version>}

port=${ATOOM_REHEARSAL_PORT:-5055}
name=atoom-rehearsal-registry-$$
registry=localhost:$port/truvity
docker run --detach --rm --name "$name" --publish "127.0.0.1:$port:5000" \
    'registry:2@sha256:a3d8aaa63ed8681a604f1dea0aa03f100d5895b6a58ace528858a7b332415373' >/dev/null
trap 'docker stop "$name" >/dev/null 2>&1 || true; docker buildx rm atoom-release >/dev/null 2>&1 || true' EXIT
for _ in $(seq 1 30); do curl --silent --fail "http://localhost:$port/v2/" >/dev/null 2>&1 && break; sleep 1; done

tools/release/images.sh push "$version" "$registry"
first=$(cat dist/release-images.txt)
n=$(wc -l <dist/release-images.txt)
[ "$n" -eq "$(driver_ids | wc -l)" ] || { echo "rehearsal: $n images listed, the table has $(driver_ids | wc -l)" >&2; exit 1; }

# Every image is a manifest list with every platform of the release, and carries an attestation.
while IFS= read -r ref; do
    out=$(docker buildx imagetools inspect "$ref")
    for a in $(release_arches); do
        grep -q "Platform:.*linux/$a" <<<"$out" || { echo "rehearsal: $ref has no linux/$a" >&2; exit 1; }
    done
    grep -q 'attestation-manifest' <<<"$out" || { echo "rehearsal: $ref has no provenance attestation" >&2; exit 1; }
done <dist/release-images.txt
echo "rehearsal: every image holds every platform and a provenance attestation"

tools/release/images.sh check-public dist/release-images.txt
tools/release/images.sh push "$version" "$registry" >/dev/null
[ "$first" = "$(cat dist/release-images.txt)" ] || { echo "rehearsal: a second push from the same commit changed a digest" >&2; exit 1; }
echo "rehearsal: a second push from the same commit keeps every digest"

sboms=$(mktemp -d)
trap 'rm -rf "$sboms"; docker stop "$name" >/dev/null 2>&1 || true; docker buildx rm atoom-release >/dev/null 2>&1 || true' EXIT
ATOOM_SBOM_INSECURE=1 tools/release/images.sh sboms dist/release-images.txt "$sboms"
for id in $(driver_ids); do
    jq -e '.spdxVersion | startswith("SPDX-")' "$sboms/$(image_name "$id").sbom.spdx.json" >/dev/null || { echo "rehearsal: no SBOM for $id" >&2; exit 1; }
done
echo "rehearsal: an SPDX SBOM for every image"

# A tag that already holds an image is kept only when the image is this release's. Four forged images of the first driver, each under a
# namespace of its own on the throw-away registry, must be refused by the push, each for its reason: one whose revision label names another
# commit; and three whose label names this commit (anyone who can push to a package can write the label) but whose executable is not the
# tarball's, whose entrypoint is another file, or whose config adds an environment variable (LD_PRELOAD). images.sh holds a kept image's
# platforms, config and executable to the release's; its other layers are not proven. These run last: a refused push leaves
# dist/release-images.txt short.
fid=$(driver_ids | head -n 1)
fbin=$(binary_name "$fid")
platforms=$(for a in $(release_arches); do printf 'linux/%s,' "$a"; done)
platforms=${platforms%,}
commit=$(git rev-parse HEAD)
# rewrite FILE SED-SCRIPT: the file through sed, in place (no `sed -i`, which differs between GNU and BSD).
rewrite() { sed "$2" "$1" >"$1.forged"; mv "$1.forged" "$1"; }
forge() { # namespace how: push a forged image of the first driver at <registry>/<namespace>/atoom-<id>:<version>
    local ns=$1 how=$2 ctx a
    ctx=$(mktemp -d)
    cp -R "dist/images/$fid/." "$ctx/"
    if [ "$how" != other-commit ]; then
        grep -q "image.revision=\"$commit\"" "$ctx/Dockerfile" || { echo "rehearsal: the forged image does not name this commit" >&2; exit 1; }
    fi
    case "$how" in
        other-commit)
            rewrite "$ctx/Dockerfile" "s|org.opencontainers.image.revision=\"$commit\"|org.opencontainers.image.revision=\"0000000000000000000000000000000000000000\"|"
            grep -q 'image.revision="0000000000000000000000000000000000000000"' "$ctx/Dockerfile" ||
                { echo "rehearsal: the revision label of the forged image was not replaced" >&2; exit 1; }
            ;;
        other-bytes)
            for a in $(release_arches); do printf 'forged' >>"$ctx/linux/$a/$fbin"; done
            ;;
        other-entrypoint)
            rewrite "$ctx/Dockerfile" 's|^ENTRYPOINT .*|ENTRYPOINT ["/usr/bin/forged"]|'
            grep -qx 'ENTRYPOINT \["/usr/bin/forged"\]' "$ctx/Dockerfile" || { echo "rehearsal: the entrypoint of the forged image was not replaced" >&2; exit 1; }
            ;;
        other-env)
            printf 'ENV LD_PRELOAD=/usr/lib/forged.so\n' >>"$ctx/Dockerfile"
            ;;
    esac
    docker buildx build --quiet --builder atoom-release --platform "$platforms" --provenance=false \
        --tag "$registry/$ns/$(image_name "$fid"):$version" --push "$ctx" >/dev/null
    rm -rf "$ctx"
}
expect_refused() { # namespace what reason: the push refuses the tag, and says the reason
    local out
    if out=$(tools/release/images.sh push "$version" "$registry/$1" 2>&1); then
        echo "rehearsal: $2 was kept; it had to be refused" >&2
        echo "$out" >&2
        exit 1
    fi
    if ! { grep -q 'images: refused: ' <<<"$out" && grep -qF -- "$3" <<<"$out"; }; then
        echo "rehearsal: $2: the push failed, but not with the refusal expected ($3):" >&2
        echo "$out" >&2
        exit 1
    fi
    echo "rehearsal: $2: refused"
}
forge forged-commit other-commit
expect_refused forged-commit "an image whose revision label names another commit" "was not built from $commit"
forge forged-bytes other-bytes
expect_refused forged-bytes "an image with this commit's label whose executable is not the tarball's" "the tarball's executable has"
forge forged-entrypoint other-entrypoint
expect_refused forged-entrypoint "an image with this commit's label whose entrypoint is another file" '"Entrypoint":["/usr/bin/forged"]'
forge forged-env other-env
expect_refused forged-env "an image with this commit's label whose config adds LD_PRELOAD" 'LD_PRELOAD=/usr/lib/forged.so'

echo "rehearsal: the images can be pushed, pulled, kept and described, and a tag that holds another image is refused"
