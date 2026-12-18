#!/usr/bin/env bash
# Holds every file that spells a pinned runtime to versions.yaml (docs/archive/extraction-plan.md, "Pinned runtimes"): the devbox packages, the Rust
# toolchain and edition, the Go directive and toolchain of go.work and of every go.mod, the ConnectRPC and Protobuf requirements of
# every go.mod, the exact pins of the Rust runtimes in every Cargo.toml, and the checksum of the Go toolchain of the native release build.
# It also holds the templates of the release images (deploy/release) to a pinned version of every Debian package they take.
#
#   tools/scripts/check-versions.sh
#   ATOOM_RELEASE_TEMPLATES=<directory> tools/scripts/check-versions.sh     the templates of another directory
set -euo pipefail
cd "$(dirname "$0")/../.."

fail=0
bad() { echo "check-versions: $*" >&2; fail=1; }

declare -A v
while IFS= read -r line; do
    [[ "$line" =~ ^[[:space:]]*# || -z "${line// /}" ]] && continue
    key=${line%%:*}
    val=${line#*:}
    val=${val%%#*}
    val=$(echo "$val" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//' -e 's/^"\(.*\)"$/\1/')
    v[$key]=$val
done <versions.yaml
for k in go go_toolchain rust rust_edition buf go_connect go_protobuf protoc_gen_go rust_connectrpc rust_buffa rust_connectrpc_build; do
    [ -n "${v[$k]:-}" ] || bad "versions.yaml has no value for $k"
done
[ "$fail" -eq 0 ] || exit 1

want() { # file what got expected
    [ "$3" = "$4" ] || bad "$1: $2 is '$3', versions.yaml says '$4'"
}

want devbox.json "package buf" "$(jq -r '.packages.buf' devbox.json)" "${v[buf]}"
want devbox.json "package protoc-gen-go" "$(jq -r '.packages["protoc-gen-go"]' devbox.json)" "${v[protoc_gen_go]}"

want rust-toolchain.toml "channel" "$(sed -n 's/^channel *= *"\(.*\)"/\1/p' rust-toolchain.toml)" "${v[rust]}"
want Cargo.toml "workspace rust-version" "$(sed -n 's/^rust-version *= *"\(.*\)"/\1/p' Cargo.toml)" "${v[rust]}"
want Cargo.toml "workspace edition" "$(sed -n 's/^edition *= *"\(.*\)"/\1/p' Cargo.toml)" "${v[rust_edition]}"

check_go_header() { # file
    want "$1" "go directive" "$(sed -n 's/^go \([0-9.]*\)$/\1/p' "$1")" "${v[go]}"
    want "$1" "toolchain directive" "$(sed -n 's/^toolchain \(go[0-9.]*\)$/\1/p' "$1")" "${v[go_toolchain]}"
}
check_go_header go.work
# The native build of the release (tools/release/native-build.sh) takes its Go toolchain from go.dev and checks the SHA-256 pinned here.
for a in amd64 arm64; do
    grep -qE "^${v[go_toolchain]}\.linux-$a\.tar\.gz [0-9a-f]{64}\$" tools/release/go-toolchain.sha256 ||
        bad "tools/release/go-toolchain.sha256: no SHA-256 for ${v[go_toolchain]}.linux-$a.tar.gz, the toolchain of versions.yaml"
done
while IFS= read -r f; do
    check_go_header "$f"
    got=$(awk '$1 == "connectrpc.com/connect" || ($1 == "require" && $2 == "connectrpc.com/connect") { print ($1 == "require" ? $3 : $2) }' "$f")
    [ -z "$got" ] || want "$f" "connectrpc.com/connect" "$got" "${v[go_connect]}"
    got=$(awk '$1 == "google.golang.org/protobuf" || ($1 == "require" && $2 == "google.golang.org/protobuf") { print ($1 == "require" ? $3 : $2) }' "$f")
    [ -z "$got" ] || want "$f" "google.golang.org/protobuf" "$got" "${v[go_protobuf]}"
done < <(find . -name go.mod -not -path './.git/*' -not -path './.devbox/*' -not -path '*/testdata/*' -not -path '*/target/*' | sort)

while IFS= read -r f; do
    for pair in "connectrpc:rust_connectrpc" "buffa:rust_buffa" "buffa-types:rust_buffa" "connectrpc-build:rust_connectrpc_build"; do
        crate=${pair%%:*}
        key=${pair#*:}
        # `crate = "=0.9.1"` and `crate = { version = "=0.9.1", ... }`, in a dependency table.
        while IFS= read -r got; do
            [ -z "$got" ] || want "$f" "$crate" "$got" "${v[$key]}"
        done < <(sed -n -E "s/^${crate} *= *\"([^\"]*)\".*/\1/p; s/^${crate} *= *\{.*version *= *\"([^\"]*)\".*/\1/p" "$f")
    done
done < <(find . -name Cargo.toml -not -path './.git/*' -not -path './.devbox/*' -not -path '*/testdata/*' -not -path '*/target/*' | sort)

# The images of the release take no package at a version that floats: every `apt-get` or `apt` `install` or `download` of a template of
# deploy/release names `package=version`, with a version and no wildcard, and a version given as `$NAME` has a default (`ARG NAME=<version>`,
# which Renovate moves), so the tag run takes the version the candidate smoked. The bases are pinned by digest, but a digest does not pin
# what apt fetches. ATOOM_RELEASE_TEMPLATES names another directory of templates (to show a refusal on a template made for it).
templates=${ATOOM_RELEASE_TEMPLATES:-deploy/release}
version_re='^[0-9][A-Za-z0-9.+~:-]*$'

# The shell commands of a template, one a line, as "<line>:<command>": a line that ends with a backslash goes on with the next, and the
# whole is cut at ;, &&, || and |.
commands() {
    awk '
        function out(   k, n, parts) { n = split(buf, parts, /;|&&|\|\||\|/); for (k = 1; k <= n; k++) print start ":" parts[k]; buf = "" }
        {
            line = $0
            if (buf == "") start = NR
            if (sub(/\\[ \t]*$/, "", line)) { buf = buf line " "; next }
            buf = buf line
            out()
        }
        END { if (buf != "") out() }' "$1"
}

# is_version WHERE WHAT VALUE: VALUE is a Debian version with no wildcard.
is_version() {
    if [[ "$3" == *[*?]* ]]; then
        bad "$1: $2 '$3' has a wildcard; name one version"
    elif ! [[ "$3" =~ $version_re ]]; then
        bad "$1: $2 '$3' is not a version (it must match $version_re)"
    fi
}

check_template() {
    local f=$1 line n cmd words i w sub p ver var defs def pkgs
    while IFS= read -r line; do
        n=${line%%:*}
        cmd=${line#*:}
        read -ra words <<<"$cmd"
        # The apt program, after RUN, an assignment or anything else.
        for ((i = 0; i < ${#words[@]}; i++)); do
            case "${words[$i]}" in apt-get | apt | */apt-get | */apt) break ;; esac
        done
        [ "$i" -lt "${#words[@]}" ] || continue
        sub=
        pkgs=()
        for ((i = i + 1; i < ${#words[@]}; i++)); do
            w=${words[$i]}
            case "$w" in
                -o | -t | -c | --option | --target-release | --config-file) i=$((i + 1)); continue ;;
                -*) continue ;;
            esac
            if [ -z "$sub" ]; then sub=$w; else pkgs+=("$w"); fi
        done
        case "$sub" in install | download) ;; *) continue ;; esac
        for p in ${pkgs[@]+"${pkgs[@]}"}; do
            p=${p//\"/}
            p=${p//\'/}
            if [[ "$p" != *=* ]]; then
                bad "$f:$n: apt $sub takes '$p' at no pinned version (write name=version)"
                continue
            fi
            ver=${p#*=}
            if [[ "$ver" =~ ^\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?$ ]]; then
                var=${BASH_REMATCH[1]}
                defs=$(sed -n -E "s/^ARG[[:space:]]+${var}=//p" "$f")
                if [ -z "$defs" ]; then
                    bad "$f:$n: the version of '${p%%=*}' is \$$var, which has no ARG $var=<version> default"
                    continue
                fi
                while IFS= read -r def; do
                    def=${def//\"/}
                    is_version "$f:$n" "the default of ARG $var, the version of '${p%%=*}'," "$def"
                done <<<"$defs"
            else
                is_version "$f:$n" "the version of '${p%%=*}'" "$ver"
            fi
        done
    done < <(commands "$f")
}

found=0
for f in "$templates"/*.tmpl; do
    [ -f "$f" ] || continue
    found=$((found + 1))
    check_template "$f"
done
[ "$found" -gt 0 ] || bad "$templates holds no image template (*.tmpl)"

[ "$fail" -eq 0 ] || exit 1
echo "check-versions: every pinned runtime agrees with versions.yaml, and every package of the images names its version"
