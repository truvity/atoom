#!/usr/bin/env bash
# Holds one Lambda extension zip to the layout Lambda expects and record 0038 gives it (the shape lambda-extension): exactly one entry,
# extensions/atoom-<id>, a regular file of mode 0755 made on Unix (so that Lambda unpacks it executable into /opt/extensions and starts
# it), no zip comment, and the executable byte for byte the one given (the executable of the driver's linux/arm64 tarball).
#
#   tools/release/check-lambda-zip.sh <zip> <id> <executable>
#
# tools/release/check-dist.sh runs it for every zip of a release, and tools/release/test-candidate.sh on fixtures. It needs zipinfo and
# unzip (Info-ZIP), which the hosted runners have.
set -euo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=tools/release/drivers.sh
. "$here/drivers.sh"

[ "$#" -eq 3 ] || { echo "usage: check-lambda-zip.sh <zip> <id> <executable>" >&2; exit 2; }
zip=$1
id=$2
exe=$3
name=$(basename "$zip")
entry=$(lambda_entry "$id")
fail=0
bad() { echo "check-lambda-zip: $name: $*" >&2; fail=1; }

[ -f "$zip" ] || { echo "check-lambda-zip: $zip is not a file" >&2; exit 1; }
[ -f "$exe" ] || { echo "check-lambda-zip: $exe is not a file" >&2; exit 1; }
entries=$(zipinfo -1 "$zip" 2>/dev/null) || { echo "check-lambda-zip: $name is not a zip" >&2; exit 1; }
[ "$entries" = "$entry" ] || bad "holds '$(tr '\n' ' ' <<<"$entries")', not exactly $entry"
if [ "$fail" -eq 0 ]; then
    # -rwxr-xr-x  2.0 unx  <size> <type> <method> <date> <time> <name>
    read -r mode _ system _ <<<"$(zipinfo -s "$zip" "$entry")"
    [ "$mode" = "-rwxr-xr-x" ] || bad "$entry has the mode $mode, not -rwxr-xr-x"
    [ "$system" = unx ] || bad "$entry was made on '$system', not unx: Lambda would not read its mode"
    [ "$(unzip -p "$zip" "$entry" | sha256sum | cut -d' ' -f1)" = "$(sha256sum <"$exe" | cut -d' ' -f1)" ] ||
        bad "$entry is not the executable $(basename "$exe"), byte for byte"
fi
[ -z "$(unzip -z "$zip" | sed 1d)" ] || bad "has a zip comment"
[ "$fail" -eq 0 ] || exit 1
echo "check-lambda-zip: $name holds $entry alone, mode 0755, the executable byte for byte"
