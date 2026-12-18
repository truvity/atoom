#!/usr/bin/env bash
# The runner guard (tools/scripts/check-runners.sh) on its fixtures, tools/scripts/testdata/check-runners/<case>/: a case named pass-* must
# pass, and a case named refuse-* must be refused with the reason its expect.txt holds (so a case is refused for the reason it is about, not
# for another). A guard that passes everything fails this test.
#
#   tools/scripts/check-runners-test.sh
set -euo pipefail
cd "$(dirname "$0")/../.."
fixtures=tools/scripts/testdata/check-runners

fail=0
passed=0
refused=0
for d in "$fixtures"/*/; do
    d=${d%/}
    c=${d##*/}
    if out=$(bash tools/scripts/check-runners.sh "$d" 2>&1); then rc=0; else rc=$?; fi
    case "$c" in
        pass-*)
            if [ "$rc" -eq 0 ]; then
                echo "ok   $c: passes"
                passed=$((passed + 1))
            else
                echo "FAIL $c: refused (exit $rc), it had to pass:" >&2
                echo "$out" >&2
                fail=1
            fi
            ;;
        refuse-*)
            [ -s "$d/expect.txt" ] || { echo "FAIL $c: no expect.txt with the reason of the refusal" >&2; fail=1; continue; }
            want=$(head -n 1 "$d/expect.txt")
            if [ "$rc" -eq 1 ] && grep -qF -- "$want" <<<"$out"; then
                echo "ok   $c: refused ($want)"
                refused=$((refused + 1))
            else
                echo "FAIL $c: exit $rc, it had to be refused with \"$want\":" >&2
                echo "$out" >&2
                fail=1
            fi
            ;;
        *)
            echo "FAIL $c: a case is named pass-* or refuse-*" >&2
            fail=1
            ;;
    esac
done
[ "$passed" -gt 0 ] && [ "$refused" -gt 0 ] || { echo "check-runners-test: no pass-* or no refuse-* case ran" >&2; fail=1; }
[ "$fail" -eq 0 ] || exit 1
echo "check-runners-test: $passed case(s) pass and $refused are refused, each for its reason"
