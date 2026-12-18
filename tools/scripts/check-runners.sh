#!/usr/bin/env bash
# No workflow on master hands code of a pull request to a runner that is not GitHub-hosted. It FAILS CLOSED: what it cannot read is refused.
#
# Which workflows it holds. A workflow is trusted only when every trigger it has is push, schedule or workflow_dispatch, or workflow_call
# from trusted workflows only. Every other workflow is in scope (any other trigger: pull_request and its forms, merge_group, workflow_run,
# issue_comment, ...), and so is every workflow an in-scope one calls through `uses: ./.github/workflows/<file>`, followed to its end.
#
# What it refuses, in every workflow:
#   - an `on` it cannot read: it must be one unquoted `on:` at the start of a line, with one trigger name on the line or a block of
#     `<trigger>:` keys below it (no flow style, no quoted key, no `on :`, no `true:`), and the document's root must not be indented;
#   - YAML it does not read: anchors, aliases and merge keys (&x, *x, <<:), tags (!x), quoted keys, explicit keys (? x), flow mappings
#     ({...}, other than ${{ ... }}), a second document.
# And in every workflow in scope:
#   - a line that says `runs-on` or `uses:` in any form but `runs-on: <value>` and `uses: <value>` (or `- uses: <value>`);
#   - a `runs-on` that is not an exact GitHub-hosted label of the list below: a literal, a list of literals, or `${{ matrix.<key> }}` whose
#     every value in the file is one; a block, a group or any other expression is refused;
#   - a `{` inside a `strategy` block (a matrix from an expression or a flow mapping), and a matrix key that occurs in a form it does not read;
#   - the word `self-hosted` anywhere in its code (comments are not read; the content of a block scalar, a `run: |` script, is not code);
#   - a call of a reusable workflow of another repository, whose runners it cannot see.
#
# This check keeps such a workflow from being merged. It cannot stop the run of a fork's pull request from asking for a self-hosted runner:
# that run uses the workflow files of the pull request. The runners hold that line (README.md, "Development").
#
#   tools/scripts/check-runners.sh [<directory>]     the directory of the workflows, .github/workflows by default
#
# A call `./.github/workflows/<file>` is looked up as <directory>/<file>, so the fixtures of tools/scripts/check-runners-test.sh call each other.
set -euo pipefail
cd "$(dirname "$0")/../.."
dir=${1:-.github/workflows}
[ -d "$dir" ] || { echo "::error::check-runners: $dir is not a directory" >&2; exit 2; }

# The labels of GitHub-hosted runners, exactly (https://docs.github.com/en/actions/reference/runners/github-hosted-runners). A label
# that is not here is refused, a larger runner's own label included.
hosted_labels=' ubuntu-latest ubuntu-24.04 ubuntu-22.04 ubuntu-24.04-arm ubuntu-22.04-arm macos-latest macos-15 macos-14 macos-13 windows-latest windows-2025 windows-2022 '
# The triggers that do not run code of a pull request. workflow_call is trusted only when no workflow in scope calls it.
trusted_triggers=' push schedule workflow_dispatch workflow_call '

fail=0
bad() { echo "::error file=$1::check-runners: $1: $2" >&2; fail=1; }

# The code of a workflow, one line for each line of the file (so `grep -n` counts the file's lines): comments cut off, and the content of a
# block scalar (`key: |`, `key: >-`, `- |`) blank, since it is a string and not YAML.
code() {
    awk '
        function ind(s) { match(s, /^ */); return RLENGTH }
        {
            raw = $0
            if (inblock) {
                if (raw ~ /^[ \t]*$/ || ind(raw) > bcol) { print ""; next }
                inblock = 0
            }
            line = raw
            sub(/(^|[ \t])#.*$/, "", line)
            sub(/[ \t]+$/, "", line)
            if (line ~ /(:|^ *-)[ ]+[|>][-+0-9]*$/) {
                inblock = 1
                if (line ~ /^ *(- +)+[|>]/) { bcol = ind(line) } else { match(line, /^ *(- +)*/); bcol = RLENGTH }
            }
            print line
        }' "$1"
}

# The YAML of a workflow that this check does not read, one "<line>: <what>" a line.
unread_yaml() {
    code "$1" | awk '
        function no(what) { print NR ": " what }
        {
            line = $0
            if (line ~ /^[ \t]*$/) next
            if (!started) { started = 1; if (line ~ /^[ \t]/) no("the root of the document is indented") }
            if (line ~ /^ *\t/) no("a tab in the indentation")
            e = line
            gsub(/\$\{\{[^}]*\}\}/, "", e)
            # A flow mapping starts where a value starts; `{` inside a plain scalar (a shell ${VAR}) is text. `{}` alone holds no key.
            f = e
            sub(/: +\{\}$/, ":", f)
            if (f ~ /(^ *|: +|- +|[[,] *)\{/) no("a flow mapping ({...})")
            if (e ~ /(^ *|: +|- +|[[,] *)[&*][A-Za-z0-9_]/) no("a YAML anchor or alias (&x, *x)")
            if (e ~ /<< *:/) no("a YAML merge key (<<:)")
            if (e ~ /(^ *|: +|- +|[[,] *)!/) no("a YAML tag (!x)")
            if (e ~ /^ *(- +)*["'\''][^"'\'']*["'\''] *:( |$)/) no("a quoted key")
            if (e ~ /^ *(- +)*\?( |$)/) no("an explicit key (? x)")
            if (NR > 1 && e ~ /^(---|\.\.\.)( |$)/) no("a second YAML document")
        }'
}

# The triggers of a workflow, one a line; a line "!<why>" when its `on` is not in a form this check reads.
triggers() {
    code "$1" | awk '
        function ind(s) { match(s, /^ */); return RLENGTH }
        {
            line = $0
            if (st == 1) {
                if (line ~ /^[ ]*$/) next
                if (line ~ /^[^ ]/) st = 2
                else {
                    k = ind(line)
                    if (!kk) kk = k
                    if (k < kk) print "!line " NR ": the on block is not indented evenly"
                    else if (k == kk) {
                        if (line ~ /^ *[a-z_]+:( .*)?$/) { t = line; sub(/^ */, "", t); sub(/:.*/, "", t); print t; n++ }
                        else print "!line " NR ": an entry of the on block that is not a <trigger>: key"
                    }
                    next
                }
            }
            if (line ~ /^on:/) {
                if (found) { print "!line " NR ": a second on key"; next }
                found = 1
                v = line; sub(/^on: */, "", v)
                if (v == "") st = 1
                else if (v ~ /^[a-z_]+$/) { print v; n++ }
                else { print "!line " NR ": the on value is neither one trigger name nor a block (flow style or an alias)"; err++ }
                next
            }
            if (line ~ /^(on +:|On *:|ON *:|[Tt]rue *:|TRUE *:|[Yy]es *:|YES *:|[Yy] *:)/) { print "!line " NR ": an on key in a form this check does not read"; err++ }
        }
        END {
            if (!found && !err) print "!no on key that this check reads (an unquoted on: at the start of a line)"
            else if (found && !n && !err) print "!the on key names no trigger"
        }'
}

# The reusable workflows a workflow calls (`uses:` naming a .github/workflows/ file), one a line.
calls() {
    code "$1" | sed -nE "s/^ +(- +)?uses: +[\"']?([^\"' ]*\\.github\\/workflows\\/[^\"' ]+)[\"']?\$/\\2/p"
}

# Every value given to KEY in a workflow, one a line: `KEY: v`, `- KEY: v`, `KEY: [a, b]`, and a block list under `KEY:`. A line "!" for
# an occurrence of KEY that is in none of these forms, or a value it cannot read (a flow list that goes on to the next line).
values_of() {
    code "$1" | awk -v key="$2" '
        function trim(s) { sub(/^[ \t]+/, "", s); sub(/[ \t]+$/, "", s); return s }
        function ind(s) { match(s, /^ */); return RLENGTH }
        function value(v) { if (v ~ /^\[/ && v !~ /\]$/) print "!"; else print v }
        {
            line = $0
            if (inblock) {
                if (line ~ /^[ \t]*$/) next
                if (ind(line) >= kind && line ~ /^ *- +[^:]*$/) { v = line; sub(/^ *- +/, "", v); value(trim(v)); got++; next }
                inblock = 0
                if (!got) print "!"
            }
            if (match(line, "^ *(- +)?" key ":( |$)")) {
                v = trim(substr(line, RLENGTH + 1))
                if (v == "") { inblock = 1; got = 0; match(line, "^ *(- +)?"); kind = RLENGTH } else value(v)
            } else if (line ~ ("(^|[^A-Za-z0-9_-])" key " *:")) print "!"
        }
        END { if (inblock && !got) print "!" }' | items
}

# One label a line from `v`, `'v'` or `[a, "b"]`; "!" passes through.
items() {
    local v
    while IFS= read -r v; do
        if [[ "$v" == \[*\] ]]; then v=${v#[}; v=${v%]}; tr ',' '\n' <<<"$v"; else echo "$v"; fi
    done | sed -E "s/^[[:space:]]*[\"']?//; s/[\"']?[[:space:]]*\$//" | { grep -v '^$' || true; }
}

# all_hosted FILE WHAT LABELS...: every label is in the list of GitHub-hosted labels, and there is one at least.
all_hosted() {
    local f=$1 what=$2 l n=0
    shift 2
    for l in "$@"; do
        n=$((n + 1))
        if [ "$l" = "!" ]; then
            bad "$f" "$what: a value this check does not read (a flow list over lines, or the key in another form)"
        elif [[ "$hosted_labels" != *" $l "* ]]; then
            bad "$f" "$what: '$l' is not a GitHub-hosted runner label (${hosted_labels# })"
        fi
    done
    [ "$n" -gt 0 ] || bad "$f" "$what names no runner this check can read"
}

# The strategy blocks of a workflow that hold a `{`: a matrix made by an expression, or a flow mapping. One line number a line.
strategy_braces() {
    code "$1" | awk '
        function ind(s) { match(s, /^ */); return RLENGTH }
        {
            line = $0
            if (in_s && line !~ /^[ ]*$/ && ind(line) <= sind) in_s = 0
            if (match(line, /^ *strategy:/)) { in_s = 1; sind = ind(line); if (substr(line, RLENGTH + 1) ~ /[{]/) print NR; next }
            if (in_s && line ~ /[{]/) print NR
        }'
}

check_file() {
    local f=$1 why=$2 n line v key labels
    # A line of `grep -n` is split by hand: `read` with IFS=: drops a trailing colon (`runs-on:`).
    while IFS= read -r line; do
        n=${line%%:*}
        line=${line#*:}
        bad "$f" "line $n, $why: names a self-hosted runner: $(sed -E 's/^[[:space:]]+//' <<<"$line")"
    done < <(code "$f" | grep -n 'self-hosted' || true)
    while IFS= read -r n; do
        bad "$f" "line $n, $why: a strategy with a { (a matrix from an expression or a flow mapping), which this check does not read"
    done < <(strategy_braces "$f")
    while IFS= read -r line; do
        n=${line%%:*}
        line=${line#*:}
        if [[ "$line" =~ ^\ +(-\ +)?uses:\ +[^\ ]+$ ]]; then
            continue
        elif ! [[ "$line" =~ ^\ +runs-on:(\ .*)?$ ]]; then
            bad "$f" "line $n, $why: a runs-on or uses: in a form this check does not read: $(sed -E 's/^[[:space:]]+//' <<<"$line")"
            continue
        fi
        v=$(sed -E 's/^ +runs-on: *//' <<<"$line")
        if [ -z "$v" ]; then
            bad "$f" "line $n, $why: a runs-on that is a block or a group, which this check does not read; name a GitHub-hosted label"
        elif [[ "$v" =~ ^\$\{\{\ *matrix\.([A-Za-z0-9_-]+)\ *\}\}$ ]]; then
            key=${BASH_REMATCH[1]}
            mapfile -t labels < <(values_of "$f" "$key")
            all_hosted "$f" "line $n, $why: runs-on is matrix.$key" ${labels[@]+"${labels[@]}"}
        elif [[ "$v" == *"\${{"* ]]; then
            bad "$f" "line $n, $why: runs-on is an expression this check cannot resolve ($v); use a literal label or \${{ matrix.<key> }}"
        else
            mapfile -t labels < <(items <<<"$v")
            all_hosted "$f" "line $n, $why: runs-on" ${labels[@]+"${labels[@]}"}
        fi
    done < <(code "$f" | grep -nE 'runs-on|uses *:' || true)
}

mapfile -t files < <(find "$dir" -maxdepth 1 -type f \( -name '*.yaml' -o -name '*.yml' \) | LC_ALL=C sort)
[ "${#files[@]}" -gt 0 ] || { echo "::error::check-runners: no workflow in $dir" >&2; exit 1; }

# Every workflow: YAML this check reads, and an `on` it reads. A workflow with a trigger outside the trusted ones starts the scope.
declare -A why=()
queue=()
for f in "${files[@]}"; do
    while IFS= read -r line; do
        bad "$f" "line $line, which this check does not read"
    done < <(unread_yaml "$f")
    mapfile -t ts < <(triggers "$f")
    untrusted=()
    for t in ${ts[@]+"${ts[@]}"}; do
        case "$t" in
            '!'*) bad "$f" "${t#!}" ;;
            *) [[ "$trusted_triggers" == *" $t "* ]] || untrusted+=("$t") ;;
        esac
    done
    if [ "${#untrusted[@]}" -gt 0 ]; then
        why[$f]="started by $(IFS=,; echo "${untrusted[*]}")"
        queue+=("$f")
    fi
done

# Then everything they call, breadth first.
i=0
while [ "$i" -lt "${#queue[@]}" ]; do
    f=${queue[$i]}
    i=$((i + 1))
    while IFS= read -r ref; do
        [ -n "$ref" ] || continue
        case "$ref" in
            ./.github/workflows/*) callee=$dir/${ref##*/} ;;
            *)
                bad "$f" "${why[$f]}: calls $ref, a reusable workflow of another repository whose runners this check cannot see"
                continue
                ;;
        esac
        [ -f "$callee" ] || { bad "$f" "${why[$f]}: calls $ref, which is not there"; continue; }
        if [ -z "${why[$callee]:-}" ]; then
            why[$callee]="called by ${f##*/} (${why[$f]})"
            queue+=("$callee")
        fi
    done < <(calls "$f")
done

for f in ${queue[@]+"${queue[@]}"}; do
    check_file "$f" "${why[$f]}"
done

[ "$fail" -eq 0 ] || exit 1
echo "check-runners: ${#queue[@]} of ${#files[@]} workflows in $dir can run code of a pull request, and they run it on GitHub-hosted runners only"
