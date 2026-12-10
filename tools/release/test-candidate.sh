#!/usr/bin/env bash
# Tests of the candidate scripts on fixtures, with no build and no network (`just release-candidate-test`, part of `just check`):
# candidate-scope.sh on a throw-away repository (the heading of CHANGELOG.md decides), and the evidence gate with candidate-mutants.sh on
# a directory of made-up files, publish.sh against a stand-in for gh, and the Lambda extension zips (record 0038): their names, the rows
# that have one, their layout and that two builds are the same bytes. The real candidate runs the same mutants on its own bytes.
set -euo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
fails=0
ok() { echo "test-candidate: ok: $*"; }
no() { echo "test-candidate: FAILED: $*" >&2; fails=$((fails + 1)); }
expect() { # what want got
    if [ "$2" = "$3" ]; then ok "$1"; else no "$1: wanted '$2', got '$3'"; fi
}

# candidate-scope.sh
repo=$tmp/repo
mkdir "$repo"
g() { git -C "$repo" -c user.name=t -c user.email=t@example.invalid -c commit.gpgsign=false -c tag.gpgsign=false "$@"; }
g init -q -b master
# heading TEXT NOTE: a commit whose CHANGELOG.md starts with the section TEXT (NOTE makes two commits differ when their headings do not).
heading() { printf '# Changelog\n\n%s\n\nnotes %s\n' "$1" "$2" >"$repo/CHANGELOG.md"; g add -A; g commit -q -m "$1 $2"; g rev-parse HEAD; }
scope() { (cd "$repo" && "$here/candidate-scope.sh" "$1" "$2" | tr '\n' ' '); }
a=$(heading "## Unreleased" 1)
b=$(heading "## Unreleased" 2)
c=$(heading "## 0.2.0 - 2026-11-20" 3)
d=$(heading "## 0.2.0 - 2026-11-21" 4)
expect "an unchanged heading is no candidate" "run=false reason=the head of CHANGELOG.md did not change (## Unreleased) " "$(scope "$a" "$b")"
expect "a version heading is a candidate" "run=true version=0.2.0 " "$(scope "$b" "$c")"
expect "the first push has nothing to compare" "run=false reason=the push has no commit before it to compare with " "$(scope 0000000000000000000000000000000000000000 "$c")"
g tag v0.2.0 "$c"
expect "a tagged version is no candidate" "run=false reason=v0.2.0 is already tagged " "$(scope "$b" "$d")"
e=$(heading "## Unreleased" 5)
expect "going back to Unreleased is no candidate" "run=false reason=the head of CHANGELOG.md is '## Unreleased': 'Unreleased' is not a release version (X.Y.Z) " "$(scope "$d" "$e")"
f=$(heading "## 0.3.0-rc.1" 6)
expect "a pre-release version is no candidate" "run=false reason=the head of CHANGELOG.md is '## 0.3.0-rc.1': '0.3.0-rc.1' is not a release version (X.Y.Z) " "$(scope "$e" "$f")"

# The heading with the `v` (decision 0045), with and without a date, and the old one without it, are the same version; the bot's em dash too.
g2=$(heading "## v0.4.0 - 2026-12-11" 7)
expect "a v heading is a candidate" "run=true version=0.4.0 " "$(scope "$f" "$g2")"
h2=$(heading "## v0.4.0" 8)
expect "a v heading without a date is a candidate" "run=true version=0.4.0 " "$(scope "$f" "$h2")"
i2=$(heading "## v0.4.0 — 2026-12-11" 9)
expect "a v heading with the bot's dash is a candidate" "run=true version=0.4.0 " "$(scope "$f" "$i2")"
j2=$(heading "## v0.5.0-rc.1" 10)
expect "a v pre-release is no candidate" "run=false reason=the head of CHANGELOG.md is '## v0.5.0-rc.1': '0.5.0-rc.1' is not a release version (X.Y.Z) " "$(scope "$g2" "$j2")"
k2=$(heading "## vault" 11)
expect "a word that starts with v is no candidate" "run=false reason=the head of CHANGELOG.md is '## vault': 'ault' is not a release version (X.Y.Z) " "$(scope "$g2" "$k2")"

# publish.sh against a stand-in for gh: the order (draft, check, publish, immutability), the batches of the uploads and the one retry of a
# batch that the secondary rate limit refused, and the refusals
bin=$tmp/bin
mkdir "$bin" "$tmp/assets" "$tmp/dup"
cat >"$bin/gh" <<'STUB'
#!/usr/bin/env bash
# A stand-in for gh: it logs every call and answers what publish.sh asks. FAKE_IMMUTABLE and FAKE_DROP shape the answers. A `release create`
# makes a draft with the assets it is given (publish.sh gives none), and a `release upload` adds files to it; an asset that is already there
# is refused unless --clobber is given. FAKE_FAIL_FILE names a file: an upload of a batch that holds it fails FAKE_FAIL_TIMES times
# (default 1), after it has stored the first file of the batch, with the answer FAKE_FAIL_KIND (`rate`: gh's 403 of the secondary rate
# limit, or `other`: a 500).
echo "$*" >>"$FAKE_LOG"
case "$1 $2" in
    "release create")
        shift 2; tag=$1; shift
        : >"$FAKE_STATE"
        while [ "$#" -gt 0 ]; do
            case "$1" in --title | --notes-file) shift 2 ;; --draft | --verify-tag) shift ;; *) basename "$1" >>"$FAKE_STATE"; shift ;; esac
        done
        ;;
    "release upload")
        shift 3; clobber=false; files=()
        for a in "$@"; do if [ "$a" = --clobber ]; then clobber=true; else files+=("$(basename "$a")"); fi; done
        if [ -n "${FAKE_FAIL_FILE:-}" ] && printf '%s\n' "${files[@]}" | grep -qx "$FAKE_FAIL_FILE"; then
            done_before=$(cat "$FAKE_STATE.fails" 2>/dev/null || echo 0)
            if [ "$done_before" -lt "${FAKE_FAIL_TIMES:-1}" ]; then
                echo $((done_before + 1)) >"$FAKE_STATE.fails"
                if ! grep -qx "${files[0]}" "$FAKE_STATE"; then echo "${files[0]}" >>"$FAKE_STATE"; fi
                case "${FAKE_FAIL_KIND:-rate}" in
                    rate) echo "HTTP 403: You have exceeded a secondary rate limit. Please wait a few minutes before you try again. (https://uploads.example.invalid/x)" >&2 ;;
                    *) echo "HTTP 500: Server Error" >&2 ;;
                esac
                exit 1
            fi
        fi
        for f in "${files[@]}"; do
            if grep -qx "$f" "$FAKE_STATE"; then
                if [ "$clobber" = true ]; then grep -vx "$f" "$FAKE_STATE" >"$FAKE_STATE.new" || true; mv "$FAKE_STATE.new" "$FAKE_STATE"
                else echo "HTTP 422: Validation Failed: already_exists $f" >&2; exit 1; fi
            fi
            echo "$f" >>"$FAKE_STATE"
        done
        ;;
    "release view")
        case "$*" in
            *isDraft*) echo "true $3" ;;
            *assets*) if [ -n "${FAKE_DROP:-}" ]; then grep -v "$FAKE_DROP" "$FAKE_STATE" || true; else cat "$FAKE_STATE"; fi ;;
        esac
        ;;
    "release edit") ;;
    "api repos/"*) echo "${FAKE_IMMUTABLE:-true}" ;;
    *) echo "gh stub: unexpected $*" >&2; exit 1 ;;
esac
STUB
chmod +x "$bin/gh"
echo notes >"$tmp/notes.md"
echo a >"$tmp/assets/a"; echo b >"$tmp/assets/b"; echo c >"$tmp/dup/a"
# pub ENV...: publish.sh of two assets; the pauses are 0 seconds so that the test does not wait.
pub() { PATH="$bin:$PATH" GITHUB_REPOSITORY=o/r FAKE_LOG="$tmp/gh.log" FAKE_STATE="$tmp/gh.state" RELEASE_UPLOAD_PAUSE=0 RELEASE_UPLOAD_RETRY_WAIT=0 "$@" "$here/publish.sh" v0.2.0 "$tmp/notes.md" "$tmp/assets/a" "$tmp/assets/b"; }
# pubn ENV...: publish.sh of the seven assets f1..f7 in batches of 3 (3, 3 and 1), with a fresh log and state.
mkdir "$tmp/many"
for i in 1 2 3 4 5 6 7; do echo "f$i" >"$tmp/many/f$i"; done
pubn() {
    : >"$tmp/gh.log"; rm -f "$tmp/gh.state.fails"
    PATH="$bin:$PATH" GITHUB_REPOSITORY=o/r FAKE_LOG="$tmp/gh.log" FAKE_STATE="$tmp/gh.state" RELEASE_UPLOAD_BATCH=3 RELEASE_UPLOAD_PAUSE=0 RELEASE_UPLOAD_RETRY_WAIT=0 "$@" \
        "$here/publish.sh" v0.2.0 "$tmp/notes.md" "$tmp/many"/f1 "$tmp/many"/f2 "$tmp/many"/f3 "$tmp/many"/f4 "$tmp/many"/f5 "$tmp/many"/f6 "$tmp/many"/f7
}
# uploads: the files of every `release upload` of the log, one batch a line, without --clobber (names only).
uploads() { grep '^release upload' "$tmp/gh.log" | grep -v -- '--clobber' | sed -e 's#[^ ]*/##g' -e 's/^release upload v0.2.0 //'; }
: >"$tmp/gh.log"
if out=$(pub env 2>&1); then ok "publish: a draft with every asset is published"; else no "publish: a good release is refused"; echo "$out" >&2; fi
create=$(grep -n '^release create' "$tmp/gh.log" | head -1 | cut -d: -f1); edit=$(grep -n '^release edit' "$tmp/gh.log" | head -1 | cut -d: -f1)
if [ -n "$create" ] && [ -n "$edit" ] && [ "$create" -lt "$edit" ] && grep -q -- '--draft' "$tmp/gh.log"; then ok "publish: the draft is created before it is published"; else no "publish: the order is not draft then publish"; fi
if out=$(pub env FAKE_IMMUTABLE=false 2>&1); then no "publish: a release that is not immutable passed"; else ok "publish: a release that is not immutable fails the job"; fi
if out=$(pub env FAKE_DROP=b 2>&1); then no "publish: a draft that lacks an asset passed"; else ok "publish: a draft that lacks an asset is refused"; fi
if out=$(PATH="$bin:$PATH" GITHUB_REPOSITORY=o/r FAKE_LOG="$tmp/gh.log" FAKE_STATE="$tmp/gh.state" "$here/publish.sh" v0.2.0 "$tmp/notes.md" "$tmp/assets/a" "$tmp/dup/a" 2>&1); then no "publish: two assets of one name passed"; else ok "publish: two assets of one name are refused"; fi
if out=$(PATH="$bin:$PATH" GITHUB_REPOSITORY=o/r FAKE_LOG="$tmp/gh.log" FAKE_STATE="$tmp/gh.state" "$here/publish.sh" 0.2.0 "$tmp/notes.md" "$tmp/assets/a" 2>&1); then no "publish: a tag without v passed"; else ok "publish: a tag that is not vX.Y.Z is refused"; fi

# (a) the draft is made with no asset; (b) the uploads are batches of at most 3 that hold every asset once
if out=$(pubn env 2>&1); then ok "publish: seven assets in batches of three are published"; else no "publish: seven assets in batches of three are refused"; echo "$out" >&2; fi
expect "publish: the draft is created with no asset" "release create v0.2.0 --draft --verify-tag --title atoom 0.2.0 --notes-file $tmp/notes.md" "$(grep '^release create' "$tmp/gh.log")"
expect "publish: the uploads are batches of at most three" "f1 f2 f3|f4 f5 f6|f7" "$(uploads | paste -sd'|')"
expect "publish: every asset is uploaded exactly once" "f1 f2 f3 f4 f5 f6 f7" "$(uploads | tr ' ' '\n' | sort | paste -sd' ')"
expect "publish: a clean run has no retry" "0" "$(grep -c -- '--clobber' "$tmp/gh.log" || true)"
# (c) a batch that the secondary rate limit refused once is tried again once with --clobber, and the run succeeds
if out=$(pubn env FAKE_FAIL_FILE=f4 FAKE_FAIL_KIND=rate 2>&1); then ok "publish: a batch refused once by the rate limit is retried and the run succeeds"; else no "publish: one rate limit failed the run"; echo "$out" >&2; fi
expect "publish: the retry is of the failed batch only, once, with --clobber" "release upload v0.2.0 --clobber $tmp/many/f4 $tmp/many/f5 $tmp/many/f6" "$(grep -- '--clobber' "$tmp/gh.log")"
expect "publish: the batches after the retry go on" "f1 f2 f3|f4 f5 f6|f7" "$(uploads | paste -sd'|')"
# (d) two refusals of the same batch fail the run, naming the draft and the way out
if out=$(pubn env FAKE_FAIL_FILE=f4 FAKE_FAIL_KIND=rate FAKE_FAIL_TIMES=2 2>&1); then no "publish: two rate limits of one batch passed"; else ok "publish: a batch refused twice by the rate limit fails the run"; fi
expect "publish: a second refusal is not retried again" "1" "$(grep -c -- '--clobber' "$tmp/gh.log" || true)"
case $out in *"delete the draft by its id, then re-run the failed job"*) ok "publish: the failure says what to do with the draft";; *) no "publish: the failure does not say what to do with the draft: $out";; esac
if grep -q '^release edit' "$tmp/gh.log"; then no "publish: a draft of a failed upload was published"; else ok "publish: a draft of a failed upload is not published"; fi
# (e) another error fails at once, with no retry
if out=$(pubn env FAKE_FAIL_FILE=f4 FAKE_FAIL_KIND=other 2>&1); then no "publish: a server error passed"; else ok "publish: an error that is not the rate limit fails the run"; fi
expect "publish: such an error is not retried" "0" "$(grep -c -- '--clobber' "$tmp/gh.log" || true)"
expect "publish: such an error stops the uploads" "f1 f2 f3|f4 f5 f6" "$(uploads | paste -sd'|')"

# the two kinds of row, drivers and blocks: their names (docs/packages.md) and the check of the table against the tree
(
    # shellcheck source=tools/release/drivers.sh
    . "$here/drivers.sh"
    expect "a driver's kind" "driver" "$(kind_of key-software)"
    expect "a block's kind" "block" "$(kind_of block-token)"
    expect "a driver's package" "atoom-driver-key-software" "$(package_name key-software)"
    expect "a block's package" "atoom-block-token" "$(package_name block-token)"
    expect "a block's executable and image" "atoom-block-token atoom-block-token" "$(binary_name block-token) $(image_name block-token)"
    expect "a block's tarball" "atoom-block-token_0.2.0_linux_amd64.tar.gz" "$(tarball_name block-token 0.2.0 linux amd64)"
    expect "the id of a driver's directory" "store-rqlite" "$(id_for store/rqlite)"
    expect "the id of a block's directory" "block-token" "$(id_for blocks/token)"
    expect "a directory below a block is no row" "" "$(id_for blocks/token/cmd)"
    expect "the kinds of the table" "$(driver_ids | wc -l)" "$(( $(ids_of_kind driver | wc -l) + $(ids_of_kind block | wc -l) ))"
    if [ "$(ids_of_kind block | wc -l)" -ge 1 ]; then ok "the table has a block"; else no "the table has no block"; fi
    [ "$fails" -eq 0 ]
) || fails=$((fails + 1))
table=$here/drivers.tsv
grep -q $'^block-token\t' "$table" || no "the fixtures below expect the row block-token"
check_table() { ATOOM_RELEASE_TABLE=$1 "$here/check-table.sh" >"$tmp/check-table.out" 2>&1; }
if check_table "$table"; then ok "check-table: the table of the tree passes"; else no "check-table: the table of the tree fails"; cat "$tmp/check-table.out" >&2; fi
if grep -q 'drivers and [1-9][0-9]* block' "$tmp/check-table.out"; then ok "check-table counts the blocks apart"; else no "check-table does not count the blocks"; fi
sed $'s/^block-token\t/blocks-token\t/' "$table" >"$tmp/t-dashes.tsv"
if check_table "$tmp/t-dashes.tsv"; then no "check-table: a block named by its dashed directory passed"; else ok "check-table: a block must be block-<name>"; fi
if grep -q 'the id of the block blocks/token is block-token' "$tmp/check-table.out"; then ok "check-table names the id a block must have"; else no "check-table: no reason for the block's id"; fi
sed $'s/^key-software\t/block-software\t/' "$table" >"$tmp/t-driver-as-block.tsv"
if check_table "$tmp/t-driver-as-block.tsv"; then no "check-table: a driver named as a block passed"; else ok "check-table: a driver cannot take the name of a block"; fi
grep -v $'^block-token\t' "$table" >"$tmp/t-no-block.tsv"
if check_table "$tmp/t-no-block.tsv"; then no "check-table: a block's thin main left out of the table passed"; else ok "check-table: a block's thin main must be a row"; fi
sed $'s#^block-token\tgo\tblocks/token\t#block-cmd\tgo\tblocks/token/cmd\t#' "$table" >"$tmp/t-deep.tsv"
if check_table "$tmp/t-deep.tsv"; then no "check-table: a block row below blocks/<name> passed"; else ok "check-table: a block row is a directory blocks/<name>"; fi

# the Lambda extension zips (record 0038): the names, the rows that have one, and the check of the table
(
    # shellcheck source=tools/release/drivers.sh
    . "$here/drivers.sh"
    expect "a zip's name: the tarball's with .zip" "atoom-key-awskms_0.15.0_linux_arm64.zip" "$(lambda_zip_name key-awskms 0.15.0 arm64)"
    expect "the entry of a zip" "extensions/atoom-key-awskms" "$(lambda_entry key-awskms)"
    expect "zips are arm64 only" "arm64" "$(ATOOM_ARCHES='amd64 arm64' lambda_arches)"
    expect "no zip in a trial on amd64" "" "$(ATOOM_ARCHES=amd64 lambda_arches)"
    with=$(for i in $(ATOOM_DRIVERS='' driver_ids); do read_driver "$i"; [ "$lambda" != extension ] || echo "$i"; done | tr '\n' ' ')
    # The Lambda column of docs/packages.md.
    expect "the rows with a Lambda extension" "key-software key-awskms store-dynamodb store-memory source-file source-appconfig source-ssm blob-s3 transport-nats " "$with"
    [ "$fails" -eq 0 ]
) || fails=$((fails + 1))
awk -F'\t' 'BEGIN { OFS = "\t" } $1 == "key-yubikeypiv" { $7 = "extension" } { print }' "$table" >"$tmp/t-native-lambda.tsv"
if check_table "$tmp/t-native-lambda.tsv"; then no "check-table: a Lambda extension of the card driver passed"; else ok "check-table: a native build has no Lambda extension"; fi
awk -F'\t' 'BEGIN { OFS = "\t" } $1 == "store-memory" { $7 = "zip" } { print }' "$table" >"$tmp/t-lambda-word.tsv"
if check_table "$tmp/t-lambda-word.tsv"; then no "check-table: a lambda column of another word passed"; else ok "check-table: the lambda column is extension or -"; fi

# the zip itself, from tools/lambdazip, held by check-lambda-zip.sh as check-dist.sh holds every zip of a release
lz=$tmp/lambdazip
(cd "$here/../../tools" && go build -o "$lz" ./lambdazip)
printf '\177ELF a stand-in for an executable\n' >"$tmp/atoom-store-memory"
printf '\177ELF another executable\n' >"$tmp/other"
"$lz" -name atoom-store-memory -mtime 1764720000 -o "$tmp/good.zip" "$tmp/atoom-store-memory"
TZ=Pacific/Kiritimati "$lz" -name atoom-store-memory -mtime 1764720000 -o "$tmp/again.zip" "$tmp/atoom-store-memory"
if cmp -s "$tmp/good.zip" "$tmp/again.zip"; then ok "two builds of a zip, in two time zones, are the same bytes"; else no "two builds of a zip differ"; fi
if "$here/check-lambda-zip.sh" "$tmp/good.zip" store-memory "$tmp/atoom-store-memory" >/dev/null; then ok "check-lambda-zip: the zip of tools/lambdazip has the layout Lambda expects"; else no "check-lambda-zip: a good zip is refused"; fi
if "$here/check-lambda-zip.sh" "$tmp/good.zip" store-memory "$tmp/other" >/dev/null 2>&1; then no "check-lambda-zip: a zip of another executable passed"; else ok "check-lambda-zip: the entry must be the executable, byte for byte"; fi
if "$here/check-lambda-zip.sh" "$tmp/good.zip" source-file "$tmp/atoom-store-memory" >/dev/null 2>&1; then no "check-lambda-zip: a zip with another driver's entry passed"; else ok "check-lambda-zip: the entry is extensions/atoom-<id>"; fi
"$lz" -name atoom-store-memory -mtime 1764720001 -o "$tmp/later.zip" "$tmp/atoom-store-memory"
if cmp -s "$tmp/good.zip" "$tmp/later.zip"; then no "a zip does not carry the time it is given"; else ok "a zip carries the time of the commit it is given"; fi
if "$here/check-lambda-zip.sh" "$tmp/atoom-store-memory" store-memory "$tmp/atoom-store-memory" >/dev/null 2>&1; then no "check-lambda-zip: a file that is not a zip passed"; else ok "check-lambda-zip: a file that is not a zip is refused"; fi

# the evidence gate, on a directory of made-up files
files=$tmp/files
mkdir "$files"
for n in one two three; do echo "$n" >"$files/$n"; done
commit=$(printf 'a%.0s' $(seq 40))
for arch in amd64 arm64; do
    "$here/evidence.sh" record "$arch" 0.2.0 "$commit" "$tmp/rec-$arch.json"
done
"$here/evidence.sh" merge "$files" 0.2.0 "$commit" true "$tmp/rec-amd64.json" "$tmp/rec-arm64.json" >"$tmp/evidence.json"
if out=$("$here/candidate-mutants.sh" "$files" "$tmp/evidence.json" 0.2.0 "$commit" 2>&1); then ok "every mutant of the evidence is refused"; else no "the mutants of the evidence"; echo "$out" >&2; fi

[ "$fails" -eq 0 ] || exit 1
echo "test-candidate: all passed"
