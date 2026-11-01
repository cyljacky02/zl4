#!/usr/bin/env bash
# Self-test for release-draft.sh, against a stand-in for gh that keeps the
# repository's releases in a file. Run by release.yml before the real step;
# no network.
set -euo pipefail
export LC_ALL=C

here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# The stand-in. $STUB/releases holds one release per line,
# "<tag> <id> <draft> <asset>...", and every call is appended to $STUB/calls.
# With $STUB/fail-create present, `release create` makes the draft and then
# fails, as an asset upload that dies part way does.
mkdir -p "$work/bin"
cat > "$work/bin/gh" <<'STUB'
#!/usr/bin/env bash
set -euo pipefail
echo "$*" >> "$STUB/calls"
case "$*" in
  "api --paginate "*)
    # The list as release-draft.sh's --jq renders it.
    awk '{ print $1, $2, $3 }' "$STUB/releases"
    ;;
  "api -X DELETE "*)
    id=${4##*/}
    awk -v id="$id" '$2 != id' "$STUB/releases" > "$STUB/releases.new"
    mv "$STUB/releases.new" "$STUB/releases"
    ;;
  "api repos/"*"/assets "*)
    id=$(echo "$2" | awk -F/ '{ print $(NF - 1) }')
    awk -v id="$id" '$2 == id { for (i = 4; i <= NF; i++) print $i }' "$STUB/releases"
    ;;
  "release create "*)
    tag=$3
    shift 3
    assets=()
    while [ $# -gt 0 ]; do
      case $1 in
        --repo | --title | --notes-file) shift 2 ;;
        --*) shift ;;
        *) assets+=("$(basename "$1")"); shift ;;
      esac
    done
    id=$((100 + $(wc -l < "$STUB/releases")))
    if [ -e "$STUB/fail-create" ]; then
      echo "$tag $id true" >> "$STUB/releases"
      echo "HTTP 502: asset upload failed" >&2
      exit 1
    fi
    echo "$tag $id true ${assets[*]}" >> "$STUB/releases"
    ;;
  *)
    echo "stand-in gh: unexpected call: $*" >&2
    exit 2
    ;;
esac
STUB
chmod +x "$work/bin/gh"

failures=0
fail() { echo "FAIL $name: $1"; sed 's/^/     /' "$STUB/out.txt"; failures=$((failures + 1)); }

# name, expected exit (0 or 1), tag, version, [fail-create]; releases on
# stdin. Fed by a here-string, not a pipe: a piped function runs in a
# subshell, and its failure count and STUB would not reach the checks.
case_() {
  name=$1
  local want=$2 tag=$3 version=$4 got=0
  export STUB="$work/$name"
  mkdir -p "$STUB"
  cat > "$STUB/releases"
  : > "$STUB/calls"
  if [ "${5-}" = fail-create ]; then touch "$STUB/fail-create"; fi
  echo archive > "$STUB/zl4.tar.gz"
  echo sums > "$STUB/SHA256SUMS"
  echo notes > "$STUB/notes.md"
  PATH="$work/bin:$PATH" bash "$here/release-draft.sh" owner/zl4 "$tag" "$version" \
    "$STUB/notes.md" "$STUB/zl4.tar.gz" "$STUB/SHA256SUMS" > "$STUB/out.txt" 2>&1 || got=1
  if [ "$got" != "$want" ]; then
    fail "exit $got, wanted $want"
    return 1
  fi
}
creates() { grep -c '^release create ' "$STUB/calls" || true; }
line_for() { awk -v tag="$1" '$1 == tag' "$STUB/releases"; }

if case_ fresh 0 v1.0.0-beta.1 1.0.0-beta.1 <<< 'v0.9.0 7 false old.tar.gz'; then
  [ "$(creates)" = 1 ] || fail "release create ran $(creates) times"
  [ "$(line_for v1.0.0-beta.1 | cut -d' ' -f3-)" = "true zl4.tar.gz SHA256SUMS" ] || fail "draft is [$(line_for v1.0.0-beta.1)]"
  grep -q '^release create .* --draft .* --prerelease ' "$STUB/calls" || fail "not a draft pre-release"
  [ "$(line_for v0.9.0)" = "v0.9.0 7 false old.tar.gz" ] || fail "another tag's release changed"
fi

if case_ final-version 0 v1.0.1 1.0.1 <<< 'v1.0.0 7 false old.tar.gz'; then
  if grep -q -- '--prerelease' "$STUB/calls"; then fail "a final version was marked pre-release"; fi
fi

for draft in true false; do
  kind=published
  if [ "$draft" = true ]; then kind=draft; fi
  if case_ "existing-$kind" 1 v1.0.0-beta.1 1.0.0-beta.1 <<< "v1.0.0-beta.1 5 $draft zl4.tar.gz"; then
    [ "$(creates)" = 0 ] || fail "release create ran beside an existing release"
    [ "$(line_for v1.0.0-beta.1)" = "v1.0.0-beta.1 5 $draft zl4.tar.gz" ] || fail "the existing release changed"
    if grep -q 'DELETE' "$STUB/calls"; then fail "it deleted a release"; fi
  fi
done

if case_ create-fails 1 v1.0.0-beta.1 1.0.0-beta.1 fail-create <<< 'v0.9.0 7 false old.tar.gz'; then
  [ -z "$(line_for v1.0.0-beta.1)" ] || fail "the failed run's draft survived: [$(line_for v1.0.0-beta.1)]"
  [ "$(line_for v0.9.0)" = "v0.9.0 7 false old.tar.gz" ] || fail "another tag's release changed"
fi

if [ "$failures" != 0 ]; then
  echo "::error::release-draft.sh self-test: $failures check(s) failed"
  exit 1
fi
echo "release-draft.sh self-test: every case passed"
