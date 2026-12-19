#!/usr/bin/env bash
# Second implementation of the claim-5 fault (explorer's, not the author's reader.sh).
# The real awk hits a real EACCES on results.tsv for the '?' read only: a wc wrapper
# (wc output is unchanged) revokes read permission after check_skips' third count.
# Also a standalone idiom check. Run from a tree root containing .github/.
set -eu -o pipefail
tmp=$(mktemp -d); trap 'chmod -R u+rw "$tmp" 2>/dev/null; rm -rf "$tmp"' EXIT
export LANE_KERNEL=runner ZIG_LOCAL_CACHE_DIR="$tmp/cache" EXPECTED_SKIPS="$tmp/policy"
mkdir -p "$tmp/bin" "$tmp/cache/o/one" "$tmp/lane"
printf 'Build Summary: 1/1 steps succeeded; 1/1 tests passed\nrun test 1 pass (1 total)\n' > "$tmp/lane/all-suites.log"
: > "$tmp/policy"
printf '%s\n' '#!/bin/sh' 'printf "1/1 sample.test.case...%s\\n" "$ROW"' > "$tmp/cache/o/one/test"
REALWC=$(command -v wc); export REALWC CNT="$tmp/cnt" LANE="$tmp/lane"
cat > "$tmp/bin/wc" <<'SH'
#!/bin/sh
"$REALWC" "$@"; rc=$?
n=$(( $(cat "$CNT" 2>/dev/null || echo 0) + 1 )); echo "$n" > "$CNT"
[ "$n" = 3 ] && chmod 000 "$LANE/results.tsv"
exit $rc
SH
chmod +x "$tmp/cache/o/one/test" "$tmp/bin/wc"
observe() {
  local rc=0; rm -f "$CNT"; chmod u+rw "$tmp/lane/results.tsv" 2>/dev/null || true
  ROW=$1 PATH=$2 bash .github/account-lane.sh "$tmp/lane" > "$tmp/output" 2>&1 || rc=$?
  chmod u+rw "$tmp/lane/results.tsv"
  echo "row=$1 eacces=$3 verdict=$rc"
  sed 's/^/  result: /' "$tmp/lane/results.tsv"; sed "s#$tmp#TMP#g; s/^/  output: /" "$tmp/output"
}
observe OK "$PATH" 0
observe UNKNOWN "$PATH" 0
observe UNKNOWN "$tmp/bin:$PATH" 1
observe OK "$tmp/bin:$PATH" 1
echo "idiom: $(bash -c 'set -euo pipefail; s=0; while read -r x; do s=1; done < <(echo "?"; exit 0); echo -n "reader-ok status=$s; "; s=0; while read -r x; do s=1; done < <(exit 2); echo "reader-failed status=$s exit=$?"')"
