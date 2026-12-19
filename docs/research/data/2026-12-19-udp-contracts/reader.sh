#!/usr/bin/env bash
# Synthetic reader fault using each tree's actual lane accounting. No Zig run.
# Linux Bash 5; run from the root containing .github/.
set -eu -o pipefail
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
export LANE_KERNEL=runner ZIG_LOCAL_CACHE_DIR="$tmp/cache" EXPECTED_SKIPS="$tmp/policy"
mkdir -p "$tmp/bin" "$tmp/cache/o/one" "$tmp/lane"
printf 'Build Summary: 1/1 steps succeeded; 1/1 tests passed\nrun test 1 pass (1 total)\n' > "$tmp/lane/all-suites.log"
: > "$tmp/policy"
printf '%s\n' '#!/bin/sh' 'printf "1/1 sample.test.case...%s\\n" "$ROW"' > "$tmp/cache/o/one/test"
# Inject only a failed read of unknown results, not the generation of results.tsv.
export REAL_AWK=$(command -v awk) MARKER="$tmp/marker"
cat > "$tmp/bin/awk" <<'SH'
#!/bin/bash
if [[ $* == *'$3 == "?"'* && $* == *results.tsv* ]]; then
  echo fault > "$MARKER"
  exit 2
fi
exec "$REAL_AWK" "$@"
SH
chmod +x "$tmp/cache/o/one/test" "$tmp/bin/awk"
observe() {
  local rc=0
  : > "$MARKER"
  ROW=$1 PATH=$2 bash .github/account-lane.sh "$tmp/lane" > "$tmp/output" 2>&1 || rc=$?
  echo "row=$1 fault=$(wc -l < "$MARKER") verdict=$rc"
  awk '{print "result:", $0}' "$tmp/lane/results.tsv"
  awk '{print "output:", $0}' "$tmp/output"
}
observe OK "$PATH"
observe UNKNOWN "$PATH"
observe UNKNOWN "$tmp/bin:$PATH"
# Not a genuine failing Zig exit. The mock executable exits 0 but prints a
# non-success row; is the result accepted when exit and text disagree?
observe FAIL "$PATH"
observe LEAK "$PATH"
