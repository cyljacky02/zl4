#!/bin/bash
# Independent replay for candidate 05: does account-lane.sh accept a direct run
# whose per-suite counts differ from the build summary's when totals match?
#   ci_probe.sh <checkout>     (run from anywhere; needs bash >= 4)
set -u
repo=$(readlink -f "$1")
run_case() { # label, build rows ("pass total;pass total"), replay counts per binary ("n n")
  local label=$1 build=$2 replay=$3 w; w=$(mktemp -d)
  mkdir -p "$w/dir" "$w/cache/o"
  { echo "Build Summary: 5/5 steps succeeded; x/x tests passed"; echo "test success"
    IFS=';' read -ra rows <<< "$build"
    for r in "${rows[@]}"; do set -- $r; echo "+- run test $1 pass ($2 total) 5ms MaxRSS:4M"; done
  } > "$w/dir/all-suites.log"
  local i=0
  for n in $replay; do
    i=$((i+1)); mkdir -p "$w/cache/o/h$i"
    { echo '#!/usr/bin/env bash'; echo 'exec >&2'
      for t in $(seq 1 "$n"); do echo "echo '$t/$n s$i.test.t$t...OK'"; done
      echo "echo 'All $n tests passed.'"; } > "$w/cache/o/h$i/test"
    chmod +x "$w/cache/o/h$i/test"
  done
  : > "$w/skips.tsv"
  local out rc
  out=$(cd "$repo" && LANE_KERNEL=runner ZIG_LOCAL_CACHE_DIR="$w/cache" EXPECTED_SKIPS="$w/skips.tsv" bash .github/account-lane.sh "$w/dir" 2>&1); rc=$?
  printf '%-34s build=[%s] replay=[%s] -> exit=%d  %s\n' "$label" "$build" "$replay" "$rc" "$(echo "$out" | grep -E '::error::|Run directly' | head -1)"
  rm -rf "$w"
}
echo "# $(cd "$repo" && git rev-parse --short HEAD 2>/dev/null || echo archive) account-lane.sh on $(bash --version | head -1 | cut -c1-30)"
run_case "same suites"                 "1 1;3 3" "1 3"
run_case "offsetting move (must fail?)" "1 1;3 3" "2 2"
run_case "one suite lost all, other x2" "2 2;2 2" "0 4"
run_case "extra test"                  "1 1;3 3" "2 3"
