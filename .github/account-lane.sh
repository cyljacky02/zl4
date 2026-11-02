#!/usr/bin/env bash
# Account for a successful All suites build on one lane. The caller captures
# all-suites.log in <dir>; this module owns inventory, replay and skip policy.
#   bash .github/account-lane.sh <dir>
set -euo pipefail
export LC_ALL=C

dir=$(cd "${1:?usage: account-lane.sh <artifact-directory>}" && pwd)
: > "$dir/all-suites-counts.txt"
if [ ! -f "$dir/all-suites.log" ]; then
  echo '::error::missing All suites log'
  exit 1
fi
if grep -q 'run test.* cached' "$dir/all-suites.log"; then
  echo '::error::a suite was reported from cache instead of run on this lane'
  exit 1
fi

# "<suite> <passed> <skipped> <total>" per completed build summary.
# Zig can print diagnostic headings like "run test <suite> w" earlier;
# those are not result rows (CI regression 41376816200).
re='run test( ([^ ]+))? ([0-9]+) pass(, ([0-9]+) skip)? \(([0-9]+) total\)'
# A run step that two steps depend on is printed again as reused; its result
# is the row already counted where it first appeared.
reused='run test( [^ ]+)? \((reused|\+[0-9]+ more reused dependencies)\)$'
in_summary=0
while IFS= read -r line || [ -n "$line" ]; do
  if [[ $line == 'Build Summary: '* ]]; then
    in_summary=1
    continue
  fi
  if [ "$in_summary" = 0 ]; then continue; fi
  if [[ $line =~ $re ]]; then
    echo "${BASH_REMATCH[2]:-test} ${BASH_REMATCH[3]} ${BASH_REMATCH[5]:-0} ${BASH_REMATCH[6]}"
  elif [[ $line =~ $reused ]]; then
    continue
  elif [[ $line == *'run test'* ]]; then
    echo "::error::malformed suite summary: $line" >&2
    exit 1
  fi
done < "$dir/all-suites.log" > "$dir/all-suites-counts.txt"
if [ ! -s "$dir/all-suites-counts.txt" ]; then
  echo '::error::no recognised suites in All suites log'
  exit 1
fi
if ! awk '$2 + $3 != $4 { bad = 1 } END { exit bad }' "$dir/all-suites-counts.txt"; then
  echo '::error::inconsistent suite summary counts'
  exit 1
fi
read -r tests skipped < <(awk '{ t += $4; s += $3 } END { print t + 0, s + 0 }' "$dir/all-suites-counts.txt")

# Keep the existing cache selection: executable suites, not LLVM objects.
binaries=()
cache=${ZIG_LOCAL_CACHE_DIR:-.zig-cache}
for binary in "$cache"/o/*/test "$cache"/o/*/test-zc-slots-*; do
  if [[ $binary != *.o ]] && [ -f "$binary" ] && [ -x "$binary" ]; then
    binaries+=("$binary")
  fi
done
if [ "${#binaries[@]}" != "$(wc -l < "$dir/all-suites-counts.txt")" ]; then
  echo "::error::${#binaries[@]} test binaries for $(wc -l < "$dir/all-suites-counts.txt") suites: ${binaries[*]}"
  exit 1
fi
run_all='status=0; for b; do echo "== $b"; "$b" || status=1; done; exit "$status"'
.github/lane.sh bash -c "$run_all" _ "${binaries[@]}" 2>&1 | tee "$dir/direct-lane.log" > /dev/null || {
  cat "$dir/direct-lane.log"
  echo '::error::a suite failed when run directly on this lane'
  exit 1
}
bash .github/skip-check.sh "$dir" "$tests" "$skipped" | tee "$dir/skip-check.txt"
