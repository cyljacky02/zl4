#!/usr/bin/env bash
# Checks one test.yml lane's skips by name (ADR-0027: a test may not skip a
# kernel feature the lane's kernel has).
#
#   skip-check.sh <dir> <tests> <skipped>
#
# <dir>/direct-lane.log is every suite All suites built, run again directly on
# the lane's kernel, each preceded by "== <binary path>". <tests> and
# <skipped> are All suites' own totals. The lane's complete set of skips must
# equal the build-disabled skips in $EXPECTED_SKIPS (default
# .github/expected-skips.tsv) plus every occurrence of each test the lane's
# kernel line must skip, listed one per line in SKIP_ALLOW_<major>_<minor>
# (LANE_KERNEL=6.12.115 reads SKIP_ALLOW_6_12). Exits nonzero, after an
# ::error:: line per problem, on any other skip, on an expected skip that did
# not happen, on an allowance no suite ran, on a test whose result was not
# recognised, and on totals that differ from All suites'.
set -euo pipefail
export LC_ALL=C

dir=$1 tests=$2 skipped=$3
kernel=${LANE_KERNEL:?LANE_KERNEL must name the lane}
expected=${EXPECTED_SKIPS:-.github/expected-skips.tsv}

# "<binary>\t<test>\t<result>" for every test the direct run started, the
# binary by name. The test runner prints "N/M <test>..." before a test and its
# result after it, on the same line unless the test wrote output in between.
# A test with no recognised result reports "?".
awk 'function flush(r) { if (test != "") print binary "\t" test "\t" r; test = "" }
     /^== / { flush("?"); n = split(substr($0, 4), p, "/"); binary = p[n]; next }
     /^[0-9]+\/[0-9]+ / {
       flush("?")
       line = $0; sub(/^[0-9]+\/[0-9]+ /, "", line)
       i = index(line, "...")
       if (i == 0) next
       test = substr(line, 1, i - 1); rest = substr(line, i + 3)
       if (match(rest, /^(OK|SKIP|FAIL|LEAK)/)) flush(substr(rest, 1, RLENGTH))
       next }
     test != "" && match($0, /^(OK|SKIP|FAIL|LEAK)/) { flush(substr($0, 1, RLENGTH)) }
     END { flush("?") }' "$dir/direct-lane.log" > "$dir/results.tsv"
awk -F'\t' '$3 == "SKIP" { print $1 "\t" $2 }' "$dir/results.tsv" | sort > "$dir/skips-lane.tsv"

status=0
allow="SKIP_ALLOW_$(echo "${kernel%.*}" | tr . _)"
printf '%s\n' "${!allow-}" | sed '/^$/d' > "$dir/skip-allow.txt"
grep -v '^#' "$expected" > "$dir/skips-expected.unsorted" || true
while IFS= read -r test; do
  # Drain cut even after a match: grep -q can close the pipe early, making
  # cut's SIGPIPE look like a missing test under pipefail on a large suite.
  if ! cut -f 2 "$dir/results.tsv" | grep -Fx -- "$test" > /dev/null; then
    echo "::error::allowed to skip on ${kernel%.*}, but no suite ran it: $test"
    status=1
  fi
  awk -F'\t' -v t="$test" '$2 == t { print $1 "\t" $2 }' "$dir/results.tsv" >> "$dir/skips-expected.unsorted"
done < "$dir/skip-allow.txt"
sort -u "$dir/skips-expected.unsorted" > "$dir/skips-expected.tsv"

ran=$(wc -l < "$dir/results.tsv")
lane_skipped=$(wc -l < "$dir/skips-lane.tsv")
if [ "$ran" != "$tests" ] || [ "$lane_skipped" != "$skipped" ]; then
  echo "::error::run directly, the suites ran $ran tests and skipped $lane_skipped; in All suites, $tests and $skipped"
  status=1
fi
while IFS=$'\t' read -r binary test _; do
  echo "::error::no recognised result on $kernel: $test ($binary)"
  status=1
done < <(awk -F'\t' '$3 == "?"' "$dir/results.tsv")
comm -23 "$dir/skips-lane.tsv" "$dir/skips-expected.tsv" > "$dir/skips-unexpected.tsv"
comm -13 "$dir/skips-lane.tsv" "$dir/skips-expected.tsv" > "$dir/skips-missing.tsv"
while IFS=$'\t' read -r binary test; do
  echo "::error::skips on $kernel but is neither build-disabled nor allowed for this kernel line: $test ($binary)"
  status=1
done < "$dir/skips-unexpected.tsv"
while IFS=$'\t' read -r binary test; do
  echo "::error::expected to skip on $kernel, but did not: $test ($binary)"
  status=1
done < "$dir/skips-missing.tsv"

build_disabled=$(grep -vc '^#' "$expected" || true)
echo "Run directly: $ran tests, $lane_skipped skips; $build_disabled build-disabled, $(( $(wc -l < "$dir/skips-expected.tsv") - build_disabled )) allowed for this kernel line."
exit "$status"
