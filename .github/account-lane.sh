#!/usr/bin/env bash
# The one reader of Zig's test output in test.yml: the build summary of
# `zig build test --summary all`, and the test runner's per-test lines.
#
#   bash .github/account-lane.sh <dir>
# accounts for a successful All suites build on one lane. The caller captures
# all-suites.log in <dir>; this module owns inventory, replay and skip policy,
# and the lane's step summary ($GITHUB_STEP_SUMMARY, headed with LANE_KERNEL
# and LANE_OPTIMIZE). Skips are checked by name (ADR-0027: a test may not
# skip a kernel feature the lane's kernel has). The lane's complete set of
# skips must equal the expected set in $EXPECTED_SKIPS (default
# .github/expected-skips.tsv): its build-disabled skips, plus every
# occurrence of each test the lane's kernel line must skip (LANE_KERNEL=
# 6.12.115 is on line 6.12). Exits nonzero, after an ::error:: line per
# problem, on an expected set it could not read in full, on any other skip,
# on an expected skip that did not happen, on an allowance no suite ran, on a
# test whose result was not recognised, and on totals that differ from All
# suites'.
#
#   bash .github/account-lane.sh required <log> [--exactly <test>...] [--count <prefix> <n>]
# checks one Required step's `zig test` log (see required() below).
set -euo pipefail
export LC_ALL=C

# "<binary>\t<test>\t<result>" for every test a log started, the binary by
# its file name from the "== <path>" line before it. Zig's test runner,
# without a terminal, prints "N/M <test>..." as a test starts and its result
# after it, on the same line unless the test wrote output in between. A test
# with no recognised result reports "?".
results() {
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
       END { flush("?") }' "$1"
}

# The Required steps' check of one `zig test` log, as a step captured it
# through lane.sh: every test the log started reported OK, at least one test
# ran, and the test runner's own closing count agrees. With --exactly, the
# tests that ran are the ones named, by full name; with --count, exactly <n>
# of them have names that start with <prefix>.
required() {
  local usage='usage: account-lane.sh required <log> [--exactly <test>...] [--count <prefix> <n>]'
  local log=${1:?$usage}
  shift
  local status=0 i test counted named=0 prefix='' wanted_count='' prefixed
  local -a rows ran_tests named_tests=()
  local -A ran_set=() named_set=()
  while [ $# -gt 0 ]; do
    case $1 in
      # The names run to the next option: Zig's test names are
      # <file>.test.<name>, and never start with --.
      --exactly)
        named=1
        shift
        while [ $# -gt 0 ] && [[ $1 != --* ]]; do
          named_tests+=("$1")
          shift
        done
        ;;
      --count) prefix=${2:?$usage} wanted_count=${3:?$usage}; shift 3 ;;
      *) echo "::error::account-lane.sh required: unknown argument $1"; return 1 ;;
    esac
  done
  # "<test>\t<result>", and the tests alone, in the order they ran.
  mapfile -t rows < <(results "$log" | cut -f 2-)
  ran_tests=("${rows[@]%$'\t'*}")
  for i in "${!rows[@]}"; do
    case ${rows[i]##*$'\t'} in
      OK) ;;
      SKIP) echo "::error::skipped in $log: ${ran_tests[i]}"; status=1 ;;
      '?') echo "::error::no recognised result in $log: ${ran_tests[i]}"; status=1 ;;
      *) echo "::error::failed in $log: ${ran_tests[i]}"; status=1 ;;
    esac
  done
  # The runner closes with "All N tests passed." only when every test
  # passed, and with "P passed; S skipped; F failed." otherwise. The last
  # such line is the runner's, after anything a test printed.
  if [ "${#rows[@]}" = 0 ]; then
    echo "::error::no test ran in $log"
    status=1
  else
    counted=$(awk '/^All [0-9]+ tests passed\.$/ || /^[0-9]+ passed; [0-9]+ skipped; [0-9]+ failed\.$/ { last = $0 }
                   END { print last }' "$log" || true)
    if [ "$counted" != "All ${#rows[@]} tests passed." ]; then
      if [ -n "$counted" ]; then counted="'$counted'"; else counted=missing; fi
      echo "::error::the test runner's count in $log is $counted, not 'All ${#rows[@]} tests passed.'"
      status=1
    fi
  fi
  if [ "$named" = 1 ]; then
    for test in "${ran_tests[@]}"; do
      ran_set[$test]=1
    done
    for test in "${named_tests[@]}"; do
      named_set[$test]=1
      if [ -z "${ran_set[$test]-}" ]; then
        echo "::error::did not run in $log: $test"
        status=1
      fi
    done
    for test in "${ran_tests[@]}"; do
      if [ -z "${named_set[$test]-}" ]; then
        echo "::error::ran in $log, but is not named: $test"
        status=1
      fi
    done
  fi
  if [ -n "$prefix" ]; then
    prefixed=0
    for test in "${ran_tests[@]}"; do
      if [[ $test == "$prefix"* ]]; then prefixed=$((prefixed + 1)); fi
    done
    if [ "$prefixed" != "$wanted_count" ]; then
      echo "::error::$log ran $prefixed tests named $prefix*, not $wanted_count"
      status=1
    fi
  fi
  if [ "$status" = 0 ]; then
    echo "${#rows[@]} tests passed in $log."
  fi
  return "$status"
}

if [ "${1-}" = required ]; then
  shift
  required "$@"
  exit
fi

dir=$(cd "${1:?usage: account-lane.sh <artifact-directory>}" && pwd)
kernel=${LANE_KERNEL:?LANE_KERNEL must name the lane}
expected=${EXPECTED_SKIPS:-.github/expected-skips.tsv}

# The step summary, however the accounting ends: All suites' own summary
# line, the direct run's verdict once the skip check reaches it, and the
# lane's skips by name. It is best effort, and decides nothing.
verdict=''
write_step_summary() {
  if [ -z "${GITHUB_STEP_SUMMARY-}" ]; then return; fi
  {
    echo "### All suites, $kernel${LANE_OPTIMIZE:+, $LANE_OPTIMIZE}"
    echo
    if [ -f "$dir/all-suites.log" ]; then
      grep -E '^Build Summary: ' "$dir/all-suites.log" || true
    fi
    echo
    if [ -n "$verdict" ]; then echo "$verdict"; fi
    echo
    if [ -f "$dir/skips-lane.tsv" ]; then
      cut -f 2 "$dir/skips-lane.tsv" | sort | uniq -c | sed 's/^/    /'
    fi
  } >> "$GITHUB_STEP_SUMMARY" || true
}
trap write_step_summary EXIT
if ! : > "$dir/all-suites-counts.txt"; then
  echo "::error::the summary counts could not be recorded in $dir/all-suites-counts.txt"
  exit 1
fi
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

# The expected set's rows, read in full before any is consumed: a reader
# that fails part way through leaves a prefix of the set, which a lane could
# match, and a process substitution would not report the failure. awk exits
# 0 on a set with no rows, and nonzero when it could not read the set or
# write its rows; it ends a last row that has no newline.
if ! awk '!/^#/' "$expected" > "$dir/skips-policy.tsv"; then
  echo "::error::the expected set could not be read from $expected into $dir/skips-policy.tsv"
  exit 1
fi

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
# Read each command's status: the pipeline's alone cannot tell a failed
# suite from a log that could not be written. tee drains its input even when
# writing the log fails, so the lane command's status stays its own. Printing
# the log is best effort, and awk terminates even a disk-full partial line
# before the ::error:: command, which the runner only reads at line start.
replay_status=0 record_status=0
.github/lane.sh bash -c "$run_all" _ "${binaries[@]}" 2>&1 | tee "$dir/direct-lane.log" > /dev/null \
  || replay_status=${PIPESTATUS[0]} record_status=${PIPESTATUS[1]}
if [ "$record_status" != 0 ]; then
  echo "::error::the direct run could not be recorded in $dir/direct-lane.log"
fi
if [ "$replay_status" != 0 ]; then
  awk 1 "$dir/direct-lane.log" || true
  echo '::error::a suite failed when run directly on this lane'
fi
if [ "$replay_status" != 0 ] || [ "$record_status" != 0 ]; then
  exit 1
fi

# The replay's skips, by name, against the expected set; totals against All
# suites' own.
check_skips() {
  local status=0 binary test kernel_line ran lane_skipped
  local -a pairs disabled=() allowed=()
  results "$dir/direct-lane.log" > "$dir/results.tsv"
  awk -F'\t' '$3 == "SKIP" { print $1 "\t" $2 }' "$dir/results.tsv" | sort > "$dir/skips-lane.tsv"

  # The expected set, from the rows of $expected in their two forms: a
  # build-disabled skip, "<binary>\t<test>", on every lane; and a kernel
  # line's allowance, "*\t<test>\t<major.minor>", for every suite that ran
  # the test on that line's lanes, of which there must be at least one. Every
  # lane checks the form of every row, as read in full before the replay.
  # mapfile reads awk to the end, so a large table cannot end the search
  # early with a SIGPIPE that pipefail would report as a missing test.
  while IFS=$'\t' read -r binary test kernel_line; do
    if [ "$binary" = '*' ] && [ -z "$kernel_line" ]; then
      echo "::error::a row of $expected with binary * must name a kernel line: $test"
      status=1
    elif [ "$binary" != '*' ] && [ -n "$kernel_line" ]; then
      echo "::error::a row of $expected with a kernel line must have binary *: $test ($binary, $kernel_line)"
      status=1
    elif [ -z "$kernel_line" ]; then
      disabled+=("$binary"$'\t'"$test")
    elif [ "$kernel_line" = "${kernel%.*}" ]; then
      mapfile -t pairs < <(awk -F'\t' -v t="$test" '$2 == t { print $1 "\t" $2 }' "$dir/results.tsv")
      if [ "${#pairs[@]}" = 0 ]; then
        echo "::error::allowed to skip on ${kernel%.*}, but no suite ran it: $test"
        status=1
      fi
      allowed+=("${pairs[@]}")
    fi
  done < "$dir/skips-policy.tsv"
  printf '%s\n' "${disabled[@]}" "${allowed[@]}" | sed '/^$/d' | sort -u > "$dir/skips-expected.tsv"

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

  verdict="Run directly: $ran tests, $lane_skipped skips; ${#disabled[@]} build-disabled, $(( $(wc -l < "$dir/skips-expected.tsv") - ${#disabled[@]} )) allowed for this kernel line."
  echo "$verdict"
  return "$status"
}
check_skips
