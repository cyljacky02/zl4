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
# problem, on any other skip, on an expected skip that did not happen, on an
# allowance no suite ran, on a test whose result was not recognised, on a
# test that reported FAIL or LEAK whatever its suite's exit status, and on
# totals that differ from All suites'.
#
#   bash .github/account-lane.sh required <log> [--exactly <test>...] [--count <prefix> <n>]
# checks one Required step's `zig test` log (see required() below).
#
#   bash .github/account-lane.sh kept <dir>
# accounts once more for a lane that has ended, from the two logs it kept in
# <dir>, all-suites.log and direct-lane.log, by the same rules and this
# checkout's own policy files. It runs no suite, reads no other artifact and
# changes nothing in <dir>. No exit status was kept, so what the logs say of
# one counts: every build step succeeded, no suite's last words are a failure.
#
# `required` and `kept` also run where bash is 3.2: no mapfile, no associative
# array, and no bare expansion of an array that may be empty.
set -Eeuo pipefail
export LC_ALL=C
# A failed artifact writer or reader is not a test failure and must not
# vanish behind a later successful command. Explicit verdicts use exit.
trap 'echo "::error::lane accounting I/O failed at line $LINENO: $BASH_COMMAND" >&2' ERR

complete_log() {
  local last
  if ! last=$(tail -c 1 "$1") || [ -n "$last" ]; then
    echo "::error::unreadable or truncated log: $1"
    exit 1
  fi
}

# Whether a log says that a suite, or zig, ended with a failure although
# every test reported OK: Zig's test runner says so last, and then exits 1.
ended_badly() { # log
  local said
  if ! said=$(grep -E '^([0-9]+ (errors were logged|tests leaked memory)\.$|error: the following (test )?command (failed|terminated))' "$1"); then
    return 1
  fi
  echo "::error::every test reported OK, but not the end of ${1##*/}: ${said%%$'\n'*}"
}

# "<binary>\t<test>\t<result>" for every test a log started, the binary by
# its file name from the "== <path>" line before it. Zig's test runner,
# without a terminal, prints "N/M <test>..." as a test starts and its result
# after it, on the same line unless the test wrote output in between. A test
# with no recognised result reports "?".
results() {
  awk 'function flush(r) { if (test != "") print binary "\t" test "\t" r; test = "" }
       function result(s) {
         if (s == "OK" || s == "SKIP") flush(s)
         else if (match(s, /^(FAIL|LEAK)/)) flush(substr(s, 1, RLENGTH))
         else if (s ~ /^(OK|SKIP)/) flush("?")
       }
       function finish() {
         flush("?")
         if (binary != "" && (!closed || started != total)) bad=1
         started=closed=total=0
       }
       /^== / { finish(); n = split(substr($0, 4), p, "/"); binary = p[n]; next }
       /^[0-9]+\/[0-9]+ / {
         flush("?")
         split($1, seq, "/")
         if (closed || ++started != seq[1] || (started > 1 && total != seq[2])) bad=1
         total = seq[2]
         line = $0; sub(/^[0-9]+\/[0-9]+ /, "", line)
         i = index(line, "...")
         if (i <= 1 || index(substr(line, 1, i - 1), "\t")) { bad=1; next }
         test = substr(line, 1, i - 1); rest = substr(line, i + 3)
         result(rest); next }
       /^All [0-9]+ tests passed\.$/ || /^[0-9]+ passed; [0-9]+ skipped; [0-9]+ failed\.$/ {
         if (binary != "") {
           if (closed || ($1 == "All" ? $2 != started : ($1 + $3 != started || $5 != 0))) bad=1
           closed=1
         }
         next
       }
       test != "" { result($0); next }
       /^(OK|SKIP|FAIL|LEAK)( |$)/ { bad=1 }
       END { finish(); if (bad) exit 1 }' "$1"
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
  local status=0 i test row counted named=0 prefix='' wanted_count='' prefixed
  local -a rows=() ran_tests=() named_tests=()
  local ran_set=$'\n' named_set=$'\n'  # one test a line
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
      *) echo "::error::account-lane.sh required: unknown argument $1"; exit 1 ;;
    esac
  done
  # "<test>\t<result>", and the tests alone, in the order they ran.
  complete_log "$log"
  local parsed
  if ! parsed=$(results "$log" | cut -f 2-); then
    echo "::error::invalid result stream in $log"
    exit 1
  fi
  if [ -n "$parsed" ]; then
    while IFS= read -r row; do
      rows+=("$row")
      ran_tests+=("${row%$'\t'*}")
    done <<< "$parsed"
  fi
  for ((i = 0; i < ${#rows[@]}; i++)); do
    test=${ran_tests[i]}
    if [[ $ran_set == *$'\n'"$test"$'\n'* ]]; then
      echo "::error::duplicate test in $log: $test"
      status=1
    fi
    ran_set+=$test$'\n'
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
                   END { print last }' "$log")
    if [ "$counted" != "All ${#rows[@]} tests passed." ]; then
      if [ -n "$counted" ]; then counted="'$counted'"; else counted=missing; fi
      echo "::error::the test runner's count in $log is $counted, not 'All ${#rows[@]} tests passed.'"
      status=1
    fi
  fi
  if [ "$named" = 1 ]; then
    for test in ${named_tests[@]+"${named_tests[@]}"}; do
      named_set+=$test$'\n'
      if [[ $ran_set != *$'\n'"$test"$'\n'* ]]; then
        echo "::error::did not run in $log: $test"
        status=1
      fi
    done
    for test in ${ran_tests[@]+"${ran_tests[@]}"}; do
      if [[ $named_set != *$'\n'"$test"$'\n'* ]]; then
        echo "::error::ran in $log, but is not named: $test"
        status=1
      fi
    done
  fi
  if [ -n "$prefix" ]; then
    prefixed=0
    for test in ${ran_tests[@]+"${ran_tests[@]}"}; do
      if [[ $test == "$prefix"* ]]; then prefixed=$((prefixed + 1)); fi
    done
    if [ "$prefixed" != "$wanted_count" ]; then
      echo "::error::$log ran $prefixed tests named $prefix*, not $wanted_count"
      status=1
    fi
  fi
  if [ "$status" = 0 ] && ended_badly "$log"; then status=1; fi
  if [ "$status" = 0 ]; then
    echo "${#rows[@]} tests passed in $log."
  fi
  exit "$status"
}

if [ "${1-}" = required ]; then
  shift
  required "$@"
  exit
fi

kept=0
if [ "${1-}" = kept ]; then
  shift
  kept=1
fi
dir=$(cd "${1:?usage: account-lane.sh [kept] <artifact-directory>}" && pwd)
kernel=${LANE_KERNEL:?LANE_KERNEL must name the lane}
expected=${EXPECTED_SKIPS:-.github/expected-skips.tsv}

# The step summary, however the accounting ends: All suites' own summary
# line, the direct run's verdict once the skip check reaches it, and the
# lane's skips by name. It cannot authorize a pass, but when requested,
# failure to persist it is a writer failure too.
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
  } | cat >> "$GITHUB_STEP_SUMMARY" || {
    echo "::error::could not write step summary to $GITHUB_STEP_SUMMARY" >&2
    exit 1
  }
}
if [ "$kept" = 0 ]; then
  trap write_step_summary EXIT
else
  from=$dir
  dir=$(mktemp -d)
  trap 'rm -rf "$dir"' EXIT
  for log in all-suites.log direct-lane.log; do
    if [ -f "$from/$log" ]; then cp "$from/$log" "$dir/"; fi
  done
fi
if ! : > "$dir/all-suites-counts.txt"; then
  echo "::error::the summary counts could not be recorded in $dir/all-suites-counts.txt"
  exit 1
fi
if [ ! -f "$dir/all-suites.log" ]; then
  echo '::error::missing All suites log'
  exit 1
fi
complete_log "$dir/all-suites.log"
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
totals=$(awk '{ t += $4; s += $3 } END { print t + 0, s + 0 }' "$dir/all-suites-counts.txt")
read -r tests skipped <<< "$totals"
if [ "$kept" = 1 ]; then
  said=$(grep '^Build Summary: ' "$dir/all-suites.log")
  re='^Build Summary: ([0-9]+)/([0-9]+) steps succeeded(;|$)'
  if ! [[ $said =~ $re ]] || [ "${BASH_REMATCH[1]}" != "${BASH_REMATCH[2]}" ] || [[ $said == *$'\n'* ]]; then
    echo "::error::not one build whose every step succeeded: ${said%%$'\n'*}"
    exit 1
  fi
  re='; ([0-9]+)/([0-9]+) tests passed \(([0-9]+) skipped\)$'
  if [[ $said =~ $re ]] && [ "${BASH_REMATCH[*]:1}" != "$((tests - skipped)) $tests $skipped" ]; then
    echo "::error::the build summary is not the sum of its suites, $tests tests and $skipped skipped: $said"
    exit 1
  fi
fi

# Check the reader's status even when it emitted a matching prefix. An
# actually empty or comment-only policy is valid; missing input is not.
if ! awk '!/^#/' "$expected" > "$dir/skips-policy.tsv"; then
  echo "::error::the expected set could not be read from $expected into $dir/skips-policy.tsv"
  exit 1
fi
if ! awk -F'\t' '/^#/ { next }
    NF != 2 || $1 !~ /^test(-[a-z0-9-]+)?$/ || $2 == "" || seen[$1]++ { exit 1 }
    { print }' .github/zig-suites.tsv > "$dir/suites-policy.tsv" || [ ! -s "$dir/suites-policy.tsv" ]; then
  echo '::error::unreadable, empty or invalid suite manifest: .github/zig-suites.tsv'
  exit 1
fi

# Compare all three inventories by name, including multiplicity, before
# replay. Only the manifest's names and Zig's proxy prefix are test binaries.
binaries=() proxies=()
cache=${ZIG_LOCAL_CACHE_DIR:-.zig-cache}
cut -f 1 "$dir/suites-policy.tsv" | sort > "$dir/suites-expected.txt"
cut -d' ' -f 1 "$dir/all-suites-counts.txt" | sort > "$dir/suites-summary.txt"
same_suites() { # inventory
  if ! diff -u "$dir/suites-expected.txt" "$dir/suites-$1.txt"; then
    echo "::error::suite identities differ between .github/zig-suites.tsv and $1 on $kernel"
    exit 1
  fi
}
run_directly() {
  known_names=$(cut -f 1 "$dir/suites-policy.tsv")
  for binary in "$cache"/o/*/test*; do
    case ${binary##*/} in
      test|test-zc-slots-*) ;;
      *) [[ $'\n'$known_names$'\n' == *$'\n'"${binary##*/}"$'\n'* ]] || continue ;;
    esac
    if [[ $binary != *.o ]] && [ -f "$binary" ] && [ -x "$binary" ]; then
      if [[ ${binary##*/} == test-zc-slots-* ]]; then proxies+=("$binary"); else binaries+=("$binary"); fi
    fi
  done
  binaries+=("${proxies[@]}")
  if [ "${#binaries[@]}" != "$(wc -l < "$dir/all-suites-counts.txt")" ]; then
    echo "::error::${#binaries[@]} test binaries for $(wc -l < "$dir/all-suites-counts.txt") suites: ${binaries[*]}"
    exit 1
  fi
  printf '%s\n' "${binaries[@]##*/}" | sort > "$dir/suites-cache.txt"
  same_suites summary
  same_suites cache
  run_all='status=0; for b; do echo "== $b" || exit 1; "$b" || status=1; done; exit "$status"'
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
}
if [ "$kept" = 0 ]; then
  run_directly
elif [ ! -f "$dir/direct-lane.log" ]; then
  echo '::error::missing log of the direct run'
  exit 1
else
  awk '/^== / { n = split(substr($0, 4), p, "/"); print p[n] }' "$dir/direct-lane.log" | sort > "$dir/suites-replay.txt"
  same_suites summary
  same_suites replay
fi

# The replay's skips, by name, against the expected set; totals against All
# suites' own.
check_skips() {
  local status=0 binary test kernel_line ran lane_skipped matched pair
  local -a disabled=() allowed=()
  complete_log "$dir/direct-lane.log"
  if ! results "$dir/direct-lane.log" > "$dir/results.tsv"; then
    echo "::error::invalid result stream in $dir/direct-lane.log or failed writer for $dir/results.tsv"
    exit 1
  fi
  if ! awk -F'\t' '
    FILENAME == ARGV[1] { required[$1] = $2; next }
    FILENAME == ARGV[2] { split($0, f, " "); totals[f[1]]=f[4]; skips[f[1]]=f[3]; next }
    { if (seen[$1,$2]++) { print "::error::duplicate test: " $2 " (" $1 ")"; bad=1 }
      if ($3 == "SKIP") {
        skipped[$1]++
        if ($2 == required[$1]) { print "::error::skipped required case: " $2 " (" $1 ")"; bad=1 }
      }
      ran[$1]++ }
    END { for (b in required) {
      if (!seen[b,required[b]]) { print "::error::missing required case: " required[b] " (" b ")"; bad=1 }
      if (ran[b] != totals[b] || skipped[b]+0 != skips[b]) {
        print "::error::replay counts differ from summary for suite " b; bad=1
      }
    } exit bad }' "$dir/suites-policy.tsv" "$dir/all-suites-counts.txt" "$dir/results.tsv"; then
    status=1
  fi
  awk -F'\t' '$3 == "SKIP" { print $1 "\t" $2 }' "$dir/results.tsv" | sort > "$dir/skips-lane.tsv"

  # The expected set, from the rows of $expected in their two forms: a
  # build-disabled skip, "<binary>\t<test>", on every lane; and a kernel
  # line's allowance, "*\t<test>\t<major.minor>", for every suite that ran
  # the test on that line's lanes, of which there must be at least one. Every
  # lane checks every row. Consume awk to completion before using its
  # output; a partial read is a fault even if its prefix already matches.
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
      matched=$(awk -F'\t' -v t="$test" '$2 == t { print $1 "\t" $2 }' "$dir/results.tsv")
      if [ -z "$matched" ]; then
        echo "::error::allowed to skip on ${kernel%.*}, but no suite ran it: $test"
        status=1
        continue
      fi
      while IFS= read -r pair; do allowed+=("$pair"); done <<< "$matched"
    fi
  done < "$dir/skips-policy.tsv"
  printf '%s\n' ${disabled[@]+"${disabled[@]}"} ${allowed[@]+"${allowed[@]}"} | sed '/^$/d' | sort -u > "$dir/skips-expected.tsv"

  ran=$(($(wc -l < "$dir/results.tsv")))
  lane_skipped=$(($(wc -l < "$dir/skips-lane.tsv")))
  if [ "$ran" != "$tests" ] || [ "$lane_skipped" != "$skipped" ]; then
    echo "::error::run directly, the suites ran $ran tests and skipped $lane_skipped; in All suites, $tests and $skipped"
    status=1
  fi
  # Every result is OK, SKIP or a failure, whatever the suite's exit status:
  # a suite that exits 0 after a FAIL or a LEAK fails the lane too (#192).
  while IFS=$'\t' read -r binary test result; do
    case $result in
      OK|SKIP) continue ;;
      FAIL) echo "::error::failed on $kernel: $test ($binary)" ;;
      LEAK) echo "::error::leaked on $kernel: $test ($binary)" ;;
      *) echo "::error::no recognised result on $kernel: $test ($binary)" ;;
    esac
    status=1
  done < "$dir/results.tsv"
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
  if [ "$status" = 0 ] && ended_badly "$dir/direct-lane.log"; then status=1; fi

  verdict="Run directly: $ran tests, $lane_skipped skips; ${#disabled[@]} build-disabled, $(( $(wc -l < "$dir/skips-expected.tsv") - ${#disabled[@]} )) allowed for this kernel line."
  echo "$verdict"
  exit "$status"
}
check_skips
