#!/usr/bin/env bash
# Self-test for skip-check.sh: synthetic direct-run logs that it must accept
# or reject. Run by test.yml on the runner lanes; no Zig involved. test.yml
# runs it a second time with SKIP_CHECK_TEST_CANARY=1, which adds a case
# whose expectation is wrong, and requires that run to fail on that case
# alone, so a self-test that cannot fail does not pass unnoticed (#113).
set -euo pipefail
export LC_ALL=C

here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# Build-disabled skips of the synthetic build: one test, in one variant.
printf '# synthetic\nt-evidence-0\tworker.test.evidence only\n' > "$work/expected.tsv"
allow='sys.test.static napi (6.13)'

# A two-binary run in which every expectation holds on a 6.12 lane.
base_log() {
  cat <<'EOF'
== /cache/o/aaaa/t-evidence-0
1/4 worker.test.evidence only...SKIP
2/4 sys.test.dynamic napi...OK
3/4 sys.test.static napi (6.13)...SKIP
4/4 sys.test.check prints first...[error] a line the test printed
OK
3 passed; 1 skipped; 0 failed.
== /cache/o/bbbb/t-evidence-256
1/4 worker.test.evidence only...OK
2/4 sys.test.dynamic napi...OK
3/4 sys.test.static napi (6.13)...SKIP
4/4 sys.test.check prints first...OK
All 4 tests passed.
EOF
}

# The names of failing cases go to a file, not a counter: each case is piped
# into case_, and bash runs the last command of a pipeline in a subshell, so
# a counter it incremented never reached the check at the end (#113).
failed="$work/failed"
: > "$failed"
case_() { # name, expected exit (0 pass / 1 fail), lane kernel, tests, skipped; log on stdin
  local name=$1 want=$2 kernel=$3 tests=$4 skipped=$5 dir="$work/$1" got=0
  mkdir -p "$dir"
  cat > "$dir/direct-lane.log"
  LANE_KERNEL=$kernel SKIP_ALLOW_6_12=$allow EXPECTED_SKIPS="$work/expected.tsv" \
    bash "$here/skip-check.sh" "$dir" "$tests" "$skipped" > "$dir/out.txt" 2>&1 || got=1
  if [ "$got" = "$want" ]; then
    echo "ok   $name"
  else
    echo "FAIL $name: exit $got, wanted $want"
    sed 's/^/     /' "$dir/out.txt"
    echo "$name" >> "$failed"
  fi
}

base_log | case_ floor-clean 0 6.12.115 8 3
base_log | sed 's/static napi (6.13)...SKIP/static napi (6.13)...OK/' | case_ runner-clean 0 7.0.0 8 1
base_log | sed '0,/dynamic napi...OK/s//dynamic napi...SKIP/' | case_ unexpected-skip 1 6.12.115 8 4
base_log | sed 's/dynamic napi...OK/dynamic napi...SKIP/' | case_ shared-unexpected-skip 1 6.12.115 8 5
base_log | case_ allowance-on-wrong-line 1 6.18.60 8 3
base_log | sed 's/static napi (6.13)...SKIP/static napi (6.13)...OK/' | case_ stale-allowance 1 6.12.115 8 1
base_log | sed '0,/evidence only...SKIP/s//evidence only...OK/' | case_ build-disabled-missing 1 6.12.115 8 2
base_log | sed 's/^OK$/the test printed this too/' | case_ unrecognised-result 1 6.12.115 8 3
base_log | case_ totals-differ 1 6.12.115 9 3

# The second self-test run's case: floor-clean's log, expected to fail.
if [ "${SKIP_CHECK_TEST_CANARY-}" = 1 ]; then
  base_log | case_ canary 1 6.12.115 8 3
fi

if [ -s "$failed" ]; then
  echo "::error::skip-check.sh self-test: $(wc -l < "$failed") case(s) failed: $(paste -sd ' ' "$failed")"
  exit 1
fi
