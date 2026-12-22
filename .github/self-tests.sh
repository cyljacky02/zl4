#!/usr/bin/env bash
# Every offline self-test of the lane accounting and of the release's gate,
# producer and packaging: what each must accept and reject, on fixtures. A
# second run of those with a canary adds a case that must fail, and must
# fail on that case alone: a self-test that cannot fail would otherwise pass
# unnoticed (#113).
#
# test.yml's `self-tests` job runs this, in no matrix and on no condition.
# release-gate.py requires that job as it is, and every self_test line here
# that it names, so dropping either stops the release. All of them run, and
# each failure is named.
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd)
log=$(mktemp)
trap 'rm -f "$log"' EXIT
failed=()

self_test() { # script [the variable that adds its canary, its last line then]
  local status=0
  echo "== $1"
  bash "$here/$1" || status=$?
  if [ "$status" != 0 ]; then
    echo "::error::$1 failed (exit $status)"
    failed+=("$1")
  fi
  if [ $# = 1 ]; then return; fi
  if env "$2=1" bash "$here/$1" > "$log" 2>&1; then
    sed 's/::error::/error: /' "$log"
    echo "::error::$1 passed with a case it must fail"
    failed+=("$1 canary")
  elif ! grep -Fxq "$3" "$log"; then
    sed 's/::error::/error: /' "$log"
    echo "::error::the canary run of $1 failed, but not on the canary alone"
    failed+=("$1 canary")
  else
    echo "canary: a wrong expectation fails $1, as it must"
  fi
}

self_test release-gate-test.sh RELEASE_GATE_TEST_CANARY '::error::release-gate-test.sh: 1 case(s) failed: canary'
self_test wire-lane-test.sh
self_test archive-release-test.sh
self_test account-lane-test.sh ACCOUNT_LANE_TEST_CANARY '::error::account-lane.sh self-test: 1 case(s) failed: canary'

if [ "${#failed[@]}" != 0 ]; then
  echo "::error::self-tests.sh: ${#failed[@]} failed: $(IFS=,; echo "${failed[*]}")"
  exit 1
fi
echo 'self-tests.sh: every self-test passed'
