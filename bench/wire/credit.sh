#!/usr/bin/env bash
# One Process / Wire row of credit.py in a fresh network namespace, under the
# guest's exclusive timing lock, with a watchdog. Trusted disposable guest only.
#   bash credit.sh OUT.jsonl BINARY SCENARIO [credit.py options...]
set -euo pipefail
out=$1; shift
here=$(cd "$(dirname "$0")" && pwd)
lock=${ZL4_TIMING_LOCK:-/tmp/zl4-167-timing.lock}
locked=(flock -x -w 1200 "$lock")
# The #182 regression lane already holds the exclusive guest lock.
[ "$lock" != none ] || locked=()
set +e
row=$("${locked[@]}" sudo -n timeout 90s unshare -n python3 -IuB "$here/credit.py" "$@")
rc=$?
set -e
printf '%s\n' "${row:-{\"invalid\":\"no output\",\"rc\":$rc\}}" >> "$out"
printf 'rc=%s %s\n' "$rc" "$*" >&2
exit $rc
