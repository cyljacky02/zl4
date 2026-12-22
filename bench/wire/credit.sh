#!/usr/bin/env bash
# One Process / Wire row of credit.py (#183) in a fresh network namespace,
# under the guest's exclusive timing lock, with a watchdog. Trusted disposable
# guest only.
#
#   bash credit.sh OUT.jsonl BINARY SCENARIO [credit.py options...]
#
# ZL4_TIMING_LOCK=none when the caller already holds the lock (#182's
# regression lane), so locks never nest; ZL4_LOCK_WAIT bounds the wait for it
# (seconds, default 1200). Appends one judged row (test/wire/wire_verdict.py:
# exactly one JSON row for SCENARIO and the --label given, default empty, a
# non-empty `checks` map all true, driver status 0, else an error or fail row)
# to OUT.jsonl and the driver's stdout to OUT.jsonl.raw. Exit 0 only for a
# pass; otherwise the driver's status if it is 1 or 2, else 1.
set -euo pipefail
out=$1; shift
here=$(cd "$(dirname "$0")" && pwd)
. "$here/../../test/wire/wire_verdict.sh"
scenario=${2:-} label= prev=
for a in "$@"; do
  [ "$prev" != --label ] || label=$a
  case $a in --label=*) label=${a#--label=} ;; esac
  prev=$a
done
lock=${ZL4_TIMING_LOCK:-/tmp/zl4-167-timing.lock}
locked=(flock -x -w "${ZL4_LOCK_WAIT:-1200}" "$lock")
[ "$lock" != none ] || locked=()
rc=0
raw=$("${locked[@]}" sudo -n timeout 90s unshare -n python3 -IuB "$here/credit.py" "$@" < /dev/null) || rc=$?
printf 'rc=%s %s\n' "$rc" "$*" >&2
st=0
wire_judge "$out" "$out.raw" "${label:-$scenario}" "$label" "$rc" "$raw" scenario="$scenario" label="$label" || st=$?
[ "$st" -ne 0 ] || exit 0
case $rc in 1|2) exit "$rc" ;; *) exit 1 ;; esac
