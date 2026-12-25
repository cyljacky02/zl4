#!/usr/bin/env bash
# Process / Wire cases of udp_blocked.py (#167, #186, #190), each in a fresh network
# namespace. Trusted disposable Linux guest only; needs passwordless sudo for
# `unshare -n`, plus ip and tc.
#
#   udp_blocked.sh ZL4 OUT.jsonl [CASE...]          FAULT=name plants a fault
#
# Takes the guest's timing lock exclusively for each case; ZL4_TIMING_LOCK=none
# when the caller holds it. Appends one judged row per case (wire_verdict.py)
# to OUT.jsonl and the driver's stdout to OUT.jsonl.raw. Exit 0 only if every
# case passed.
set -euo pipefail
bin=$(realpath "$1") out=$2
shift 2
here=$(dirname "$(realpath "$0")")
. "$here/wire_verdict.sh"
# A passing row of this driver (wire_verdict.py): its outcome field if not
# `verdict`, and every other field a row and a check may carry.
wire_shape=(--fields 'at_term blocked boot dir driver_sha256 exact_ids exit expired fault final kernel nonblocking others
    path_blocked qdisc qdisc_at_exit received retired settled_ms sha256 stop_ms uid wrong:empty')
cases=("$@")
[ $# -gt 0 ] || wire_cases "$here/udp_blocked.py" 6 || exit 2
lock=${ZL4_TIMING_LOCK:-/tmp/zl4-167-timing.lock}
locked=(flock -x -w "${ZL4_LOCK_WAIT:-1200}" "$lock")
[ "$lock" != none ] || locked=()
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
st=0
for c in "${cases[@]}"; do
  rc=0 raw=$out.now
  "${locked[@]}" sudo -n timeout -k 5 45 unshare -n python3 -IuB "$here/udp_blocked.py" "$bin" "$scratch" --case "$c" \
    ${FAULT:+--fault "$FAULT"} > "$raw" < /dev/null || rc=$?
  wire_judge "$out" "$out.raw" "$c" "" "$rc" "$raw" || st=1
done
exit "$st"
