#!/usr/bin/env bash
# Process / Wire: a UDP listener's own limit of source ports
# (udp_port_limit.py; #167), each case in a fresh network namespace.
# Trusted disposable Linux guest only; needs passwordless sudo for
# `unshare -n`, plus ip and strace.
#
#   udp_port_limit.sh ZL4 OUT.jsonl [CASE...]          FAULT=name plants a fault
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
wire_shape=(--fields 'all_back asked_after_s at_first at_rest at_the_limit beside boot cycles driver_sha256 earlier exit fault flood
    gauge_most held kernel let_in looks most_at_once preconditions:true refused seconds sha256 slip_ms starts too_young
    wrong:empty')
cases=("$@")
[ $# -gt 0 ] || wire_cases "$here/udp_port_limit.py" 10 || exit 2
lock=${ZL4_TIMING_LOCK:-/tmp/zl4-167-timing.lock}
locked=(flock -x -w "${ZL4_LOCK_WAIT:-1200}" "$lock")
[ "$lock" != none ] || locked=()
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
st=0
for c in "${cases[@]}"; do
  rc=0 raw=$out.now
  "${locked[@]}" sudo -n timeout -k 5 45 unshare -n python3 -IuB "$here/udp_port_limit.py" "$bin" "$scratch" --case "$c" \
    ${FAULT:+--fault "$FAULT"} > "$raw" < /dev/null || rc=$?
  wire_judge "$out" "$out.raw" "$c" "" "$rc" "$raw" || st=1
done
exit "$st"
