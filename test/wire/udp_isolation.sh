#!/usr/bin/env bash
# Process / Wire: quiet services beside UDP whose way out of this host is
# congested (udp_isolation.py; #167), each case in a fresh network namespace.
# Trusted disposable Linux guest only; needs passwordless sudo for
# `unshare -n`, plus ip and tc, and sch_tbf loaded.
#
#   udp_isolation.sh ZL4 OUT.jsonl [CASE...]          FAULT=name plants a fault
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
wire_shape=(--fields 'at_the_end blocked boot driver_sha256 exchange exit fault held_by_tcp kernel ledger limits link
    lost_on_the_way peaks preconditions:true probe_slip_ms quiet roomy seconds sha256 stuck tiny')
cases=("$@")
[ $# -gt 0 ] || wire_cases "$here/udp_isolation.py" 7 || exit 2
lock=${ZL4_TIMING_LOCK:-/tmp/zl4-167-timing.lock}
locked=(flock -x -w "${ZL4_LOCK_WAIT:-1200}" "$lock")
[ "$lock" != none ] || locked=()
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
st=0
for c in "${cases[@]}"; do
  rc=0 raw=$out.now
  "${locked[@]}" sudo -n timeout -k 5 45 unshare -n python3 -IuB "$here/udp_isolation.py" "$bin" "$scratch" --case "$c" \
    ${FAULT:+--fault "$FAULT"} > "$raw" < /dev/null || rc=$?
  wire_judge "$out" "$out.raw" "$c" "" "$rc" "$raw" || st=1
done
exit "$st"
