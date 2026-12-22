#!/usr/bin/env bash
# Process / Wire cases of udp_blocked.py (#186, #190), each in a fresh network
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
[ $# -gt 0 ] || mapfile -t all < <(python3 -IB "$here/udp_blocked.py" --list)
[ $# -gt 0 ] || set -- "${all[@]}"
lock=${ZL4_TIMING_LOCK:-/tmp/zl4-167-timing.lock}
locked=(flock -x -w "${ZL4_LOCK_WAIT:-1200}" "$lock")
[ "$lock" != none ] || locked=()
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
st=0
for c in "$@"; do
  rc=0
  raw=$("${locked[@]}" sudo -n timeout -k 5 45 unshare -n python3 -IuB "$here/udp_blocked.py" "$bin" "$scratch" "$c" \
    ${FAULT:+--fault "$FAULT"} < /dev/null) || rc=$?
  wire_judge "$out" "$out.raw" "$c" "" "$rc" "$raw" || st=1
done
exit "$st"
