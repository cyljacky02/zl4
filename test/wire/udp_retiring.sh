#!/usr/bin/env bash
# Process / Wire: a UDP binding that retires (udp_retiring.py; #187).
#
#   udp_retiring.sh ZL4 OUT.jsonl [CASE ...]          FAULT=name plants a fault
#
# Trusted, disposable Linux guest; non-root user with passwordless sudo. Each
# case gets a fresh network namespace (only lo) under a watchdog, with the
# namespace's own automatic port range (40000-40127). Nothing outside it is
# changed. The driver and the proxy run without root, supplementary groups or
# new privileges. Appends one judged row per case (wire_verdict.py) to OUT.jsonl
# and the driver's raw stdout to OUT.jsonl.raw; exits nonzero unless every row
# is a pass. Takes no lock: a caller that needs one (timing lab) wraps this
# script.
set -euo pipefail
zl4=$(realpath "$1")
out=$2
shift 2
here=$(dirname "$(realpath "$0")")
. "$here/wire_verdict.sh"
# A passing row of this driver (wire_verdict.py): its outcome field if not
# `verdict`, and every other field a row and a check may carry.
wire_shape=(--outcome status --fields 'issue identity config drained mid exit absent:empty receipts replies icmp
    errors:empty' --details checks)
cases=("$@")
if [ ${#cases[@]} -eq 0 ]; then
  wire_cases "$here/udp_retiring.py" 2 || exit 2
fi
status=0 raw=$out.now
for c in "${cases[@]}"; do
  rc=0
  sudo -n timeout --kill-after=10s 60s unshare --net --fork bash -ec '
    ns=$(readlink /proc/self/ns/net)
    [[ $ns != $(readlink /proc/1/ns/net) ]]
    ip link set lo up
    sysctl -q -w net.ipv4.ip_local_port_range="40000 40127"
    export ISOLATED_NET=$ns
    exec setpriv --reuid="$SUDO_UID" --regid="$SUDO_GID" --clear-groups --no-new-privs python3 -IuB "$@"
  ' _ "$here/udp_retiring.py" "$zl4" --case "$c" ${FAULT:+--fault "$FAULT"} >"$raw" || rc=$?
  wire_judge "$out" "$out.raw" "$c" "" "$rc" "$raw" || status=1
done
exit $status
