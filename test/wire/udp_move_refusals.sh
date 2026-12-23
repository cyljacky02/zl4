#!/usr/bin/env bash
# Process / Wire acceptance for #172's local refusals and a pending send
# (udp_move_refusals.py). Only the labelled movement test adapter can run it.
#
#   udp_move_refusals.sh ZL4 OUT.jsonl [socket|memory|descriptors|submission|pending ...]
#
# Trusted, disposable Linux guest; non-root user with passwordless sudo. Each
# case gets a fresh network namespace under a watchdog. Written in that
# namespace only: the automatic port range and, for `pending`, a qdisc on its
# `lo` that shapes UDP to backend A. The qdisc modules must be loaded already:
# loading one is a guest-wide change. The driver and the proxy run without
# root or supplementary groups. Appends one judged row per case
# (wire_verdict.py) to OUT.jsonl and the driver's raw stdout to OUT.jsonl.raw;
# exits nonzero unless every row is a pass. Takes no lock: a caller that needs
# one (timing lab) wraps this script.
set -euo pipefail
zl4=$(realpath "$1")
out=$2
shift 2
cases=(socket memory descriptors submission pending)
[[ $# -eq 0 ]] || cases=("$@")
here=$(dirname "$(realpath "$0")")
. "$here/wire_verdict.sh"
# A passing row of this driver (wire_verdict.py): its outcome field if not
# `verdict`, and every other field a row and a check may carry.
wire_shape=(--fields 'config exit identity issue log_events phases receipts start supervisor total'
  --details 'after at back before cell_flows delta exit final fresh gone got kept live opened peak port
    received refused seen sent want wrong:empty')
status=0
for case in "${cases[@]}"; do
  rc=0 raw=$out.now
  sudo -n timeout --kill-after=10s 60s unshare --net --fork bash -ec '
    ns=$(readlink /proc/self/ns/net)
    [[ $ns != $(readlink /proc/1/ns/net) ]]
    ip link set lo up
    sysctl -q -w net.ipv4.ip_local_port_range="40000 40127"
    if [[ $2 == pending ]]; then
      for m in sch_prio sch_tbf cls_u32; do
        [[ -e /sys/module/$m ]] || { echo "$m is not loaded" >&2; exit 2; }
      done
      bash "$3/lo_steer.sh"
      tc qdisc add dev lo root handle 1: prio bands 2 priomap 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1
      tc qdisc add dev lo parent 1:1 handle 10: tbf rate 32kbit burst 1540 limit 1048576
      tc filter add dev lo parent 1: protocol ip prio 1 u32 \
        match ip protocol 17 0xff match ip dport 62610 0xffff flowid 1:1
    fi
    export ISOLATED_NET=$ns
    exec setpriv --reuid="$SUDO_UID" --regid="$SUDO_GID" --clear-groups --no-new-privs \
      python3 -IuB "$3/udp_move_refusals.py" "$1" --case "$2"
  ' _ "$zl4" "$case" "$here" > "$raw" || rc=$?
  echo "case $case exit=$rc" >&2
  wire_judge "$out" "$out.raw" "$case" "" "$rc" "$raw" || status=1
done
exit $status
