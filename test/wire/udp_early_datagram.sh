#!/usr/bin/env bash
# Process / Wire: what reaches a UDP flow's upstream socket before its first
# request is never a reply (udp_early_datagram.py; #167).
#
#   udp_early_datagram.sh ZL4 NEW_OUT_DIR [LABEL] [CASE ...]
#
# Run in a trusted, disposable Linux guest as a non-root user with
# passwordless sudo; needs strace and tc. Each case gets a fresh network
# namespace under a watchdog. What is written there is the namespace's own:
# one automatic port (`stranger`) or a slow path to one client (`dry`). Every
# case takes the guest's timing lock exclusively; ZL4_TIMING_LOCK=none when
# the caller holds it. Rows go to <dir>/rows.jsonl, each judged by
# wire_verdict.py, which comes with the strict-verdict change of #167:
# WIRE_VERDICT names its directory where this tree does not have it. Exit 1
# unless every row passes.
set -euo pipefail
bin=$(realpath "$1")
out=$2
label=${3:-}
shift 3 || shift $#
here=$(cd "$(dirname "$0")" && pwd)
. "${WIRE_VERDICT:-$here}/wire_verdict.sh"
# A passing row of this driver: every field beside `verdict`, `checks` and
# `failed` that the row and a check may carry.
wire_shape=(--fields 'kernel machine nproc boot_id netns sha driver_sha version held_at buffers_held strays_sent
    request_after_strays_ms client_got client_got_again ledger asked requests_at_backend replies strays_at_client
    sessions flows unanswered log'
  --details 'got again rejected ledger dropped strays other replies opened wrong unanswered exit')
driver="$here/udp_early_datagram.py"
lock=${ZL4_TIMING_LOCK:-/tmp/zl4-167-timing.lock}
mkdir "$out"
cases=("$@")
if [ ${#cases[@]} -eq 0 ]; then
  wire_cases "$driver" 7 || exit 2
fi
fail=0 raw=$out/raw.now
for c in "${cases[@]}"; do
  locked=(flock -x -w 7200 "$lock")
  [ "$lock" != none ] || locked=()
  rc=0
  "${locked[@]}" sudo -n timeout --kill-after=10s 150s unshare --net --fork bash -ec '
      ISOLATED_NET=$(readlink /proc/self/ns/net); export ISOLATED_NET
      [[ $ISOLATED_NET != $(readlink /proc/1/ns/net) ]]
      ip link set lo up
      case $4 in
        stranger) sysctl -q -w net.ipv4.ip_local_port_range="40000 40000" ;;
        dry)
          tc qdisc add dev lo root handle 1: prio
          tc qdisc add dev lo parent 1:3 handle 30: tbf rate 8kbit burst 1600 limit 4000000
          tc filter add dev lo protocol ip parent 1: prio 1 u32 match ip protocol 17 0xff match ip dport 2901 0xffff flowid 1:3 ;;
      esac
      exec setpriv --reuid="$SUDO_UID" --regid="$SUDO_GID" --clear-groups --no-new-privs \
        python3 -IuB "$0" "$@"
    ' "$driver" --bin "$bin" --case "$c" --label "$label" > "$raw" 2>> "$out/stderr.log" || rc=$?
  wire_judge "$out/rows.jsonl" "$out/raw-$c.out" "$c" "$label" "$rc" "$raw" || fail=1
done
wire_rows "$out/rows.jsonl" ${#cases[@]} || fail=1
exit $fail
