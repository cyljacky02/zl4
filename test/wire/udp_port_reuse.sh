#!/usr/bin/env bash
# Process / Wire: no UDP source port carries another flow until it has been
# silent for the reuse distance (udp_port_reuse.py; #187).
#
#   udp_port_reuse.sh ZL4 NEW_OUT_DIR [LABEL] [CASE ...]
#
# Run in a trusted, disposable Linux guest as a non-root user with
# passwordless sudo. Each case gets a fresh network namespace under a
# watchdog; the only sysctl written is the namespace's own automatic port
# range. Every case takes the guest's timing lock exclusively;
# ZL4_TIMING_LOCK=none when the caller holds it. Rows go to <dir>/rows.jsonl,
# each judged by wire_verdict.py. Exit 1 unless every row passes.
set -euo pipefail
bin=$(realpath "$1")
out=$2
label=${3:-}
shift 3 || shift $#
here=$(cd "$(dirname "$0")" && pwd)
. "$here/wire_verdict.sh"
# A passing row of this driver: every field beside `verdict`, `checks` and
# `failed` that the row and a check may carry.
wire_shape=(--fields 'kernel machine boot_id netns range sha driver_sha version exit log idle_ended_after_s offered opened
    could least_gap_s ports_reused first_ms start_ms end_ms turned_down resting descriptors
    tries'
  --details 'held strays at refused ledger silent_s port early wrong offered opened could served first_ms taken said seen asked
    resting active allocatable descriptors stop_ms exit waited_ms')
driver="$here/udp_port_reuse.py"
lock=${ZL4_TIMING_LOCK:-/tmp/zl4-167-timing.lock}
mkdir "$out"
cases=("$@")
if [ ${#cases[@]} -eq 0 ]; then
  wire_cases "$driver" 13 || exit 2
fi
fail=0 raw=$out/raw.now
for c in "${cases[@]}"; do
  locked=(flock -x -w 7200 "$lock")
  [ "$lock" != none ] || locked=()
  rc=0
  "${locked[@]}" sudo -n timeout --kill-after=10s 90s unshare --net --fork bash -ec '
      ISOLATED_NET=$(readlink /proc/self/ns/net); export ISOLATED_NET
      [[ $ISOLATED_NET != $(readlink /proc/1/ns/net) ]]
      ip link set lo up
      case $4 in
        late|silent|heard-*) sysctl -q -w net.ipv4.ip_local_port_range="40000 40000" ;;
        distance|restart|killed|beside|limit) sysctl -q -w net.ipv4.ip_local_port_range="40000 40063" ;;
      esac
      exec setpriv --reuid="$SUDO_UID" --regid="$SUDO_GID" --clear-groups --no-new-privs \
        python3 -IuB "$0" "$@"
    ' "$driver" --bin "$bin" --case "$c" --label "$label" ${FAULT:+--fault "$FAULT"} > "$raw" 2>> "$out/stderr.log" || rc=$?
  wire_judge "$out/rows.jsonl" "$out/raw-$c.out" "$c" "$label" "$rc" "$raw" || fail=1
done
wire_rows "$out/rows.jsonl" ${#cases[@]} || fail=1
exit $fail
