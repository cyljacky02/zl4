#!/usr/bin/env bash
# Process / Wire: another user's program cannot bind a UDP port zl4 serves
# (udp_port_stranger.py; #167).
#
#   udp_port_stranger.sh ZL4 NEW_OUT_DIR [LABEL] [CASE ...]
#
# Run in a trusted, disposable Linux guest as a non-root user with
# passwordless sudo. Each case gets a fresh network namespace under a
# watchdog. The driver is root there, to start programs as two users; zl4 is
# not. Cases share the guest's timing lock; ZL4_TIMING_LOCK=none when the
# caller holds it. Rows go to <dir>/rows.jsonl, each judged by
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
wire_shape=(--fields 'kernel machine boot_id netns uid stranger_uid sha driver_sha version control zl4 log'
  --details 'binds taken answered backend sent exit')
driver="$here/udp_port_stranger.py"
lock=${ZL4_TIMING_LOCK:-/tmp/zl4-167-timing.lock}
mkdir "$out"
cases=("$@")
if [ ${#cases[@]} -eq 0 ]; then
  wire_cases "$driver" 3 || exit 2
fi
fail=0 raw=$out/raw.now
for c in "${cases[@]}"; do
  locked=(flock -s -w 7200 "$lock")
  [ "$lock" != none ] || locked=()
  rc=0
  "${locked[@]}" sudo -n timeout --kill-after=10s 60s unshare --net --fork bash -ec '
      ISOLATED_NET=$(readlink /proc/self/ns/net); export ISOLATED_NET
      [[ $ISOLATED_NET != $(readlink /proc/1/ns/net) ]]
      ip link set lo up
      exec python3 -IuB "$0" "$@"
    ' "$driver" --bin "$bin" --case "$c" --label "$label" > "$raw" 2>> "$out/stderr.log" || rc=$?
  wire_judge "$out/rows.jsonl" "$out/raw-$c.out" "$c" "$label" "$rc" "$raw" || fail=1
done
wire_rows "$out/rows.jsonl" ${#cases[@]} || fail=1
exit $fail
