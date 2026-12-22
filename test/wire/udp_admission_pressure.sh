#!/usr/bin/env bash
# Process / Wire: what refused new flows cost the flows a worker already has
# (udp_admission_pressure.py; #167 G0, #168, #171).
#
#   udp_admission_pressure.sh ZL4 NEW_OUT_DIR [LABEL] [CASE ...]
#
# Run in a trusted, disposable Linux guest as a non-root user with
# passwordless sudo. Each case gets a fresh network namespace under a
# watchdog. The sysctls written are the namespace's own: its automatic port
# range (`*_small`) and net.ipv6.bindv6only (`split_*`). Every case takes the
# guest's timing lock exclusively; ZL4_TIMING_LOCK=none when the caller holds
# it. Rows go to <dir>/rows.jsonl, each judged by wire_verdict.py, which
# comes with the strict-verdict change of #167: WIRE_VERDICT names its
# directory where this tree does not have it. Exit 1 unless every row passes.
set -euo pipefail
bin=$(realpath "$1")
out=$2
label=${3:-}
shift 3 || shift $#
here=$(cd "$(dirname "$0")" && pwd)
. "${WIRE_VERDICT:-$here}/wire_verdict.sh"
# A passing row of this driver: every field beside `verdict`, `checks` and
# `failed` that the row and a check may carry.
wire_shape=(--fields 'kernel machine nproc boot_id netns sha driver_sha version range workers worker_thread
    held_by_another steps recovery log log_errors'
  --details 'shares floor judged seen refused opened could got offered reached due first_ms bound_ms freed exit slowest unloaded')
driver="$here/udp_admission_pressure.py"
lock=${ZL4_TIMING_LOCK:-/tmp/zl4-167-timing.lock}
mkdir "$out"
cases=("$@")
if [ ${#cases[@]} -eq 0 ]; then
  wire_cases "$driver" 12 || exit 2
fi
fail=0 raw=$out/raw.now
for c in "${cases[@]}"; do
  locked=(flock -x -w 7200 "$lock")
  [ "$lock" != none ] || locked=()
  rc=0
  "${locked[@]}" sudo -n timeout --kill-after=10s 400s unshare --net --fork bash -ec '
      ISOLATED_NET=$(readlink /proc/self/ns/net); export ISOLATED_NET
      [[ $ISOLATED_NET != $(readlink /proc/1/ns/net) ]]
      ip link set lo up
      case $4 in
        *_small) sysctl -q -w net.ipv4.ip_local_port_range="40000 40031" ;;
        split_*) sysctl -q -w net.ipv6.bindv6only=1 ;;
      esac
      exec setpriv --reuid="$SUDO_UID" --regid="$SUDO_GID" --clear-groups --no-new-privs \
        python3 -IuB "$0" "$@"
    ' "$driver" --bin "$bin" --case "$c" --label "$label" > "$raw" 2>> "$out/stderr.log" || rc=$?
  wire_judge "$out/rows.jsonl" "$out/raw-$c.out" "$c" "$label" "$rc" "$raw" || fail=1
done
wire_rows "$out/rows.jsonl" ${#cases[@]} || fail=1
exit $fail
