#!/usr/bin/env bash
# Process / Wire check of the wire drivers' proxy runner (runner_check.py).
# Linux guest only; needs strace, setpriv, flock, and for `pick` passwordless
# sudo for `unshare -n`, for `reuse` unprivileged user namespaces.
#
#   bash test/wire/runner_check.sh <zl4 binary> <runner .py> <new output dir> <label> <case> [driver args...]
#
# pick:  fresh network namespace, driver and proxy as the calling user with no
#        capabilities and no-new-privs (as plan_wire.sh).
# reuse: fresh user + pid + network namespace created by the calling user, no
#        sudo; the driver is uid 0 only inside it, so it may set ns_last_pid.
# Takes the guest's timing lock exclusively; ZL4_TIMING_LOCK=none when the
# caller already holds it. Exit 1 unless the row is a pass.
set -euo pipefail
bin=$(realpath "$1")
runner=$(realpath "$2")
out=$3
label=$4
case=$5
shift 5
here=$(cd "$(dirname "$0")" && pwd)
. "$here/wire_verdict.sh"
# A passing row of this driver (wire_verdict.py): its outcome field if not
# `verdict`, and every other field a row and a check may carry.
wire_shape=(--fields 'affinity arch boot_id cpu decoys_harmed:empty driver_sha exe kernel netns not_exit_0:empty
    rounds runner runner_sha sha started trials uid uid_map wrong_picks:empty')
driver="$here/runner_check.py"
lock=${ZL4_TIMING_LOCK:-/tmp/zl4-167-timing.lock}
watchdog=${WATCHDOG:-600}
mkdir -p "$out"
{
  uname -a
  cat /proc/sys/kernel/random/boot_id
  python3 --version
  strace -V | head -1
  sha256sum "$bin" "$runner" "$driver" "$here/runner_check.sh" "$here/wire_verdict.py" "$here/wire_verdict.sh"
  "$bin" -V
} > "$out/identity-$label-$case.txt"
locked=(flock -x -w 1200 "$lock")
[ "$lock" != none ] || locked=()
args=(--runner "$runner" --bin "$bin" --case "$case" --label "$label" "$@")
rc=0 raw=$out/raw.now
if [ "$case" = reuse ]; then
  "${locked[@]}" env OUTER_UID="$(id -u)" timeout -k 5 "$watchdog" \
      unshare -U -r -n -p -f --mount-proc bash -ec '
      ISOLATED_NET=$(readlink /proc/self/ns/net); export ISOLATED_NET
      ip link set lo up
      python3 -IuB "$0" "$@"  # not exec: bash stays pid 1 and reaps
    ' "$driver" "${args[@]}" > "$raw" 2>> "$out/stderr.log" || rc=$?
else
  "${locked[@]}" sudo -n timeout -k 5 "$watchdog" unshare -n bash -ec '
      ISOLATED_NET=$(readlink /proc/self/ns/net); export ISOLATED_NET
      [[ $ISOLATED_NET != $(readlink /proc/1/ns/net) ]]
      ip link set lo up
      exec setpriv --reuid="$SUDO_UID" --regid="$SUDO_GID" --clear-groups --no-new-privs \
        python3 -IuB "$0" "$@"
    ' "$driver" "${args[@]}" > "$raw" 2>> "$out/stderr.log" || rc=$?
fi
# The shared judgement (wire_verdict.py): one row for this case, explicit
# checks all ok, driver status 0; anything else is not a pass.
wire_judge "$out/rows.jsonl" "$out/raw-$label-$case.out" "$case" "$label" "$rc" "$raw"
