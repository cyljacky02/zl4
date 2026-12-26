#!/usr/bin/env bash
# Process / Wire acceptance for #176 (workers are staged before traffic):
# every case of staged_start.py in its own fresh network namespace under a
# watchdog, the proxies and the driver as the calling user without
# capabilities. Linux guest only; needs passwordless sudo for `unshare -n`,
# plus strace, setpriv, flock and python3.
#
#   bash test/wire/staged_start.sh <zl4 binary> <new output dir> [label] [case...]
#
# Rows go to <dir>/rows.jsonl, identity to <dir>/identity.txt, each case's
# configs, logs and straces to <dir>/<case>/. Exit 1 if any row is not a
# pass. FAULT=<name> hands the driver a controlled fault (see its contract):
# a negative control that must not pass; the identity and the row's label say
# so. Every case takes the guest's timing lock exclusively;
# ZL4_TIMING_LOCK=none when the caller already holds it.
set -euo pipefail
bin=$(realpath "$1")
out=$2
label=${3:-}
shift 3 || shift $#
here=$(cd "$(dirname "$0")" && pwd)
. "$here/wire_verdict.sh"
# A passing row of this driver (wire_verdict.py): its outcome field if not
# `verdict`, and every other field a row and a check may carry.
wire_shape=(--fields 'arch boot_id driver_sha exe kernel kversion netns nproc runner sha started version kind rc
    errors warns lines receipt fault seconds stop_seconds t_serving serving_after serving_line
    signalled_after alive_after_deadline closed stale:empty exact wrong:empty earliest
    early_receipts allowed_cpus backend_tcp backend_udp tcp_attempts tcp_connected tcp_answered
    udp_sent udp_answered queued_tcp queued_tcp_relayed queued_udp queued_udp_relayed probes
    probes_before scrapes scrapes_ok scrapes_ok_before rounds successor incumbent_ok incumbent_sent
    incumbent_stop control control_problems:empty ownership pressure problems:empty seen
    unreleased:empty')
driver="$here/staged_start.py"
lock=${ZL4_TIMING_LOCK:-/tmp/zl4-167-timing.lock}
mkdir "$out"
{
  uname -a
  cat /proc/sys/kernel/random/boot_id
  python3 --version
  strace -V | head -1
  setpriv --version
  sha256sum "$bin" "$driver" "$here/staged_start.sh" "$here/wire_verdict.py" "$here/wire_verdict.sh"
  "$bin" -V
} > "$out/identity.txt"
fault=${FAULT:-}
if [ -n "$fault" ]; then
  echo "ROLE: controlled fault $fault (negative control); must not pass" | tee -a "$out/identity.txt" >&2
  label="fault:${fault}:${label}"
fi
cases=("$@")
if [ ${#cases[@]} -eq 0 ]; then
  wire_cases "$driver" 12 || exit 2
fi
[ ${#cases[@]} -gt 0 ] || { echo "no cases" >&2; exit 2; }
fail=0 raw=$out/raw.now
for c in "${cases[@]}"; do
  locked=(flock -x -w 1200 "$lock")
  [ "$lock" != none ] || locked=()
  rc=0
  "${locked[@]}" sudo -n timeout --kill-after=5 150s unshare -n bash -ec '
      ISOLATED_NET=$(readlink /proc/self/ns/net); export ISOLATED_NET
      [[ $ISOLATED_NET != $(readlink /proc/1/ns/net) ]]
      ip link set lo up
      keep=$1 fault=$2; shift 2
      exec setpriv --reuid="$SUDO_UID" --regid="$SUDO_GID" --clear-groups --no-new-privs \
        env KEEP_DIR="$keep" FAULT="$fault" ISOLATED_NET="$ISOLATED_NET" python3 -IuB "$@"
    ' _ "$(realpath "$out")" "$fault" "$driver" --bin "$bin" --case "$c" --label "$label" > "$raw" 2>> "$out/stderr.log" || rc=$?
  # One judgement for every runner (wire_verdict.py): no row, extra output,
  # invalid JSON, another case, missing or failed checks, or a status that
  # contradicts the row is never a pass.
  wire_judge "$out/rows.jsonl" "$out/raw-$c.out" "$c" "$label" "$rc" "$raw" || fail=1
done
wire_rows "$out/rows.jsonl" ${#cases[@]} || fail=1
exit $fail
