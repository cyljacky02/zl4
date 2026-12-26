#!/usr/bin/env bash
# Process / Wire acceptance for #191 (a stop ends within stop_timeout; a start
# waits for its predecessor's sockets): every case of stop_deadline.py in its
# own fresh network namespace, the driver and every zl4 as the calling user
# without capabilities, each under a watchdog. One exception: in the pid1_*
# cases the driver holds CAP_SYS_ADMIN, to make zl4 PID 1 of a new PID
# namespace; zl4 itself never has it. Linux guest only; needs
# passwordless sudo for `unshare -n`, plus setpriv, flock and, for the slow
# band of blocked_replies, tc with sch_prio, sch_tbf and cls_u32.
#
#   bash test/wire/stop_deadline.sh <zl4 binary> <new output dir> [label] [case...]
#
# Rows go to <dir>/rows.jsonl, identity to <dir>/identity.txt, each round's
# configuration and zl4 logs to <dir>/<case>/. Exit 1 if any row is not a
# pass. Every case takes the guest's timing lock exclusively;
# ZL4_TIMING_LOCK=none when the caller already holds it. STOP_ARGS is passed
# to the driver (`--baseline` for a build from before #191, `--rounds N`,
# `--fault F`).
set -euo pipefail
bin=$(realpath "$1")
out=$2
label=${3:-}
shift 3 || shift $#
here=$(cd "$(dirname "$0")" && pwd)
. "$here/wire_verdict.sh"
# A passing row of this driver (wire_verdict.py): its outcome field if not
# `verdict`, and every other field a row and a check may carry.
wire_shape=(--fields 'identity observed' --details 'rounds')
driver="$here/stop_deadline.py"
lock=${ZL4_TIMING_LOCK:-/tmp/zl4-167-timing.lock}
mkdir "$out"
out=$(realpath "$out")
{
  uname -a
  cat /proc/sys/kernel/random/boot_id
  python3 --version
  sha256sum "$bin" "$driver" "$here/stop_deadline.sh" "$here/wire_verdict.py" "$here/wire_verdict.sh"
  "$bin" -V
} > "$out/identity.txt"
cases=("$@")
if [ ${#cases[@]} -eq 0 ]; then
  wire_cases "$driver" 43 || exit 2
fi
[ ${#cases[@]} -gt 0 ] || { echo "no cases" >&2; exit 2; }
fail=0 raw=$out/raw.now
for c in "${cases[@]}"; do
  locked=(flock -x -w 7200 "$lock")
  [ "$lock" != none ] || locked=()
  case $c in pid1_*) caps='--inh-caps=+sys_admin --ambient-caps=+sys_admin' ;; *) caps= ;; esac
  rc=0
  # shellcheck disable=SC2086 # STOP_ARGS is a list
  "${locked[@]}" sudo -n timeout -k 5 120s env CAPS="$caps" unshare -n bash -ec '
      [[ $(readlink /proc/self/ns/net) != $(readlink /proc/1/ns/net) ]]
      ip link set lo up
      bash "$(dirname "$0")/lo_steer.sh"
      # Replies sent from port 23102 leave at 8 kbit/s, everything else at once.
      tc qdisc add dev lo root handle 1: prio bands 4 priomap 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0
      tc qdisc add dev lo parent 1:4 tbf rate 8kbit burst 1540 limit 1048576
      tc filter add dev lo parent 1: protocol ip u32 match ip protocol 17 0xff match ip sport 23102 0xffff flowid 1:4
      exec setpriv --reuid="$SUDO_UID" --regid="$SUDO_GID" --clear-groups --no-new-privs $CAPS \
        python3 -IuB "$0" "$@"
    ' "$driver" --bin "$bin" --case "$c" --label "$label" --root "$out/$c" ${STOP_ARGS:-} > "$raw" 2>> "$out/stderr.log" || rc=$?
  # One judgement for every runner (wire_verdict.py): no row, extra output,
  # invalid JSON, another case, missing or failed checks, or a status that
  # contradicts the row is never a pass.
  wire_judge "$out/rows.jsonl" "$out/raw-$c.out" "$c" "$label" "$rc" "$raw" || fail=1
done
wire_rows "$out/rows.jsonl" ${#cases[@]} || fail=1
exit $fail
