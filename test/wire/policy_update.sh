#!/usr/bin/env bash
# Process / Wire acceptance for #179 (routing-policy updates): every case of
# policy_update.py in its own fresh network namespace, the proxy and driver as the
# calling user without capabilities, each under a watchdog. Linux guest only;
# needs passwordless sudo for `unshare -n`, plus setpriv and flock.
#
#   bash test/wire/policy_update.sh <zl4 binary> <new output dir> [label] [case...]
#
# Rows go to <dir>/rows.jsonl, identity to <dir>/identity.txt, each case's raw
# driver output to <dir>/raw-<case>.out. Exit 1 if any row is not a pass. The
# runner keeps a row only as plan_wire.validate_row judges it: exactly one row
# for the case, a pass only with driver status 0; anything else (watchdog,
# crash, extra output, a status that contradicts the row) is an error row.
# Every case takes the guest's timing lock exclusively (health_delay is
# timed); ZL4_TIMING_LOCK=none when the caller already holds it for the whole
# phase.
#
# FAULT=<name> runs every case with one of the driver's controlled faults
# (policy_update.py OBSERVER_FAULTS, RUNNER_FAULTS): a negative control that
# must not pass. The label and identity say so.
set -euo pipefail
bin=$(realpath "$1")
out=$2
label=${3:-}
shift 3 || shift $#
here=$(cd "$(dirname "$0")" && pwd)
driver="$here/policy_update.py"
lock=${ZL4_TIMING_LOCK:-/tmp/zl4-167-timing.lock}
mkdir "$out"
{
  uname -a
  cat /proc/sys/kernel/random/boot_id
  python3 --version
  sha256sum "$bin" "$driver" "$here/policy_update.sh" "$here/plan_wire.py"
  "$bin" -V
} > "$out/identity.txt"
# A labelled test adapter (#180) says so in its identity and on every row.
if "$bin" -V | grep -q -- '-Dpolicy-hold-test'; then
  echo "ROLE: labelled test adapter (-Dpolicy-hold-test); not a release build" | tee -a "$out/identity.txt" >&2
  label="adapter:${label}"
fi
fault=${FAULT:-}
if [ -n "$fault" ]; then
  echo "ROLE: controlled fault $fault (negative control); must not pass" | tee -a "$out/identity.txt" >&2
  label="fault:${fault}:${label}"
fi
cases=("$@")
if [ ${#cases[@]} -eq 0 ]; then
  mapfile -t cases < <(python3 -IB "$driver" --list)
fi
[ ${#cases[@]} -gt 0 ] || { echo "no cases" >&2; exit 2; }
fail=0
for c in "${cases[@]}"; do
  locked=(flock -x -w 1200 "$lock")
  [ "$lock" != none ] || locked=()
  rc=0
  raw=$("${locked[@]}" sudo -n timeout --kill-after=5 60s unshare -n bash -ec '
      ISOLATED_NET=$(readlink /proc/self/ns/net); export ISOLATED_NET
      [[ $ISOLATED_NET != $(readlink /proc/1/ns/net) ]]
      ip link set lo up
      exec setpriv --reuid="$SUDO_UID" --regid="$SUDO_GID" --clear-groups --no-new-privs \
        python3 -IuB "$0" "$@"
    ' "$driver" --bin "$bin" --case "$c" --label "$label" ${fault:+--fault "$fault"} 2>> "$out/stderr.log") || rc=$?
  printf '%s\n' "$raw" > "$out/raw-$c.out"
  row=$(printf '%s' "$raw" | python3 -IB "$driver" --validate "$c" "$label" "$rc")
  printf '%s\n' "$row" >> "$out/rows.jsonl"
  printf '%s\n' "$row" | python3 -IB "$driver" --summary
  case $row in *'"verdict": "pass"'*) ;; *) fail=1 ;; esac
done
# The rows file itself: one row per requested case.
n=$(wc -l < "$out/rows.jsonl")
[ "$n" -eq ${#cases[@]} ] || { echo "rows.jsonl has $n rows for ${#cases[@]} cases" >&2; fail=1; }
exit $fail
