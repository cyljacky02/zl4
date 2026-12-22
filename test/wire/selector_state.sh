#!/usr/bin/env bash
# Process / Wire regression for #179 (selection state, health, eligibility and
# fail-open across health and publication): every case of
# selector_state.py in its own fresh network namespace, the proxy and driver as the
# calling user without capabilities, each under a watchdog. Linux guest only;
# needs passwordless sudo for `unshare -n`, plus setpriv and flock.
#
#   bash test/wire/selector_state.sh <zl4 binary> <new output dir> [label] [case...]
#
# Rows go to <dir>/rows.jsonl, each driver's raw stdout to <dir>/raw-<case>.out,
# identity to <dir>/identity.txt. A row is kept only as wire_verdict.py
# judges it: exactly one row for this case whose verdict agrees with the
# driver's exit status and whose explicit checks are all ok, else an error
# row. Exit 1 unless every row is a pass and there is one row per case.
# Every case takes the guest's timing lock exclusively
# (health and receipts are timed); ZL4_TIMING_LOCK=none when the caller already holds
# it for the whole phase.
set -euo pipefail
bin=$(realpath "$1")
out=$2
label=${3:-}
shift 3 || shift $#
here=$(cd "$(dirname "$0")" && pwd)
. "$here/wire_verdict.sh"
# A passing row of this driver (wire_verdict.py): its outcome field if not
# `verdict`, and every other field a row and a check may carry.
wire_shape=(--fields 'binary_version boot_id dir kernel logs machine netns uid'
  --details 'a_only alive:empty b_only bad:empty baseline_counterexample counts crashed:empty errors:empty
    examples:empty final flips logs moved n others:empty out rc scrapes seen state torn:empty
    torn_examples:empty transitions view views want')
driver="$here/selector_state.py"
lock=${ZL4_TIMING_LOCK:-/tmp/zl4-167-timing.lock}
mkdir "$out"
{
  uname -a
  cat /proc/sys/kernel/random/boot_id
  python3 --version
  sha256sum "$bin" "$driver" "$here/selector_state.sh" "$here/plan_wire.py" "$here/wire_verdict.py" "$here/wire_verdict.sh"
  "$bin" -V
} > "$out/identity.txt"
cases=("$@")
if [ ${#cases[@]} -eq 0 ]; then
  wire_cases "$driver" 4 || exit 2
fi
[ ${#cases[@]} -gt 0 ] || { echo "no cases" >&2; exit 2; }
fail=0 raw=$out/raw.now
for c in "${cases[@]}"; do
  mode=-x
  locked=(flock "$mode" -w 1200 "$lock")
  [ "$lock" != none ] || locked=()
  rc=0
  "${locked[@]}" sudo -n timeout --kill-after=5 120s unshare -n bash -ec '
      ISOLATED_NET=$(readlink /proc/self/ns/net); export ISOLATED_NET
      [[ $ISOLATED_NET != $(readlink /proc/1/ns/net) ]]
      ip link set lo up
      exec setpriv --reuid="$SUDO_UID" --regid="$SUDO_GID" --clear-groups --no-new-privs \
        python3 -IuB "$0" "$@"
    ' "$driver" --bin "$bin" --case "$c" --label "$label" > "$raw" 2>> "$out/stderr.log" || rc=$?
  # One judgement for every runner (wire_verdict.py): no row, extra output,
  # invalid JSON, another case, missing or failed checks, or a status that
  # contradicts the row is never a pass.
  wire_judge "$out/rows.jsonl" "$out/raw-$c.out" "$c" "$label" "$rc" "$raw" || fail=1
done
wire_rows "$out/rows.jsonl" ${#cases[@]} || fail=1
exit $fail
