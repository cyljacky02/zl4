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
# identity to <dir>/identity.txt. A row is kept only as plan_wire.validate_row
# judges it: exactly one row for this case whose verdict agrees with the
# driver's exit status, else an error row. Exit 1 unless every row's top-level
# verdict is pass and there is one row per case. Every case takes the guest's timing lock exclusively
# (health and receipts are timed); ZL4_TIMING_LOCK=none when the caller already holds
# it for the whole phase.
set -euo pipefail
bin=$(realpath "$1")
out=$2
label=${3:-}
shift 3 || shift $#
here=$(cd "$(dirname "$0")" && pwd)
driver="$here/selector_state.py"
lock=${ZL4_TIMING_LOCK:-/tmp/zl4-167-timing.lock}
mkdir "$out"
{
  uname -a
  cat /proc/sys/kernel/random/boot_id
  python3 --version
  sha256sum "$bin" "$driver" "$here/selector_state.sh" "$here/plan_wire.py"
  "$bin" -V
} > "$out/identity.txt"
cases=("$@")
if [ ${#cases[@]} -eq 0 ]; then
  mapfile -t cases < <(python3 -IB "$driver" --list)
fi
[ ${#cases[@]} -gt 0 ] || { echo "no cases" >&2; exit 2; }
fail=0
for c in "${cases[@]}"; do
  mode=-x
  locked=(flock "$mode" -w 1200 "$lock")
  [ "$lock" != none ] || locked=()
  rc=0
  raw=$("${locked[@]}" sudo -n timeout --kill-after=5 120s unshare -n bash -ec '
      ISOLATED_NET=$(readlink /proc/self/ns/net); export ISOLATED_NET
      [[ $ISOLATED_NET != $(readlink /proc/1/ns/net) ]]
      ip link set lo up
      exec setpriv --reuid="$SUDO_UID" --regid="$SUDO_GID" --clear-groups --no-new-privs \
        python3 -IuB "$0" "$@"
    ' "$driver" --bin "$bin" --case "$c" --label "$label" 2>> "$out/stderr.log") || rc=$?
  printf '%s\n' "$raw" > "$out/raw-$c.out"
  # No row (watchdog, crash), extra output, another case or a status that
  # contradicts the verdict is an error row.
  row=$(printf '%s' "$raw" | python3 -IB "$driver" --validate "$c" "$label" "$rc")
  printf '%s\n' "$row" >> "$out/rows.jsonl"
  # --summary's status is the row's top-level verdict, never a substring.
  printf '%s\n' "$row" | python3 -IB "$driver" --summary || fail=1
done
n=$(wc -l < "$out/rows.jsonl")
[ "$n" -eq ${#cases[@]} ] || { echo "rows.jsonl has $n rows for ${#cases[@]} cases" >&2; fail=1; }
exit $fail
