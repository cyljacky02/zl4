#!/usr/bin/env bash
# Process / Wire acceptance for #175 (endpoint claims): every case of
# endpoint_claim.py in its own fresh network namespace, the proxies and the
# driver as the calling user without capabilities, each under a watchdog.
# Linux guest only; needs passwordless sudo for `unshare -n`, plus strace,
# setpriv and flock.
#
#   bash test/wire/endpoint_claim.sh <zl4 binary> <new output dir> [label] [case...]
#
# Rows go to <dir>/rows.jsonl, identity to <dir>/identity.txt. Exit 1 if any
# row is not a pass, or if the driver's own offline controls (--selftest, run
# first, in <dir>/selftest.out) fail. Every case takes the guest's timing lock exclusively;
# ZL4_TIMING_LOCK=none when the caller already holds it.
set -euo pipefail
bin=$(realpath "$1")
out=$2
label=${3:-}
shift 3 || shift $#
here=$(cd "$(dirname "$0")" && pwd)
. "$here/wire_verdict.sh"
driver="$here/endpoint_claim.py"
lock=${ZL4_TIMING_LOCK:-/tmp/zl4-167-timing.lock}
mkdir "$out"
{
  uname -a
  cat /proc/sys/kernel/random/boot_id
  python3 --version
  strace -V | head -1
  sha256sum "$bin" "$driver" "$here/endpoint_claim.sh" "$here/plan_wire.py" "$here/wire_verdict.py" "$here/wire_verdict.sh"
  "$bin" -V
} > "$out/identity.txt"
cases=("$@")
if [ ${#cases[@]} -eq 0 ]; then
  mapfile -t cases < <(python3 -IB "$driver" --list)
fi
[ ${#cases[@]} -gt 0 ] || { echo "no cases" >&2; exit 2; }
fail=0
python3 -IB "$driver" --selftest > "$out/selftest.out" 2>&1 || { echo "endpoint_claim.py --selftest failed: $out/selftest.out" >&2; fail=1; }
for c in "${cases[@]}"; do
  locked=(flock -x -w 1200 "$lock")
  [ "$lock" != none ] || locked=()
  rc=0
  raw=$("${locked[@]}" sudo -n timeout 90s unshare -n bash -ec '
      ISOLATED_NET=$(readlink /proc/self/ns/net); export ISOLATED_NET
      [[ $ISOLATED_NET != $(readlink /proc/1/ns/net) ]]
      ip link set lo up
      exec setpriv --reuid="$SUDO_UID" --regid="$SUDO_GID" --clear-groups --no-new-privs \
        python3 -IuB "$0" "$@"
    ' "$driver" --bin "$bin" --case "$c" --label "$label" 2>> "$out/stderr.log") || rc=$?
  # One judgement for every runner (wire_verdict.py): no row, extra output,
  # invalid JSON, another case, missing or failed checks, or a status that
  # contradicts the row is never a pass.
  wire_judge "$out/rows.jsonl" "$out/raw-$c.out" "$c" "$label" "$rc" "$raw" || fail=1
done
wire_rows "$out/rows.jsonl" ${#cases[@]} || fail=1
exit $fail
