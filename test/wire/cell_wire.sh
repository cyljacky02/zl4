#!/usr/bin/env bash
# Process / Wire acceptance for #181 (service cells and resource receipts):
# every case of cell_wire.py in its own fresh network namespace, the proxy and
# driver as the calling user without capabilities, each under a watchdog.
# Linux guest only; needs passwordless sudo for `unshare -n`, plus strace,
# setpriv and flock.
#
#   bash test/wire/cell_wire.sh <zl4 binary> <new output dir> [label] [case...]
#
# Rows go to <dir>/rows.jsonl, identity to <dir>/identity.txt. Exit 1 if any
# row is not a pass. Every case takes the guest's timing lock exclusively;
# ZL4_TIMING_LOCK=none when the caller already holds it (no nested locks).
# `receipts_ports` narrows the namespace's automatic port range to
# 40000-40031 (namespace-local; the host's range is untouched).
set -euo pipefail
bin=$(realpath "$1")
out=$2
label=${3:-}
shift 3 || shift $#
here=$(cd "$(dirname "$0")" && pwd)
. "$here/wire_verdict.sh"
# A passing row of this driver (wire_verdict.py): its outcome field if not
# `verdict`, and every other field a row and a check may carry.
wire_shape=(--fields 'arch boot_id driver_sha exe kernel kversion netns nproc runner sha started version kind check_rc
    check_errors launch_rc launch_errors errors last_line failure missing:empty wrong:empty answered
    served rejected backend binds inet_binds listen_sockets os_listeners os_limits os_open cells
    cells_check cells_launch cells_metrics cell_report reports expected needles health probes
    acquired check_acquired requested estimated at_most denied range bytes workers')
driver="$here/cell_wire.py"
lock=${ZL4_TIMING_LOCK:-/tmp/zl4-167-timing.lock}
mkdir "$out"
{
  uname -a
  cat /proc/sys/kernel/random/boot_id
  python3 --version
  strace -V | head -1
  sha256sum "$bin" "$driver" "$here/cell_wire.sh" "$here/plan_wire.py" "$here/wire_verdict.py" "$here/wire_verdict.sh"
  "$bin" -V
  cat /proc/sys/net/ipv4/ip_local_port_range
} > "$out/identity.txt"
cases=("$@")
if [ ${#cases[@]} -eq 0 ]; then
  wire_cases "$driver" 30 || exit 2
fi
[ ${#cases[@]} -gt 0 ] || { echo "no cases" >&2; exit 2; }
fail=0 raw=$out/raw.now
for c in "${cases[@]}"; do
  range=""
  [ "$c" != receipts_ports ] || range="40000 40031"
  locked=(flock -x -w 1200 "$lock")
  [ "$lock" != none ] || locked=()
  rc=0
  "${locked[@]}" sudo -n timeout 60s unshare -n bash -ec '
      ISOLATED_NET=$(readlink /proc/self/ns/net); export ISOLATED_NET
      [[ $ISOLATED_NET != $(readlink /proc/1/ns/net) ]]
      ip link set lo up
      range=$1; c=$2; shift 2
      if [[ $c = cells_scopes ]]; then
        # Two local scopes in this namespace only. No routes off the guest.
        ip link add scope2 type dummy
        ip link set scope2 up
        for dev in lo scope2; do ip -6 addr add fe80::abcd/64 dev "$dev" nodad; done
      fi
      if [ -n "$range" ]; then sysctl -q -w net.ipv4.ip_local_port_range="$range"; fi
      exec setpriv --reuid="$SUDO_UID" --regid="$SUDO_GID" --clear-groups --no-new-privs \
        python3 -IuB "$@"
    ' _ "$range" "$c" "$driver" --bin "$bin" --case "$c" --label "$label" > "$raw" 2>> "$out/stderr.log" < /dev/null || rc=$?
  # One judgement for every runner (wire_verdict.py): no row, extra output,
  # invalid JSON, another case, missing or failed checks, or a status that
  # contradicts the row is never a pass.
  wire_judge "$out/rows.jsonl" "$out/raw-$c.out" "$c" "$label" "$rc" "$raw" || fail=1
done
wire_rows "$out/rows.jsonl" ${#cases[@]} || fail=1
exit $fail
