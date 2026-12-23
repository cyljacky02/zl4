#!/usr/bin/env bash
# Process / Wire acceptance for #171 (control_capacity.py). Run on a trusted,
# disposable Linux guest from a scratch copy of test/wire:
#
#   bash control_capacity.sh <zl4 binary> <output directory> [scenario:order:range:mode...]
#
# Each row gets a fresh network namespace (only `lo`) and a watchdog. `small`
# sets a 32-port automatic range inside it; `actual` keeps the namespace's
# default, recorded next to the guest's own in identity.txt. Root is used
# only to make the namespace; the driver and zl4 run as the calling user with
# no capabilities and no_new_privs. The rows hold timing windows, so each
# takes the guest's timing lock exclusively. ZL4_TIMING_LOCK=none when the
# caller already holds it (never take it twice). Exit status: 0 only if
# every row passed.
set -euo pipefail
exe=$(readlink -f "${1:?zl4 binary}")
out=$(mkdir -p "${2:?output directory}" && cd "$2" && pwd)
shift 2
rows=("$@")
if [[ ${#rows[@]} -eq 0 ]]; then
  for range in small actual; do
    for order in AB BA; do
      rows+=("saturate:$order:$range:funded" "saturate:$order:$range:unfunded" "shortfall:$order:$range:funded")
    done
  done
  rows+=(saturate:AB:small:enforced saturate:BA:actual:enforced)
fi
here=$(cd "$(dirname "$0")" && pwd)
. "$here/wire_verdict.sh"
# A passing row of this driver (wire_verdict.py): its outcome field if not
# `verdict`, and every other field a row and a check may carry.
wire_shape=(--outcome ok --checks list --fields 'boot_id control driver kernel marks ports probes sha256 transitions version_line'
  --details 'detail')
lock=${ZL4_TIMING_LOCK:-/tmp/zl4-167-timing.lock}
locked=(flock -x -w 1200 "$lock")
[[ $lock != none ]] || locked=()
{ uname -a; cat /proc/sys/kernel/random/boot_id; echo "guest ip_local_port_range: $(cat /proc/sys/net/ipv4/ip_local_port_range)";
  sha256sum "$exe" "$here/control_capacity.py" "$0" "$here/wire_verdict.py" "$here/wire_verdict.sh"; "$exe" --version 2>&1 | head -1; } > "$out/identity.txt"
status=0
for r in "${rows[@]}"; do
  IFS=: read -r scenario order range mode <<< "$r"
  row="$out/$scenario-$order-$range-$mode.json"
  ports=default
  [[ $range == small ]] && ports="40000 40031"
  rc=0
  "${locked[@]}" sudo -n timeout --kill-after=5 120s unshare -n bash -ec '
      export ISOLATED_NET=$(readlink /proc/self/ns/net)
      [[ $ISOLATED_NET != $(readlink /proc/1/ns/net) ]]
      ip link set lo up
      [[ $2 == default ]] || sysctl -q -w net.ipv4.ip_local_port_range="$2"
      cd "$1"
      exec setpriv --reuid="$SUDO_UID" --regid="$SUDO_GID" --clear-groups --no-new-privs \
        env RUN_DIR="$8" ISOLATED_NET="$ISOLATED_NET" python3 -IuB control_capacity.py "$3" "$4" "$5" "$6" "$7"
    ' _ "$here" "$ports" "$exe" "$scenario" "$order" "$range" "$mode" "$out" > "$row" 2> "${row%.json}.err" || rc=$?
  # The shared judgement (wire_verdict.py) of the row the driver wrote: one
  # row for this scenario, order, range and mode, explicit checks all ok,
  # driver status 0.
  if wire_judge "$out/rows.jsonl" "" "$scenario-$order-$range-$mode" "" "$rc" "$row" scenario="$scenario" order="$order" range="$range" mode="$mode"; then
    echo "PASS $r"
  else
    echo "FAIL $r (exit $rc)"; status=1
  fi
done
exit $status
