#!/usr/bin/env bash
# Process / Wire acceptance for #169. Run on a trusted, disposable Linux guest
# from a scratch copy of test/wire (not a read-only mount):
#
#   bash run-health-evidence.sh <zl4 binary> <output directory> [scenario...]
#
# Each row gets a fresh network namespace (only `lo`, a 32-port automatic
# range set inside it) and a watchdog. Root is used only to make the namespace;
# the driver and zl4 run as the calling user with no capabilities and
# no_new_privs. These rows hold timing and pressure windows, so they take the
# guest's exclusive timing lock. Exit status: 0 only if every row passed.
#
# FAULT=<name> runs the rows with one of the driver's controlled faults: a
# negative control that must not pass. The identity and each row say so.
set -euo pipefail
exe=$(readlink -f "${1:?zl4 binary}")
out=$(mkdir -p "${2:?output directory}" && cd "$2" && pwd)
shift 2
scenarios=("$@")
[[ ${#scenarios[@]} -gt 0 ]] || scenarios=(evidence:ABC evidence:CBA descriptors:AB sendres:AB denied:AB)
here=$(cd "$(dirname "$0")" && pwd)
. "$here/wire_verdict.sh"
# A passing row of this driver (wire_verdict.py): its outcome field if not
# `verdict`, and every other field a row and a check may carry.
wire_shape=(--outcome ok --checks list --fields 'boot_id fault kernel probes sha256 transitions version_line'
  --details 'detail')
lock=${ZL4_TIMING_LOCK:-/tmp/zl4-167-timing.lock}
{ uname -a; cat /proc/sys/kernel/random/boot_id; sha256sum "$exe" "$here/health_evidence.py" "$here/health_judge.py" "$here/no_check_slot.py" "$0" "$here/wire_verdict.py" "$here/wire_verdict.sh"; "$exe" --version 2>&1 | head -1; } > "$out/identity.txt"
# A caller already holding the guest lock can disable the nested acquisition.
locked=(flock -x -w 1200 "$lock")
[[ $lock != none ]] || locked=()
fault=${FAULT:-}
[[ -z $fault ]] || echo "ROLE: controlled fault $fault (negative control); must not pass" | tee -a "$out/identity.txt" >&2
status=0
for s in "${scenarios[@]}"; do
  name=${s%%:*} order=${s#*:}
  row="$out/$name-$order.json"
  rc=0
  "${locked[@]}" sudo -n timeout --kill-after=5 90s unshare -n bash -ec '
      export ISOLATED_NET=$(readlink /proc/self/ns/net)
      [[ $ISOLATED_NET != $(readlink /proc/1/ns/net) ]]
      ip link set lo up
      sysctl -q -w net.ipv4.ip_local_port_range="40000 40031"
      cd "$1"
      exec setpriv --reuid="$SUDO_UID" --regid="$SUDO_GID" --clear-groups --no-new-privs \
        env RUN_DIR="$5" FAULT="$6" ISOLATED_NET="$ISOLATED_NET" python3 -IuB health_evidence.py "$2" "$3" "$4"
    ' _ "$here" "$name" "$exe" "$order" "$out" "$fault" > "$row" 2> "$out/$name-$order.err" || rc=$?
  # The shared judgement (wire_verdict.py) of the row the driver wrote: one
  # row for this scenario and order, explicit checks all ok, driver status 0.
  if wire_judge "$out/rows.jsonl" "" "$name-$order" "" "$rc" "$row" scenario="$name" order="$order"; then
    echo "PASS $name $order"
  else
    echo "FAIL $name $order (exit $rc)"; status=1
  fi
done
exit $status
