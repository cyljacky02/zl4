#!/usr/bin/env bash
# Process / Wire acceptance for #170 (health_turns.py). Run on a trusted,
# disposable Linux guest from a scratch copy of test/wire:
#
#   bash run-health-turns.sh <zl4 binary> <output directory> [scenario:servers:listeners...]
#
# Each row gets a fresh network namespace (only `lo`, a 32-port automatic
# range set inside it) and a watchdog. Root is used only to make the
# namespace; the driver and zl4 run as the calling user with no capabilities
# and no_new_privs. The rows hold timing windows, so each takes the guest's
# timing lock exclusively. ZL4_TIMING_LOCK=none when the caller already holds
# it (never take it twice). Exit status: 0 only if every row passed.
#
# FAULT=<name> runs the rows with one of the driver's controlled faults: a
# negative control that must not pass. The identity and each row say so.
set -euo pipefail
exe=$(readlink -f "${1:?zl4 binary}")
out=$(mkdir -p "${2:?output directory}" && cd "$2" && pwd)
shift 2
rows=("$@")
[[ ${#rows[@]} -gt 0 ]] || rows=(many:fwd:BQ many:rev:QB scarce:fwd:BQ scarce:rev:BQ stop:fwd:BQ stop:fwd:QB stop:rev:B late:fwd:BQ cutoff:fwd:BQ paused:fwd:BQ greeting:fwd:BQ)
here=$(cd "$(dirname "$0")" && pwd)
. "$here/wire_verdict.sh"
# A passing row of this driver (wire_verdict.py): its outcome field if not
# `verdict`, and every other field a row and a check may carry.
wire_shape=(--outcome ok --checks list --fields 'boot_id fault health_log kernel sha256 version_line'
  --details 'detail')
lock=${ZL4_TIMING_LOCK:-/tmp/zl4-167-timing.lock}
locked=(flock -x -w 1200 "$lock")
[[ $lock != none ]] || locked=()
{ uname -a; cat /proc/sys/kernel/random/boot_id; sha256sum "$exe" "$here/health_turns.py" "$here/health_judge.py" "$here/no_check_slot.py" "$0" "$here/wire_verdict.py" "$here/wire_verdict.sh"; "$exe" --version 2>&1 | head -1; } > "$out/identity.txt"
fault=${FAULT:-}
[[ -z $fault ]] || echo "ROLE: controlled fault $fault (negative control); must not pass" | tee -a "$out/identity.txt" >&2
status=0
for r in "${rows[@]}"; do
  IFS=: read -r name servers listeners <<< "$r"
  row="$out/$name-$servers-$listeners.json"
  rc=0
  "${locked[@]}" sudo -n timeout --kill-after=5 90s unshare -n bash -ec '
      export ISOLATED_NET=$(readlink /proc/self/ns/net)
      [[ $ISOLATED_NET != $(readlink /proc/1/ns/net) ]]
      ip link set lo up
      sysctl -q -w net.ipv4.ip_local_port_range="40000 40031"
      cd "$1"
      exec setpriv --reuid="$SUDO_UID" --regid="$SUDO_GID" --clear-groups --no-new-privs \
        env RUN_DIR="$6" FAULT="$7" ISOLATED_NET="$ISOLATED_NET" python3 -IuB health_turns.py "$2" "$3" "$4" "$5"
    ' _ "$here" "$name" "$exe" "$servers" "$listeners" "$out" "$fault" > "$row" 2> "${row%.json}.err" || rc=$?
  # The shared judgement (wire_verdict.py) of the row the driver wrote: one
  # row for this scenario, explicit checks all ok, driver status 0.
  if wire_judge "$out/rows.jsonl" "" "$name-$servers-$listeners" "" "$rc" "$row" scenario="$name" servers="$servers" listeners="$listeners"; then
    echo "PASS $r"
  else
    echo "FAIL $r (exit $rc)"; status=1
  fi
done
exit $status
