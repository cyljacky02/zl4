#!/usr/bin/env bash
# Run only inside a disposable Linux guest. OUT preserves failed attempts too.
#
#   udp_accounting.sh ZL4 OUT.jsonl [CASE]
#
# Appends one judged row (wire_verdict.py: one JSON row for CASE, explicit
# checks all ok, driver status 0, else an error or fail row) to OUT.jsonl and
# the driver's raw stdout to OUT.jsonl.raw. Exit 0 only for a pass.
set -euo pipefail
bin=$(realpath "$1")
out=$2
here=$(dirname "$(realpath "$0")")
. "$here/wire_verdict.sh"
# A passing row of this driver (wire_verdict.py): its outcome field if not
# `verdict`, and every other field a row and a check may carry.
wire_shape=(--fields 'after arch before binary boot config driver during exit final kernel netns pid proc_drops
    receipts version')
c=${3:-cohort}
rc=0 raw=$out.now
sudo -n timeout -k 5 50 unshare -n --fork bash -ec '
  export ISOLATED_NET=$(readlink /proc/self/ns/net)
  [[ $ISOLATED_NET != $(readlink /proc/1/ns/net) ]]
  ip link set lo up
  if [[ $3 == delayed ]]; then
    # Delay only replies to this client. Scrapes and backend traffic stay free.
    bash "$1/lo_steer.sh"
    tc qdisc add dev lo root handle 1: prio
    tc qdisc add dev lo parent 1:3 handle 30: tbf rate 128kbit burst 1540 latency 10s
    tc filter add dev lo protocol ip parent 1: prio 1 u32 match ip protocol 17 0xff match ip dport 63003 0xffff flowid 1:3
  fi
  exec setpriv --reuid="$SUDO_UID" --regid="$SUDO_GID" --clear-groups --no-new-privs \
    python3 -IuB "$1/udp_accounting.py" "$2" "$3"
' _ "$here" "$bin" "$c" > "$raw" || rc=$?
wire_judge "$out" "$out.raw" "$c" "" "$rc" "$raw"
