#!/usr/bin/env bash
# Run only inside a disposable Linux guest. OUT preserves failed attempts too.
#
#   udp_accounting.sh ZL4 OUT.jsonl [CASE]          FAULT=name plants a fault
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
wire_shape=(--fields 'after arch before binary boot came config driver during exit final kernel netns pid proc_drops
    receipts refused_enters version')
c=${3:-cohort}
rc=0 raw=$out.now
sudo -n timeout -k 5 50 unshare -n --fork bash -ec '
  export ISOLATED_NET=$(readlink /proc/self/ns/net)
  [[ $ISOLATED_NET != $(readlink /proc/1/ns/net) ]]
  ip link set lo up
  exec setpriv --reuid="$SUDO_UID" --regid="$SUDO_GID" --clear-groups --no-new-privs \
    python3 -IuB "$1/udp_accounting.py" "${@:2}"
' _ "$here" "$bin" "$c" ${FAULT:+"$FAULT"} > "$raw" || rc=$?
wire_judge "$out" "$out.raw" "$c" "" "$rc" "$raw"
