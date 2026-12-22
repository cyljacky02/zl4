#!/usr/bin/env bash
# Process / Wire: capacity a UDP binding replacement holds for itself
# (recovery_capacity.py; #173).
#
#   recovery_capacity.sh ZL4 OUT.jsonl [CASE ...]
#
# Without a CASE, the product's one: it refuses `min_moves`. The others
# (recovery_capacity.py --list-adapter, and the counterexamples unfunded-*,
# which must fail) need #172's labelled movement test adapter.
#
# Trusted, disposable Linux guest; non-root user with passwordless sudo. Each
# case gets a fresh network namespace (only lo) under a watchdog. The only
# sysctl written is that namespace's own automatic port range, for a `small`
# case. The driver and the proxy run without root, supplementary groups or new
# privileges. Appends one judged row per case (wire_verdict.py) to OUT.jsonl
# and the driver's raw stdout to OUT.jsonl.raw; exits nonzero unless every row
# is a pass. Takes no lock: a caller that needs one (timing lab) wraps this
# script.
set -euo pipefail
zl4=$(realpath "$1")
out=$2
shift 2
cases=(product)
[[ $# -eq 0 ]] || cases=("$@")
here=$(dirname "$(realpath "$0")")
. "$here/wire_verdict.sh"
# A passing row of this driver (wire_verdict.py): its outcome field if not
# `verdict`, and every other field a row and a check may carry.
wire_shape=(--fields 'config identity issue log_events phases'
  --details 'after at before delta dropped exit flow gone got had held most ms new port ports queued refused replies
    said seen sent want why wrong:empty')
status=0
for case in "${cases[@]}"; do
  rc=0 raw=$out.now ports=
  [[ $case == *actual* ]] || ports='40000 40031'
  sudo -n timeout --kill-after=10s 90s unshare --net --fork bash -ec '
    ns=$(readlink /proc/self/ns/net)
    [[ $ns != $(readlink /proc/1/ns/net) ]]
    ip link set lo up
    [[ -z $4 ]] || sysctl -q -w net.ipv4.ip_local_port_range="$4"
    export ISOLATED_NET=$ns
    exec setpriv --reuid="$SUDO_UID" --regid="$SUDO_GID" --clear-groups --no-new-privs \
      python3 -IuB "$3/recovery_capacity.py" "$1" --case "$2"
  ' _ "$zl4" "$case" "$here" "$ports" > "$raw" || rc=$?
  echo "case $case exit=$rc" >&2
  wire_judge "$out" "$out.raw" "$case" "" "$rc" "$raw" || status=1
done
exit $status
