#!/usr/bin/env bash
# Process / Wire acceptance for #188 (udp_local_refusals.py).
#
#   udp_local_refusals.sh ZL4 OUT.jsonl
#
# Run in a trusted, disposable Linux guest as a non-root user with
# passwordless sudo. The case gets a fresh network namespace under a
# watchdog; no sysctl is written. The driver and the proxy run without root
# or supplementary groups; the driver lowers only its own child's descriptor
# limit. Appends one judged row (wire_verdict.py: exactly one JSON row,
# explicit checks all ok, driver status 0) to OUT.jsonl and the driver's raw
# stdout to OUT.jsonl.raw; exits nonzero unless the row is a pass.
set -euo pipefail
zl4=$(realpath "$1")
out=$2
here=$(dirname "$(realpath "$0")")
. "$here/wire_verdict.sh"
rc=0
raw=$(sudo -n timeout --kill-after=10s 120s unshare --net --fork bash -ec '
  ns=$(readlink /proc/self/ns/net)
  [[ $ns != $(readlink /proc/1/ns/net) ]]
  ip link set lo up
  export ISOLATED_NET=$ns
  exec setpriv --reuid="$SUDO_UID" --regid="$SUDO_GID" --clear-groups --no-new-privs \
    python3 -IuB "$3/udp_local_refusals.py" "$2"
' _ unused "$zl4" "$here") || rc=$?
echo "case udp_local_refusals exit=$rc" >&2
wire_judge "$out" "$out.raw" udp_local_refusals "" "$rc" "$raw"
