#!/usr/bin/env bash
# One kernel lane's Process / Wire evidence for a candidate binary (#192):
#
#   bash .github/wire-lane.sh <manifest> <candidate> <revision> <lane> <evidence-dir>
#
# Runs every case the manifest names once, as the next attempt of that case,
# each in a fresh network namespace with a watchdog: root makes the namespace
# and brings up loopback, and its automatic port range (namespace-local) is
# narrowed to 40000-40031; .github/wire_case.py then runs, with the proxy,
# as the invoking user with no capabilities and no_new_privs. Nothing outside
# the namespace changes. Needs passwordless sudo, unshare, setpriv, python3.
#
# Each attempt is retained in <evidence-dir>/<lane>/<suite>.<case>.<n>.log;
# earlier attempts stay. SHA256SUMS over all of them is written last, so a
# producer that stops early leaves a lane the gate rejects. The exit status
# is nonzero when a case could not run or the lane could not be sealed. It
# decides nothing: .github/release-gate.py reads the records.
set -euo pipefail
export LC_ALL=C
usage='usage: wire-lane.sh <manifest> <candidate> <revision> <lane> <evidence-dir>'
manifest=${1:?$usage} candidate=$(readlink -f "${2:?$usage}") revision=${3:?$usage}
lane=${4:?$usage} lane_dir=${5:?$usage}/${4}
here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$lane_dir"
if ! rows=$(awk -F'\t' '$1 == "case" { print $2 "\t" $3 }' "$manifest"); then
  echo "wire-lane: the manifest could not be read: $manifest" >&2
  exit 1
fi
status=0
while IFS=$'\t' read -r suite case; do
  n=1
  while [ -e "$lane_dir/$suite.$case.$n.log" ]; do n=$((n + 1)); done
  record="$lane_dir/$suite.$case.$n.log"
  if ! sudo -n timeout -k 5 90 unshare -n bash -ec '
      init=$(readlink /proc/1/ns/net)
      [[ $(readlink /proc/self/ns/net) != "$init" ]]
      ip link set lo up
      sysctl -q -w net.ipv4.ip_local_port_range="40000 40031"
      export INIT_NETNS=$init
      exec setpriv --reuid="$SUDO_UID" --regid="$SUDO_GID" --clear-groups --no-new-privs \
        --inh-caps=-all python3 -IuB "$@"' _ \
      "$here/wire_case.py" "$candidate" "$suite" "$case" "$n" "$revision" "$record"; then
    echo "wire-lane: $suite/$case attempt $n did not complete" >&2
    status=1
  fi
done <<< "$rows"
# Seal: every retained attempt, written whole or not at all.
if ! (cd "$lane_dir" && sha256sum -- *.log > SHA256SUMS.tmp && mv SHA256SUMS.tmp SHA256SUMS); then
  echo "wire-lane: the lane could not be sealed: $lane_dir/SHA256SUMS" >&2
  status=1
fi
exit "$status"
