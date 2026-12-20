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
# the namespace changes. In virtme-ng, lane.sh supplies the non-root uid/gid
# to guest root. In a lab guest invoke unprivileged with passwordless sudo.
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
privilege=(sudo -n)
uid=$(id -u) gid=$(id -g)
if [[ $uid == 0 ]]; then
  privilege=()
  uid=${6:?guest setup requires an unprivileged uid}
  gid=${7:?guest setup requires an unprivileged gid}
fi
[[ $uid =~ ^[1-9][0-9]*$ && $gid =~ ^[1-9][0-9]*$ ]]
[[ $lane =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]
mkdir -p "$lane_dir"
# A failed retry must not leave a usable seal over an earlier success.
rm -f "$lane_dir/SHA256SUMS"
if ! rows=$(awk -F'\t' '$1 == "case" { print $2 "\t" $3 }' "$manifest"); then
  echo "wire-lane: the manifest could not be read: $manifest" >&2
  exit 1
fi
status=0
while IFS=$'\t' read -r suite case; do
  [[ $suite =~ ^[a-z0-9-]+$ && $case =~ ^[a-z0-9-]+$ ]] || exit 1
  n=1
  while [ -e "$lane_dir/$suite.$case.$n.log" ]; do n=$((n + 1)); done
  record="$lane_dir/$suite.$case.$n.log"
  if ! "${privilege[@]}" timeout -k 5 90 unshare -n bash -ec '
      uid=$1 gid=$2; shift 2
      init=$(readlink /proc/1/ns/net)
      [[ $(readlink /proc/self/ns/net) != "$init" ]]
      ip link set lo up
      sysctl -q -w net.ipv4.ip_local_port_range="40000 40031"
      export INIT_NETNS=$init
      exec setpriv --reuid="$uid" --regid="$gid" --clear-groups --no-new-privs \
        --inh-caps=-all python3 -IuB "$@"' _ "$uid" "$gid" \
      "$here/wire_case.py" "$candidate" "$suite" "$case" "$n" "$revision" "$record"; then
    echo "::error::wire-lane: $suite/$case attempt $n did not complete" >&2
    status=1
  fi
done <<< "$rows"
# Seal: every retained attempt, written whole or not at all.
if [ "$status" != 0 ]; then exit "$status"; fi
if ! (cd "$lane_dir" && sha256sum -- *.log > SHA256SUMS.tmp && mv -T SHA256SUMS.tmp SHA256SUMS); then
  echo "::error::wire-lane: the lane could not be sealed: $lane_dir/SHA256SUMS" >&2
  status=1
fi
exit "$status"
