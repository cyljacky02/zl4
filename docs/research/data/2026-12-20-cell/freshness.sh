#!/usr/bin/env bash
set -euo pipefail
# Run in a prepared build tree with its own zig-out/bin/zl4.
free=${1:-1}
for width in small default; do
  for pair in AB:probe BA:probe BA:gap AB:gap; do
    sudo -n timeout 20s unshare -n bash -ec '
      export ISOLATED_NET=$(readlink /proc/self/ns/net)
      [[ $ISOLATED_NET != $(readlink /proc/1/ns/net) ]]
      ip link set lo up
      if [[ $1 == small ]]; then sysctl -q -w net.ipv4.ip_local_port_range="40000 40035"; fi
      exec setpriv --reuid="$SUDO_UID" --regid="$SUDO_GID" --clear-groups --no-new-privs python3 -IuB freshness.py "$2" "$3" "$4"
    ' _ "$width" "${pair%:*}" "${pair#*:}" "$free"
  done
done
