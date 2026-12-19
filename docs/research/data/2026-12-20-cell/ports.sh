#!/usr/bin/env bash
set -euo pipefail
# Run in a disposable guest. The sole sysctl change is in the newly created netns.
for width in small default; do
  for mode in "$@"; do
    sudo -n timeout 70s unshare -n bash -ec '
      export ISOLATED_NET=$(readlink /proc/self/ns/net)
      [[ $ISOLATED_NET != $(readlink /proc/1/ns/net) ]]
      ip link set lo up
      if [[ $1 == small ]]; then sysctl -q -w net.ipv4.ip_local_port_range="40000 40031"; fi
      exec setpriv --reuid="$SUDO_UID" --regid="$SUDO_GID" --clear-groups --no-new-privs python3 -IuB ports.py "$2" ${3:+"$3"}
    ' _ "$width" "$mode" "${ORDER:-}"
  done
done
