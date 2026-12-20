#!/usr/bin/env bash
# Run only inside a disposable Linux guest. OUT preserves failed attempts too.
set -euo pipefail
bin=$(realpath "$1")
here=$(dirname "$(realpath "$0")")
sudo -n timeout -k 5 50 unshare -n --fork bash -ec '
  export ISOLATED_NET=$(readlink /proc/self/ns/net)
  [[ $ISOLATED_NET != $(readlink /proc/1/ns/net) ]]
  ip link set lo up
  exec setpriv --reuid="$SUDO_UID" --regid="$SUDO_GID" --clear-groups --no-new-privs \
    python3 -IuB "$1/udp_accounting.py" "$2" "$3"
' _ "$here" "$bin" "${3:-cohort}" >> "$2"
