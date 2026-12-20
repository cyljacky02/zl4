#!/usr/bin/env bash
# Run only inside a disposable Linux guest. OUT preserves failed attempts too.
set -euo pipefail
bin=$(realpath "$1")
here=$(dirname "$(realpath "$0")")
sudo -n timeout -k 5 50 unshare -n --fork bash -ec '
  export ISOLATED_NET=$(readlink /proc/self/ns/net)
  [[ $ISOLATED_NET != $(readlink /proc/1/ns/net) ]]
  ip link set lo up
  if [[ $3 == delayed ]]; then
    # Delay only replies to this client. Scrapes and backend traffic stay free.
    tc qdisc add dev lo root handle 1: prio
    tc qdisc add dev lo parent 1:3 handle 30: tbf rate 128kbit burst 1540 latency 10s
    tc filter add dev lo protocol ip parent 1: prio 1 u32 match ip protocol 17 0xff match ip dport 63003 0xffff flowid 1:3
  fi
  exec setpriv --reuid="$SUDO_UID" --regid="$SUDO_GID" --clear-groups --no-new-privs \
    python3 -IuB "$1/udp_accounting.py" "$2" "$3"
' _ "$here" "$bin" "${3:-cohort}" >> "$2"
