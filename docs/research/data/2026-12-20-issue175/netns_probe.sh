#!/usr/bin/env bash
# Kernel ground truth for the claim's scope, independent of zl4: while a
# process holds the abstract Unix name zl4 uses for udp port 21000 in one
# private network namespace, the name is taken in that namespace and free in
# a fresh one. Non-root python for every socket; root only for unshare.
#   bash netns_probe.sh > netns_probe.json
set -euo pipefail
hold='
import socket, time
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.bind(b"\0zl4/endpoint/udp/21000")
time.sleep(2)
'
try='
import json, os, socket
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
try:
    s.bind(b"\0zl4/endpoint/udp/21000")
    r = "bound"
except OSError as e:
    r = os.strerror(e.errno)
print(json.dumps(dict(netns=os.readlink("/proc/self/ns/net"), result=r)))
'
sudo -n timeout 10s unshare -n bash -ec '
  drop=(setpriv --reuid="$SUDO_UID" --regid="$SUDO_GID" --clear-groups --no-new-privs)
  here=$(readlink /proc/self/ns/net)
  [[ $here != $(readlink /proc/1/ns/net) ]]
  "${drop[@]}" python3 -IuBc "$1" &
  sleep 0.5
  echo "{\"kernel\": \"$(uname -r)\", \"holder_netns\": \"$here\", \"same_netns\": $("${drop[@]}" python3 -IuBc "$2"), \"fresh_netns\": $(unshare -n "${drop[@]}" python3 -IuBc "$2")}"
  wait
' _ "$hold" "$try"
