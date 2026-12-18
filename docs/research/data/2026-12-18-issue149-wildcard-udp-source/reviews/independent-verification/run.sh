#!/bin/bash
set -euo pipefail
cd /tmp/d149_HlG8it
[[ $(readlink /proc/self/ns/net) != $(readlink /proc/1/ns/net) ]]
export SANDBOX_NETNS="$(readlink /proc/self/ns/net)"
ip link set lo up
ip addr add 10.9.0.1/24 dev lo
ip addr add 10.9.0.100/24 dev lo
ip addr add 2001:db8:149::1/128 dev lo nodad
ip addr add 2001:db8:149::2/128 dev lo nodad
ip route add local 198.51.100.0/24 dev lo
ip -6 route add local 2001:db8:249::/64 dev lo
ip -br addr show dev lo
exec setpriv --reuid="$SUDO_UID" --regid="$SUDO_GID" --clear-groups --no-new-privs python3 -IuB "$@"
