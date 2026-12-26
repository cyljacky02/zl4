#!/bin/bash
# Keep the packets of each TCP socket on one CPU on this network namespace's
# loopback device. For the runners that put a qdisc on lo, called as root in
# the case's own namespace once lo is up:
#
#   bash lo_steer.sh
#
# A device with a qdisc lets one CPU send what another has queued, so the ACK
# that ends a handshake and the data right behind it can be received on two
# CPUs at once. On Linux 6.18.68 the data then sometimes finds no connection
# and is answered with a reset, with no proxy anywhere: 684 of 2.7 million
# connections, none without the qdisc and none with this. A test would blame
# the binary for it (2026-12-24-lo-qdisc-reset, in
# docs/research/2026-12-25-issue167-evidence-archive.md).
#
# Receive packet steering picks the CPU from the sending socket's own hash.
# The setting is this namespace's and ends with it: sysfs shows the devices of
# the namespace it was mounted in, so it is mounted anew, for this script only.
set -euo pipefail
[[ $EUID == 0 ]] || { echo "lo_steer: needs root" >&2; exit 2; }
# Read on their own: a link that cannot be read is no proof of a namespace.
mine=$(readlink /proc/self/ns/net) first=$(readlink /proc/1/ns/net)
[[ $mine != "$first" ]] || { echo "lo_steer: not in a namespace of its own" >&2; exit 2; }
exec unshare -m bash -euc '
  mount -t sysfs none /sys
  f=/sys/class/net/lo/queues/rx-0/rps_cpus
  n=$(nproc --all) mask=
  while [ "$n" -gt 32 ]; do mask=,ffffffff$mask; n=$((n - 32)); done
  mask=$(printf %x $(((1 << n) - 1)))$mask
  echo "$mask" > "$f"
  [[ $(tr -d ,0 < "$f") ]] || { echo "lo_steer: $f did not take $mask" >&2; exit 2; }
'
