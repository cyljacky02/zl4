#!/bin/sh
# Topology for opus-uring-probe.c: host 10.9.0.1 + 10.9.0.100 (and fd00:9::1,
# fd00:9::100) on vzh; client 10.9.0.2 in netns zc. A slow tbf qdisc on vzh's
# egress holds sent datagrams, so the wildcard socket's small send buffer
# fills and later sends are retried by io_uring's poll.
set -eu
ip netns add zc
ip link add vzh type veth peer name vzc
ip link set vzc netns zc
ip addr add 10.9.0.1/24 dev vzh; ip addr add 10.9.0.100/24 dev vzh
ip -6 addr add fd00:9::1/64 dev vzh nodad; ip -6 addr add fd00:9::100/64 dev vzh nodad
ip link set vzh up
ip netns exec zc sh -c 'ip addr add 10.9.0.2/24 dev vzc; ip -6 addr add fd00:9::2/64 dev vzc nodad; ip link set vzc up; ip link set lo up'
sleep 1
tc qdisc add dev vzh root tbf rate 96kbit burst 1600 limit 200000
echo "# kernel $(uname -r)"
/c/opus-uring-probe "${1:-all}"
tc -s qdisc show dev vzh | head -3
