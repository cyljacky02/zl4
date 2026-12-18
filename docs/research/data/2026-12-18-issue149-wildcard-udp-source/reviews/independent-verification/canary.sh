#!/bin/bash
# Run only in a *new* mount and network namespace in the throwaway guest.
set -euo pipefail
cd /tmp/d149_HlG8it
test "$(readlink /proc/self/ns/mnt)" != "$(readlink /proc/1/ns/mnt)"
test "$(readlink /proc/self/ns/net)" != "$(readlink /proc/1/ns/net)"
mount --make-rprivate /
mount -t tmpfs -o mode=755,size=8m dummy-z149 /run
mkdir /run/netns
test "$(findmnt --target /run -n -o SOURCE | tail -1)" = dummy-z149
test "$(realpath /var/run/netns)" = /run/netns
ip netns add z149h
ip -n z149h link set lo up
ip -n z149h addr add 192.0.2.149/32 dev lo
exec 9</run/netns/z149h
before=$(stat -Lc %i /proc/self/fd/9)
echo isolated-before=$before
ip -n z149h -br addr show lo
python3 -IB netlab.py >netlab-output.txt
after=$(stat -Lc %i /run/netns/z149h)
echo isolated-after=$after
ip -n z149h -br addr show lo
nsenter --net=/proc/self/fd/9 ip -br addr show lo
test "$before" != "$after"
python3 -IB netlab.py down
echo "sandbox registry after probe teardown: $(ip netns list | wc -l)"
