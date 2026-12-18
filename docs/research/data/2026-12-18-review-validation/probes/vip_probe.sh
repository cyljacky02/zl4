#!/bin/bash
# Realistic form of the wildcard-source check: a client in its own network
# namespace reaches the proxy host over a veth link. The host owns a primary
# address (10.9.0.1) and a secondary "VIP" (10.9.0.100), as keepalived would
# configure it. zl4 listens on the wildcard. Needs root (ip netns).
#   vip_probe.sh <zl4> [listen-address]
set -u
ZL4=$(readlink -f "$1"); LISTEN=${2:-0.0.0.0}
D=$(mktemp -d /tmp/zl4vip-XXXX); cd "$D"
cleanup() { [ -n "${ZPID-}" ] && kill "$ZPID" 2>/dev/null; [ -n "${BPID-}" ] && kill "$BPID" 2>/dev/null; ip netns del zc 2>/dev/null; ip link del vzh 2>/dev/null; }
trap cleanup EXIT
cleanup 2>/dev/null
ip netns add zc
ip link add vzh type veth peer name vzc
ip link set vzc netns zc
ip addr add 10.9.0.1/24 dev vzh
ip addr add 10.9.0.100/24 dev vzh        # secondary address: the VIP
ip link set vzh up
ip netns exec zc ip addr add 10.9.0.2/24 dev vzc
ip netns exec zc ip link set vzc up
ip netns exec zc ip link set lo up
python3 - <<'EOF' &
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("127.0.0.1", 24953))
while True:
    d, a = s.recvfrom(65536); s.sendto(b"pong:" + d, a)
EOF
BPID=$!
printf 'workers 1\naffinity off\nbuffers 64\nbuffer_size 4096\nlisten udp %s:24853 {\n  server 127.0.0.1:24953\n}\nlisten tcp %s:24854 {\n  server 127.0.0.1:24954\n}\n' "$LISTEN" "$LISTEN" > zl4.conf
"$ZL4" -c zl4.conf > zl4.log 2>&1 &
ZPID=$!
sleep 0.7
echo "# kernel=$(uname -r) host addresses on veth: 10.9.0.1 (primary) 10.9.0.100 (VIP); listener=$LISTEN:24853"
for dst in 10.9.0.1 10.9.0.100; do
ip netns exec zc python3 - "$dst" <<'EOF'
import socket, sys
dst = sys.argv[1]
c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); c.settimeout(1.0)
c.sendto(b"ping", (dst, 24853))
try:
    d, src = c.recvfrom(100); seen = "%s:%d" % src
except socket.timeout:
    seen = "nothing"
c2 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); c2.settimeout(1.0); c2.connect((dst, 24853)); c2.send(b"ping")
try:
    conn = "received %r" % c2.recv(100)
except socket.timeout:
    conn = "TIMEOUT"
except OSError as e:
    conn = "error %s" % e
print("client -> %-11s reply source seen: %-18s connected client (dig/QUIC/most apps): %s" % (dst, seen, conn))
EOF
done
