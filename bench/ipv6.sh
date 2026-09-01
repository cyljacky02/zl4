#!/usr/bin/env bash
# ipv6.sh — the IPv6 end-to-end test (research handoff B3).
#
# The socket path was listed as unproven: parsing, formatting and PROXY v2
# IPv6 encoding are unit-tested, but a unit test validates against zl4's own
# encoder. This drives the whole path over real ::1 sockets — v6 accept, v6
# peerAddr, v6 upstream connect — into a receiver that independently decodes
# the PROXY v2 header and checks the family byte, the address block length,
# both addresses and the destination port, then echoes. The client verifies
# the echo. This is a test, not an experiment: any mismatch fails.
set -u
cd "$(dirname "$0")"

ZL4=../zig-out/bin/zl4
LOGS=${LOGS:-/tmp/zl4-ipv6}
mkdir -p "$LOGS"

SRV= ZLP=
cleanup() {
    [ -n "$ZLP" ] && kill "$ZLP" 2>/dev/null
    [ -n "$SRV" ] && kill "$SRV" 2>/dev/null
    wait 2>/dev/null
}
trap cleanup EXIT
fail() { echo "IPV6-FAIL: $*"; exit 1; }

# The receiver: decode PROXY v2 independently of zl4's encoder, then echo.
# Note the loopback limit: src == dst == ::1, so a swapped address pair
# would pass — the port fields, the 36-byte length and the family byte are
# what actually pin the layout here.
python3 - > "$LOGS/receiver.log" 2>&1 <<'EOF' &
import socket, struct, sys

SIG = b"\r\n\r\n\x00\r\nQUIT\n"
srv = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("::1", 9504))
srv.listen(8)
print("ready", flush=True)

def recv_exact(c, n):
    buf = b""
    while len(buf) < n:
        part = c.recv(n - len(buf))
        if not part:
            raise SystemExit("receiver: short read in PROXY header")
        buf += part
    return buf

for i in range(3):
    c, _ = srv.accept()
    hdr = recv_exact(c, 16)
    if hdr[:12] != SIG:
        raise SystemExit("receiver: bad v2 signature: %r" % hdr[:12])
    if hdr[12] != 0x21:
        raise SystemExit("receiver: version/command 0x%02x, want 0x21" % hdr[12])
    if hdr[13] != 0x21:
        raise SystemExit("receiver: family/proto 0x%02x, want 0x21 (TCP over IPv6)" % hdr[13])
    alen = struct.unpack(">H", hdr[14:16])[0]
    if alen != 36:
        raise SystemExit("receiver: address block %d bytes, want 36" % alen)
    blk = recv_exact(c, alen)
    src, dst = blk[0:16], blk[16:32]
    sport, dport = struct.unpack(">HH", blk[32:36])
    loop = b"\x00" * 15 + b"\x01"
    if src != loop:
        raise SystemExit("receiver: src %r is not ::1" % src.hex())
    if dst != loop:
        raise SystemExit("receiver: dst %r is not ::1" % dst.hex())
    if dport != 8404:
        raise SystemExit("receiver: dst port %d, want 8404" % dport)
    if not (0 < sport < 65536):
        raise SystemExit("receiver: src port %d out of range" % sport)
    print("proxy v2 ok: conn %d src port %d" % (i, sport), flush=True)
    # Echo until the client closes.
    while True:
        data = c.recv(65536)
        if not data:
            break
        c.sendall(data)
    c.close()
print("done", flush=True)
EOF
SRV=$!
for i in $(seq 1 25); do
    grep -q "^ready" "$LOGS/receiver.log" && break
    kill -0 $SRV 2>/dev/null || { cat "$LOGS/receiver.log"; fail "receiver exited at startup"; }
    sleep 0.2
done
grep -q "^ready" "$LOGS/receiver.log" || fail "receiver never became ready"

$ZL4 -c conf/zl4-v6.conf > "$LOGS/zl4.log" 2>&1 &
ZLP=$!
for i in $(seq 1 50); do
    curl -sf http://127.0.0.1:9705/metrics > /dev/null && break
    kill -0 $ZLP 2>/dev/null || { cat "$LOGS/zl4.log"; fail "zl4 exited at startup"; }
    sleep 0.2
done
# Addr.str prints the uncompressed groups, so match on the bracket + port.
grep -qE 'listen tcp \[[0-9a-fA-F:]+\]:8404' "$LOGS/zl4.log" || { cat "$LOGS/zl4.log"; fail "zl4 did not report the v6 listener"; }

# Three round trips over real v6 sockets, echo verified byte-for-byte.
# /dev/tcp is a bash-only feature and takes the bare address (getaddrinfo
# resolves "::1"); the bracketed form would not work. `timeout` bounds the
# read so a relay stall fails the test instead of idling out the CI job.
for i in 1 2 3; do
    msg="ipv6 end to end $i $(date +%s%N)"
    reply=$(timeout 10 bash -c 'exec 3<>"/dev/tcp/::1/8404" && printf "%s\n" "$1" >&3 && head -1 <&3' _ "$msg")
    [ "$reply" = "$msg" ] || fail "echo mismatch on conn $i: sent '$msg' got '$reply'"
done

sleep 1
grep -c "proxy v2 ok" "$LOGS/receiver.log" | grep -q '^3$' || { cat "$LOGS/receiver.log"; fail "receiver validated $(grep -c 'proxy v2 ok' "$LOGS/receiver.log") of 3 PROXY v2 headers"; }
ERRS=$(curl -sf http://127.0.0.1:9705/metrics | awk '$1=="zl4_io_errors" {print $2}')
[ "${ERRS:-1}" -eq 0 ] || fail "zl4_io_errors=$ERRS after the v6 round trips"

echo "IPV6-OK: 3 connections relayed ::1 to ::1, echoes byte-exact, PROXY v2 IPv6 headers independently validated"
