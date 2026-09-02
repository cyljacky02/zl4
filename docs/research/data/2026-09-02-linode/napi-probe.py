# P7 probe (issue #39): does SO_INCOMING_NAPI_ID return non-zero on this
# virtio-net device? Connects out over the VPC, reads bytes so at least one
# data packet has been received on the socket, then reads the option.
# Usage: python3 napi-probe.py <host> <port>   (any live TCP listener that
# sends something, e.g. the load host's sshd on 22)
import socket, sys

SO_INCOMING_NAPI_ID = 56  # include/uapi/asm-generic/socket.h
host, port = sys.argv[1], int(sys.argv[2])
s = socket.create_connection((host, port), timeout=5)
s.settimeout(5)
try:
    banner = s.recv(64)
except socket.timeout:
    banner = b""
napi = s.getsockopt(socket.SOL_SOCKET, SO_INCOMING_NAPI_ID)
print(f"kernel={open('/proc/sys/kernel/osrelease').read().strip()} "
      f"received={len(banner)}B napi_id={napi} "
      f"({'non-zero: NAPI-backed' if napi else 'ZERO: no napi id on this path'})")
