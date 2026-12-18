# Can a UDP socket's send buffer fill on loopback, so that io_uring would
# poll-retry a send? Non-blocking sendto of 2000 x 1200 bytes with the
# smallest send buffer, to a receiver that never reads.
import socket, errno
r = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); r.bind(("127.0.0.2", 0))
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 1)
s.setblocking(False)
eagain = sent = 0
for i in range(2000):
    try:
        s.sendto(b"x" * 1200, r.getsockname()); sent += 1
    except BlockingIOError:
        eagain += 1
print(f"loopback-pressure: SO_SNDBUF={s.getsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF)} sent={sent} EAGAIN={eagain}")
