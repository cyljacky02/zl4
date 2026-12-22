"""Independent open-loop protected probes for #184 matched cost. PROBER v3.

v3 differs from the ab9672d prober only in send timing: each sender sleeps
until 3 ms before its due time and then spins to it, and the interpreter's
thread switch interval is 0.5 ms, so a late wake-up or another prober thread
holding the interpreter does not push a send past its schedule. Probe
contents, schedule, matching and output are unchanged.

    python3 -IuB udp_matched_cost_probe.py UDP_HOST:PORT TCP_HOST:PORT START_MONO COUNT OUT.json

A separate process (own cgroup leaf, own GIL) from the busy load. Each probe
i is sent at START_MONO + i * 50 ms (CLOCK_MONOTONIC) whatever earlier
probes did: UDP sizes cycle 0, 1, 1200, 1472; TCP alternates 1 and 1000
bytes on one connection opened before START_MONO, offset by 25 ms. Separate
receiver threads timestamp arrivals. A probe not answered 2 s after the
last send is missing. Identity: UDP probes of 5+ bytes carry their index;
1-byte probes are matched to the earliest unanswered probe with the same
byte; empty probes to the earliest unanswered empty probe (unidentified,
conservative delay). TCP is matched by stream offset with exact bytes.
"""
import json
import socket
import sys
import threading
import time

udp_t, tcp_t, start, count, out = sys.argv[1:6]
start, count = float(start), int(count)
sys.setswitchinterval(.0005)
SPIN = .003


def wait_until(due):
    lead = due - SPIN - time.monotonic()
    if lead > 0:
        time.sleep(lead)
    while time.monotonic() < due:
        pass
EVERY = .050
Q_SIZES = [0, 1, 1200, 1472]


def addr(s):
    h, p = s.rsplit(':', 1)
    return h, int(p)


udp_addr, tcp_addr = addr(udp_t), addr(tcp_t)
us = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
us.bind(('127.0.0.1', 0))
us.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 20)
ts = socket.create_connection(tcp_addr, 2)
ts.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)


def umsg(i):
    size = Q_SIZES[i % 4]
    if size == 0:
        return b''
    if size == 1:
        return bytes([i % 251])
    return (b'Q' + i.to_bytes(4, 'big') + bytes([i % 251]) * size)[:size]


def tmsg(i):
    n = 1 if i % 2 == 0 else 1000
    return bytes([(i + j) % 251 for j in range(n)])


usent, tsent = [None] * count, [None] * count
urecv, trecv = [None] * count, [None] * count
ustray, tstray = [], []
done = threading.Event()


def usend():
    for i in range(count):
        due = start + i * EVERY
        m = umsg(i)
        wait_until(due)
        us.sendto(m, udp_addr)
        usent[i] = time.monotonic()


def tsend():
    for i in range(count):
        due = start + EVERY / 2 + i * EVERY
        m = tmsg(i)
        wait_until(due)
        tsent[i] = time.monotonic()
        ts.sendall(m)


def urecv_loop():
    us.settimeout(.1)
    while not done.is_set():
        try:
            m, src = us.recvfrom(65536)
        except socket.timeout:
            continue
        t = time.monotonic()
        if src != udp_addr:
            ustray.append(dict(src=list(src), len=len(m)))
            continue
        hit = None
        if len(m) >= 5 and m[:1] == b'Q':
            i = int.from_bytes(m[1:5], 'big')
            if i < count and urecv[i] is None and usent[i] is not None and m == umsg(i):
                hit = i
        elif len(m) in (0, 1):
            for i in range(count):
                if urecv[i] is None and usent[i] is not None and len(umsg(i)) == len(m) and umsg(i) == m:
                    hit = i
                    break
        if hit is None:
            ustray.append(dict(len=len(m)))
        else:
            urecv[hit] = t


def trecv_loop():
    ends, total = [], 0
    for i in range(count):
        total += len(tmsg(i))
        ends.append(total)
    expect = b''.join(tmsg(i) for i in range(count))
    got = bytearray()
    ts.settimeout(.1)
    nxt = 0
    while not done.is_set() and nxt < count:
        try:
            b = ts.recv(65536)
        except socket.timeout:
            continue
        if not b:
            break
        t = time.monotonic()
        got += b
        if bytes(got) != expect[:len(got)]:
            tstray.append(dict(at=len(got)))
            break
        while nxt < count and len(got) >= ends[nxt]:
            trecv[nxt] = t
            nxt += 1


threads = [threading.Thread(target=f, daemon=True) for f in (usend, tsend, urecv_loop, trecv_loop)]
for t in threads:
    t.start()
threads[0].join()
threads[1].join()
time.sleep(2.0)
done.set()
for t in threads[2:]:
    t.join(1)
ts.shutdown(socket.SHUT_WR)
ts.settimeout(1)
try:
    eof = ts.recv(1) == b''
except OSError:
    eof = False
ts.close()


def rows(kind, sent, recv, sched_off, size):
    return [dict(kind=kind, i=i, size=size(i), sched=start + sched_off + i * EVERY, sent=sent[i],
                 rtt=None if recv[i] is None or sent[i] is None else recv[i] - sent[i],
                 unidentified=(kind == 'udp' and size(i) == 0)) for i in range(count)]


res = dict(start=start, count=count, tcp_eof=eof, udp_stray=ustray[:20], udp_stray_n=len(ustray),
           tcp_stray=tstray, probes=rows('udp', usent, urecv, 0, lambda i: len(umsg(i))) +
           rows('tcp', tsent, trecv, EVERY / 2, lambda i: len(tmsg(i))))
with open(out, 'w') as f:
    json.dump(res, f)
