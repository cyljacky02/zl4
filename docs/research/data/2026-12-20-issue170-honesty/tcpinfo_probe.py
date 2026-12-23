"""Diagnostic: how TCP_INFO tcpi_last_ack_recv relates to CLOCK_MONOTONIC_COARSE
for a loopback client whose handshake time is bracketed by the coarse clock.
Prints one line per trial and a summary. Read-only; loopback only."""
import os, socket, struct, sys, time, select, json

C = getattr(time, 'CLOCK_MONOTONIC_COARSE', 6)  # Linux value
def ms(): return int(time.clock_gettime(C) * 1000)
def fine(): return time.monotonic() * 1000

def info(fd):
    b = fd.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 232)
    state = b[0]
    last_data_recv, last_ack_recv = struct.unpack_from('II', b, 52)
    segs_out, segs_in = struct.unpack_from('II', b, 136)
    return state, last_data_recv, last_ack_recv, segs_in, segs_out

l = socket.socket(); l.bind(('127.0.0.1', 0)); l.listen(64)
addr = l.getsockname()
rows = []
greet = len(sys.argv) > 1 and sys.argv[1] == 'greet'
for i in range(int(os.environ.get('N', 60))):
    s = socket.socket(); s.setblocking(False)
    c0 = ms(); f0 = fine()
    s.connect_ex(addr)
    select.select([], [s], [], 1)
    c1 = ms(); f1 = fine()
    a = None
    if greet:
        a, _ = l.accept()
        time.sleep(0.08)
        a.send(b'hi')
        select.select([s], [], [], 1)
    time.sleep((i * 37 % 150) / 1000)
    n0 = ms()
    st, ldr, lar, sin, sout = info(s)
    n1 = ms()
    lo, hi = n0 - lar, n1 - lar
    rows.append(dict(i=i, c0=c0, c1=c1, fine_ms=round(f1 - f0, 3), n0=n0, n1=n1, state=st, last_ack=lar, last_data=ldr,
                     segs_in=sin, segs_out=sout, k_lo_minus_c1=lo - c1, k_hi_minus_c0=hi - c0))
    s.close()
    if a: a.close()
    while True:
        try:
            r, _, _ = select.select([l], [], [], 0)
            if not r: break
            l.accept()[0].close()
        except BlockingIOError:
            break
for r in rows: print(json.dumps(r))
d1 = [r['k_lo_minus_c1'] for r in rows]; d0 = [r['k_hi_minus_c0'] for r in rows]
print('SUMMARY', json.dumps(dict(n=len(rows), greet=greet, kernel=os.uname().release,
      max_lo_minus_c1=max(d1), min_lo_minus_c1=min(d1), min_hi_minus_c0=min(d0), max_hi_minus_c0=max(d0),
      segs_in=sorted(set(r['segs_in'] for r in rows)), states=sorted(set(r['state'] for r in rows)))))
