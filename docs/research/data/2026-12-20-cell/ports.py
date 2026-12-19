"""Local-only Linux UDP capacity and recovery. New isolated loopback netns, nonroot, no system changes."""
import hashlib
import json
import os
from pathlib import Path
import re
import resource
import select
import socket
import subprocess as sp
import sys
import tempfile
import time

if not __debug__ or os.getuid() == 0 or socket.if_nameindex() != [(1, 'lo')] or os.readlink('/proc/self/ns/net') != os.environ['ISOLATED_NET']:
    raise SystemExit('use a private namespace, non-root, assertions enabled')
lo, hi = map(int, Path('/proc/sys/net/ipv4/ip_local_port_range').read_text().split())
width = hi-lo+1
assert (lo,hi) in [(32768,60999),(40000,40031)]
resource.setrlimit(resource.RLIMIT_NOFILE, (65536,resource.getrlimit(resource.RLIMIT_NOFILE)[1]))
addr = '127.0.0.1'
reverse = sys.argv[2:] == ['--fresh-first']
assert reverse or len(sys.argv)==2
mode = sys.argv[1]
assert mode in ('plain','77d1c36','91636a3','checked')


def udp(port=None):
    s = socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
    if port is not None:
        s.bind((addr,port))
    return s


backends = [udp(62510+i) for i in range(2)]
vip = (addr,62500)
# An unrelated consumer occupies exactly one ephemeral UDP port.
other = udp(lo)
result = dict(kernel=os.uname().release, width=width, mode=mode)
if mode == 'plain':
    pool = [udp() for _ in range(width-1)]
    for i,s in enumerate(pool):
        s.connect(backends[i%2].getsockname())
    new = udp()
    new.setblocking(False)
    result['connect_errno'] = new.connect_ex(backends[1].getsockname())
    result['before'] = new.getsockname()
    other.close()
    result['retry_errno'] = new.connect_ex(backends[1].getsockname())
    result['after'] = new.getsockname()
    assert len({s.getsockname() for s in pool+[new]}) == width
    print(json.dumps(result))
    sys.exit(0)

exe = Path(mode+'/zig-out/bin/zl4').resolve(strict=True)
result['sha'] = hashlib.sha256(exe.read_bytes()).hexdigest()


def stats():
    with socket.create_connection((addr,62501),2) as c:
        c.sendall(b'GET /metrics HTTP/1.0\r\n\r\n')
        fields = dict(re.findall(rb'^zl4_(\w+) (\d+)$', c.makefile('rb').read(),re.M))
    return {k:int(fields[k.encode()]) for k in ('udp_sessions_active','udp_sessions_opened','udp_packets_up','udp_dropped','conns_rejected','connect_failed','io_errors','sq_full','cq_overflow')}


poll = select.poll()
for s in backends:
    poll.register(s, select.POLLIN)
clients = [udp(3000+i) for i in range(width+1)]


def exchange(index, tag, timeout=500):
    c = clients[index]
    c.sendto(tag,vip)
    ready = poll.poll(timeout)
    if not ready:
        return None
    assert len(ready) == 1
    s = next(s for s in backends if s.fileno() == ready[0][0])
    msg, peer = s.recvfrom(128)
    assert msg == tag and lo <= peer[1] <= hi
    s.sendto(tag,peer)
    c.settimeout(1)
    assert c.recvfrom(128) == (tag,vip)
    return [backends.index(s), peer[1]]


with tempfile.TemporaryDirectory() as td:
    cfg, log = Path(td)/'cfg', Path(td)/'log'
    cfg.write_text('''workers 1
affinity off
stats 127.0.0.1:62501
buffers 512
buffer_size 4096
listen udp 127.0.0.1:62500 {
 idle_timeout 0
 balance round_robin
 server 127.0.0.1:62510
 server 127.0.0.1:62511
}
''')
    with log.open('w') as out:
        p = sp.Popen([exe,'-c',cfg],stdout=out,stderr=out)
    try:
        end = time.monotonic()+4
        while '1/1 workers running' not in log.read_text():
            assert time.monotonic()<end and p.poll() is None, log.read_text()[:600]
            time.sleep(.005)
        first = [exchange(i,f'normal:{i}'.encode()) for i in range(width-1)]
        assert all(first) and len({x[1] for x in first}) == width-1
        assert {x[0] for x in first} == {0,1}
        result['backend_counts'] = [sum(x[0]==i for x in first) for i in range(2)]
        result['warm'] = stats()
        events = []
        phases=[('released_retry',width-1),('fresh',width)]
        if reverse:
            phases.reverse()
        for phase,index in [('full',width-1), *phases, ('old',0)]:
            if len(events)==1:
                other.close()
            route = exchange(index,phase.encode(),240)
            time.sleep(.03)
            rows=[r.split() for r in Path('/proc/net/udp').read_text().splitlines()[1:]]
            matching=[r[2] for r in rows if int(r[1].split(':')[1],16)==lo]
            events.append(dict(phase=phase,route=route,counters=stats(),freed_port_peers=matching))
        assert events[-1]['route'] == first[0]
        result['events'] = events
    finally:
        p.terminate()
        try:
            result['exit'] = p.wait(6)
        except sp.TimeoutExpired:
            p.kill()
            p.wait()
            raise
print(json.dumps(result))
