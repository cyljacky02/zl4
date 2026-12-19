"""Test health freshness at scarce UDP autobind capacity. One isolated nonroot Linux netns per row."""
import hashlib
import json
import os
from pathlib import Path
import resource
import select
import socket
import subprocess as sp
import sys
import tempfile
import time

if not __debug__ or os.getuid()==0 or socket.if_nameindex()!=[(1,'lo')] or os.readlink('/proc/self/ns/net')!=os.environ['ISOLATED_NET']:
    raise SystemExit('nonroot isolated loopback required')
lo,hi=map(int,Path('/proc/sys/net/ipv4/ip_local_port_range').read_text().split())
width=hi-lo+1
assert (lo,hi) in [(40000,40035),(32768,60999)]
order=sys.argv[1]
phase=sys.argv[2]
free=int(sys.argv[3]) if len(sys.argv)>3 else 1
assert free in (1,2,3) and phase in ('probe','gap')
assert order in ('AB','BA')
addr='127.0.0.1'
exe=Path('./zig-out/bin/zl4').resolve(strict=True)
resource.setrlimit(resource.RLIMIT_NOFILE,(65536,resource.getrlimit(resource.RLIMIT_NOFILE)[1]))


def udp(port):
    s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
    s.bind((addr,port))
    return s


servers={k:udp(62001+i) for i,k in enumerate('AB')}
clients=[udp(24000+i) for i in range(31)]
# Reserve a fixed set with an unrelated holder, leaving 31 + free for zl4.
# All clients and servers bind outside the automatic range.
other=[udp(i) for i in range(lo+31+free,hi+1)]
config='''workers 1
affinity off
max_conns 128
buffers 256
buffer_size 4096
sq_entries 256
stats 127.0.0.1:62004
listen udp 127.0.0.1:62000 {
 balance round_robin
 idle_timeout 0
 health on
 health_send f00d
 health_interval 250ms
 health_timeout 90ms
 health_fall 2
 health_rise 2
'''+''.join(f' server {addr}:{servers[k].getsockname()[1]}\n' for k in order)+'}\n'
probe=bytes.fromhex('f00d')
silent=False
requests={}
checks={'A':0,'B':0}


def step():
    for s in select.select(list(servers.values()),[],[],.002)[0]:
        name=next(k for k,v in servers.items() if v is s)
        data,peer=s.recvfrom(128)
        if data==probe:
            checks[name]+=1
        else:
            assert data not in requests
            requests[data]=(name,peer[1])
        if not (silent and name=='B'):
            s.sendto(data,peer)


def wait(until,bound=3):
    deadline=time.monotonic()+bound
    while not until():
        if time.monotonic()>deadline:
            raise TimeoutError((checks,len(requests),log.read_text()[-700:]))
        step()


def window(seconds):
    start=time.monotonic();before=checks.copy()
    while time.monotonic()-start<seconds:
        step()
    return dict(elapsed_ms=round((time.monotonic()-start)*1000),
                probes={k:checks[k]-before[k] for k in checks},downs=log.read_text().count(' is DOWN'),
                ups=log.read_text().count(' is UP'))


def exchange(i,tag,required=True):
    client=clients[i]
    client.sendto(tag,(addr,62000))
    if not required:
        deadline=time.monotonic()+.24
        while tag not in requests and time.monotonic()<deadline:
            step()
        if tag not in requests:
            return None
    else:
        wait(lambda:tag in requests)
    if not (silent and requests[tag][0]=='B'):
        client.settimeout(1)
        assert client.recvfrom(128)==(tag,(addr,62000))
    return requests[tag]


def stats():
    with socket.create_connection((addr,62004),1) as c:
        c.sendall(b'GET /metrics HTTP/1.0\r\n\r\n')
        fields={k:int(v) for k,v in (s.split() for s in c.makefile('rb').read().decode().splitlines() if s.startswith('zl4_') and '{' not in s and len(s.split())==2 and s.split()[1].isdigit())}
    return {k:fields['zl4_'+k] for k in ('udp_sessions_active','udp_sessions_moved','udp_packets_up','udp_dropped','conns_rejected','io_errors','sq_full','cq_overflow')}


with tempfile.TemporaryDirectory() as td:
    cfg,log=Path(td)/'cfg',Path(td)/'log';cfg.write_text(config)
    with log.open('w') as out:
        p=sp.Popen([exe,'-c',cfg],stdout=out,stderr=out)
    try:
        wait(lambda:min(checks.values())>=2 and '1/1 workers running' in log.read_text())
        warm=checks.copy()
        # Both peers have replied. Let the poll group close before filling.
        time.sleep(.025)
        routes=[exchange(i,f'init{i}'.encode()) for i in range(31)]
        assert len({r[1] for r in routes})==31
        target=next(i for i,r in enumerate(routes) if r[0]=='B')
        before=stats();assert before['udp_sessions_active']==31
        healthy=window(.85)
        assert healthy['downs']==0
        silent=True
        outage=window(1.6)
        # Synchronize to the next B probe, or A if B had no opportunity.
        monitored='B' if outage['probes']['B'] else 'A'
        n=checks[monitored]
        wait(lambda:checks[monitored]>n)
        at=time.monotonic()
        if phase=='gap':
            window(.135)
        issued_ms=round((time.monotonic()-at)*1000,3)
        during=exchange(target,b'first_after_silence',False)
        interim=stats()
        # Free up to four more ports WITHOUT restoring B or changing routes.
        for s in other[-4:]:
            s.close()
        relief=window(1.3)
        after=exchange(target,b'after_relief',False)
        final=stats()
        silent=False
        recovery=window(1.2)
        transitions=[s[s.index('backend '):] for s in log.read_text().splitlines() if 'backend ' in s and (' is DOWN' in s or ' is UP' in s)]
    finally:
        p.terminate()
        try:
            assert p.wait(4)==0
        except sp.TimeoutExpired:
            p.kill();p.wait();raise
print(json.dumps(dict(kernel=os.uname().release,sha=hashlib.sha256(exe.read_bytes()).hexdigest(),width=width,order=order,
                      free=free,phase=phase,monitored=monitored,issued_ms=issued_ms,warm=warm,healthy=healthy,outage=outage,relief=relief,recovery=recovery,before=before,interim=interim,
                      final=final,original=routes[target],during=during,after=after,transitions=transitions)))
