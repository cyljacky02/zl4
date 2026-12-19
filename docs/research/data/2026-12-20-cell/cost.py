"""Bounded copying cost sanity check, not saturation throughput. Non-root Linux loopback."""
import hashlib
import json
import os
from pathlib import Path
import resource
import socket
import statistics
import subprocess as sp
import sys
import tempfile
import time

if not __debug__ or os.getuid()==0 or socket.if_nameindex()!=[(1,'lo')]:
    raise SystemExit('nonroot loopback sandbox required')
build=sys.argv[1]
assert build in ('nginx','77d1c36','packed')
size=int(sys.argv[2]); assert size in (64,1200)
ng=build=='nginx'
exe=Path('pkg/usr/sbin/nginx' if ng else build+'/zig-out/bin/zl4').resolve(strict=True)
module=Path('pkg/usr/lib/nginx/modules/ngx_stream_module.so').resolve(strict=True)
os.sched_setaffinity(0,{2})
addr='127.0.0.1'
vip=(addr,26010)


def udp():
    s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
    s.bind((addr,0));s.settimeout(1)
    return s


b=udp(); clients=[udp() for _ in range(12)]
origin=b.getsockname()[1]
with tempfile.TemporaryDirectory() as td:
    cfg,log=Path(td)/'cfg',Path(td)/'log'
    if ng:
        text=f'''load_module {module};
daemon off;
master_process off;
worker_processes 1;
error_log stderr notice;
pid {td}/pid;
events {{ worker_connections 1024; }}
stream {{
 proxy_buffer_size 4096;
 proxy_timeout 60s;
 server {{listen {addr}:26010 udp reuseport; proxy_pass {addr}:{origin};}}
 server {{listen {addr}:26011 udp reuseport; proxy_pass {addr}:{origin};}}
 server {{listen {addr}:26012; proxy_pass {addr}:{origin};}}
}}
'''
        args=[exe,'-c',cfg,'-e','stderr','-p',td+'/']
    else:
        text='workers 1\naffinity off\nmax_conns 64\nbuffers 64\nbuffer_size 4096\nsq_entries 256\ntick 20ms\n'
        for port,proto in ((26010,'udp'),(26011,'udp'),(26012,'tcp')):
            text+=f'listen {proto} {addr}:{port} {{\n idle_timeout 60s\n server {addr}:{origin}\n}}\n'
        args=[exe,'-c',cfg]
    cfg.write_text(text)
    with log.open('w') as out:
        p=sp.Popen(args,stdout=out,stderr=out,preexec_fn=lambda:os.sched_setaffinity(0,{1}))
    try:
        end=time.monotonic()+3
        marker='using the "epoll" event method' if ng else '1/1 workers running'
        while marker not in log.read_text():
            assert time.monotonic()<end and p.poll() is None,log.read_text()
            time.sleep(.005)
        time.sleep(.02)
        assert os.sched_getaffinity(p.pid)=={1}
        routes={}; spans=[]
        for j in range(4100):
            if j==100:
                start=time.monotonic_ns()
            tags=[j.to_bytes(4,'big')+bytes([i])*(size-4) for i in range(len(clients))]
            begin=time.monotonic_ns()
            for i,c in enumerate(clients):
                c.sendto(tags[i],vip)
            ids=set()
            for _ in clients:
                payload,peer=b.recvfrom(4096)
                i=payload[4]
                assert i not in ids and payload==tags[i] and peer==routes.setdefault(i,peer)
                ids.add(i);b.sendto(payload,peer)
            for i,c in enumerate(clients):
                assert c.recvfrom(4096)==(tags[i],vip)
            if j>=100:
                spans.append(time.monotonic_ns()-begin)
        assert len(set(routes.values()))==len(clients)
        elapsed=time.monotonic_ns()-start
    finally:
        p.terminate()
        try:
            assert p.wait(3)==0,log.read_text()[-512:]
        except sp.TimeoutExpired:
            p.kill();p.wait();raise
r=resource.getrusage(resource.RUSAGE_CHILDREN)
print(json.dumps(dict(kernel=os.uname().release,build=build,sha=hashlib.sha256(exe.read_bytes()).hexdigest(),size=size,
                      total=4100*len(clients),measured=len(spans)*len(clients),user=r.ru_utime,system=r.ru_stime,maxrss_kib=r.ru_maxrss,
                      warm_wall_s=elapsed/1e9,round_median_us=statistics.median(spans)/1000,round_p99_us=sorted(spans)[3959]/1000)))
