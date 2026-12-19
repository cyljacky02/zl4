"""Equal arena bytes, delayed UDP vs independent TCP and UDP on Linux loopback.
Run as sudo timeout 20s unshare -n python3 -IuB isolation.py BUILD COUNT IDLE_MS.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import select
import socket
import subprocess as sp
import sys
import tempfile
import time

if not __debug__ or os.readlink('/proc/1/ns/net') == os.readlink('/proc/self/ns/net') or socket.if_nameindex() != [(1, 'lo')]:
    raise SystemExit('need an isolated netns and assertions')
uid,gid = int(os.environ['SUDO_UID']), int(os.environ['SUDO_GID'])
build = sys.argv[1]
nginx = build=='nginx'
exe = Path('pkg/usr/sbin/nginx' if nginx else build+'/zig-out/bin/zl4').resolve(strict=True)
count, idle = map(int, sys.argv[2:4])
assert uid and build in ('77d1c36','groups','budget','total','compact','packed','nginx') and count in (33,51,67,99,131,275,323) and idle in (500,5000)
deep = count>255
two = '--two' in sys.argv[4:]
size = 1600 if '--large' in sys.argv[4:] else 1200
assert set(sys.argv[4:]) <= {'--two','--large','--stock-send','--tune'}
tune = '--tune' in sys.argv[4:]
stock_send = '--stock-send' in sys.argv[4:]
assert not (tune and stock_send)
assert build!='total' or two
local = '127.0.0.1'


def cmd(line):
    return sp.check_output(line.split(),text=True)


def udp(ip):
    s = socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
    s.bind((ip,0))
    s.settimeout(1)
    return s


def stats():
    with socket.create_connection((local,28801),1) as c:
        c.sendall(b'GET /metrics HTTP/1.0\r\n\r\n')
        fields = dict(re.findall(rb'^zl4_(\w+) (\d+)$',c.makefile('rb').read(), re.M))
    keys = ('bufs_held','udp_sessions_active','udp_packets_down','udp_packets_up',
        'udp_dropped','buf_exhausted','bundle_desync','io_errors','sq_full','cq_overflow')
    if build in ('compact','packed'):
        keys += ('spill_held',)
    return {k:int(fields[k.encode()]) for k in keys}


parent = os.open('/proc/self/ns/net',os.O_RDONLY)
os.unshare(os.CLONE_NEWNET)
child = os.open('/proc/self/ns/net',os.O_RDONLY)
os.setns(parent)
cmd('ip link set lo up')
cmd('ip link add slow type veth peer name peer')
cmd(f'ip link set peer netns /proc/{os.getpid()}/fd/{child}')
cmd('ip addr add 10.84.0.1/24 dev slow')
cmd('ip link set slow up')
os.setns(child)
cmd('ip addr add 10.84.0.2/24 dev peer')
cmd('ip link set peer up')
clients = [udp('10.84.0.2') for _ in range(12 if deep else 4)]
os.setns(parent)
u, q, probe = (udp(local) for _ in range(3))
t = socket.create_server((local,0))
t.settimeout(1)
config = f'''workers 1
affinity off
max_conns 64
buffers 64
buffer_size 4096
sq_entries 256
tick 20ms
stats 127.0.0.1:28801
listen udp 10.84.0.1:28004 {{
 sndbuf 1
 idle_timeout {idle}ms
 server {local}:{u.getsockname()[1]}
}}
listen udp {local}:28006 {{
 idle_timeout 5s
 server {local}:{q.getsockname()[1]}
}}
listen tcp {local}:28005 {{
 idle_timeout 5s
 server {local}:{t.getsockname()[1]}
}}
'''
if two:
    config=config.replace('listen udp 127.0.0.1:28006',f'''listen udp 10.84.0.1:28007 {{
 sndbuf 1
 idle_timeout {idle}ms
 server {local}:{u.getsockname()[1]}
}}
listen udp 127.0.0.1:28006''')
with tempfile.TemporaryDirectory() as td:
    cfg,log=Path(td)/'cfg',Path(td)/'log'
    args = [exe,'-c',cfg]
    if nginx:
        assert two
        module=Path('pkg/usr/lib/nginx/modules/ngx_stream_module.so').resolve(strict=True)
        config=f'''load_module {module};
daemon off;
master_process off;
worker_processes 1;
error_log stderr notice;
pid {td}/pid;
events {{worker_connections 1024;}}
stream {{
 proxy_buffer_size 4096;
 proxy_timeout {idle}ms;
 server {{listen 10.84.0.1:28004 udp reuseport sndbuf=1; proxy_pass {local}:{u.getsockname()[1]};}}
 server {{listen 10.84.0.1:28007 udp reuseport sndbuf=1; proxy_pass {local}:{u.getsockname()[1]};}}
 server {{listen {local}:28006 udp reuseport; proxy_pass {local}:{q.getsockname()[1]};}}
 server {{listen {local}:28005; proxy_pass {local}:{t.getsockname()[1]};}}
}}
'''
        args += ['-e','stderr','-p',td+'/']
    if tune:
        config=config.replace('sndbuf=1;', 'sndbuf=262144;').replace('sndbuf 1\n','sndbuf 262144\n')
    if stock_send:
        config=config.replace(' sndbuf=1;', ';').replace(' sndbuf 1\n','\n')
    cfg.write_text(config)
    os.chown(td,uid,gid);os.chown(cfg,uid,gid)
    with log.open('w') as stream:
        p=sp.Popen(args,stdout=stream,stderr=stream,user=uid,group=gid,extra_groups=[])
    try:
        deadline=time.monotonic()+3
        marker='using the "epoll" event method' if nginx else '1/1 workers running'
        while marker not in log.read_text():
            assert time.monotonic()<deadline and p.poll() is None,log.read_text()
            time.sleep(.005)
        if nginx:
            time.sleep(.03)
        peers=[]
        def ingress(i):
            return ('10.84.0.1',28007 if two and i%2 else 28004)
        for i,c in enumerate(clients):
            c.sendto(bytes([i]),ingress(i))
            msg,src=u.recvfrom(128)
            assert msg==bytes([i]);peers.append(src)
        assert len(set(peers))==len(clients)
        u.sendto(b'warm',peers[0]);assert clients[0].recv(128)==b'warm'
        cmd(f'tc qdisc add dev slow root tbf rate {1024 if deep else 256}kbit burst {1540 if size==1200 else 3000} latency 15s')
        start=time.monotonic()
        # Same explicit bursts, no adapting to proxy occupancy.
        for j in range(count):
            if j==count-3:
                time.sleep(.012)
            data=j.to_bytes(2,'big')*(size//2) if deep else bytes([j])*size
            u.sendto(data,peers[j%len(peers)])
        time.sleep(.015)
        pre=None if nginx else stats()
        if not nginx and not stock_send and not tune:
            assert pre['bufs_held']+pre.get('spill_held',0)>=(12 if size>1536 else 26) and pre['udp_sessions_active']==4, pre
        tcp=socket.create_connection((local,28005),2)
        backend=t.accept()[0]
        now=time.monotonic()
        tcp.sendall(b'T');probe.sendto(b'U',(local,28006))
        watch=[backend,q]+clients
        times={};seen=set()
        end=start+count*(.011 if deep else (.04 if size==1200 else .055))+.6
        first_ms=None
        timeline=[]
        last_ms=None
        while time.monotonic()<end:
            for s in select.select(watch,[],[],.02)[0]:
                if s in clients:
                    frame,src=s.recvfrom(2048)
                    i=int.from_bytes(frame[:2],'big') if deep else frame[0]
                    want=i.to_bytes(2,'big')*(size//2) if deep else bytes([i])*size
                    assert src==ingress(i%len(peers)) and frame==want and i<count and i not in seen and s==clients[i%len(peers)]
                    last_ms=round((time.monotonic()-start)*1000,3)
                    if first_ms is None: first_ms=last_ms
                    timeline.append(last_ms)
                    seen.add(i)
                elif s is backend:
                    assert s.recv(1)==b'T'; s.sendall(b't')
                    watch.remove(s);watch.append(tcp)
                elif s is q:
                    data,src=s.recvfrom(128);assert data==b'U';s.sendto(b'u',src)
                    watch.remove(s);watch.append(probe)
                elif s is tcp:
                    assert s.recv(1)==b't';times['tcp']=round((time.monotonic()-now)*1000,3);watch.remove(s)
                else:
                    assert s is probe and s.recvfrom(128)==(b'u',(local,28006))
                    times['udp']=round((time.monotonic()-now)*1000,3);watch.remove(s)
        final=None if nginx else stats()
        drops=next(x['drops'] for x in json.loads(cmd('tc -s -j qdisc show dev slow')) if x['kind']=='tbf')
        assert len(times)==2 and not drops, (times,drops,final)
        if not nginx:
            assert final['bufs_held']==final.get('spill_held',0)==0
            assert not any(final[k] for k in ('bundle_desync','io_errors','sq_full','cq_overflow'))
            assert final['udp_packets_down']==len(seen)+2, (final,len(seen))
        tcp.close();backend.close()
    finally:
        p.terminate()
        try:
            assert p.wait(3)==0
        except sp.TimeoutExpired:
            p.kill();p.wait();raise
print(json.dumps(dict(kernel=os.uname().release,build=build,sha=hashlib.sha256(exe.read_bytes()).hexdigest(),
                      count=count,idle=idle,two=two,size=size,stock_send=stock_send,tune=tune,pre=pre,final=final,rtt_ms=times,qdisc_drops=drops,first_ms=first_ms,last_ms=last_ms,seen=sorted(seen),by_ms={ms:sum(t<=ms for t in timeline) for ms in (100,500,1000,2000,3000)})))
