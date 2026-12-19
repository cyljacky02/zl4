"""Non-root Linux loopback lab: whole datagrams and NGINX policy changes. No system daemons."""
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import select
import signal
import socket
import subprocess as sp
import tempfile
import time

if not __debug__ or os.getuid()==0 or socket.if_nameindex()!=[(1,'lo')]:
    raise SystemExit('private loopback and non-root required')
addr='127.0.0.1'
ng=Path('pkg/usr/sbin/nginx').resolve(strict=True)
module=Path('pkg/usr/lib/nginx/modules/ngx_stream_module.so').resolve(strict=True)
main=Path('77d1c36/zig-out/bin/zl4').resolve(strict=True)


def udp():
    u=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
    u.bind((addr,0))
    u.settimeout(1)
    return u


def emit(**data):
    print(json.dumps(dict(kernel=os.uname().release,**data)))


@contextmanager
def proxy(kind,size,port):
    binary=ng if kind=='nginx' else main
    with tempfile.TemporaryDirectory() as root:
        base=Path(root)
        log,cfg=base/'log',base/'test.conf'
        def config(dest):
            if binary==ng:
                text=f'''load_module {module};
daemon off;
worker_processes 1;
error_log stderr notice;
pid {base}/pid;
events {{worker_connections 1024;}}
stream {{ server {{
 listen {addr}:26080 udp reuseport;
 proxy_timeout 60s;
 proxy_buffer_size {size};
 proxy_pass {addr}:{dest};
}} }}
'''
            else:
                text=f'''workers 1
affinity off
max_conns 256
buffers 256
buffer_size {size}
listen udp {addr}:26080 {{
 idle_timeout 60s
 server {addr}:{dest}
}}
'''
            cfg.write_text(text)
        config(port)
        args=[binary,'-c',cfg] if binary==main else [ng,'-p',str(base)+'/', '-c',cfg,'-e','stderr']
        with log.open('w') as out:
            p=sp.Popen(args,stdout=out,stderr=out)
        def wait(n):
            deadline=time.monotonic()+3
            marker='start worker process ' if binary==ng else '1/1 workers running'
            while log.read_text().count(marker)<n:
                assert p.poll() is None and time.monotonic()<deadline, log.read_text()[:800]
                time.sleep(.003)
            time.sleep(.05)
        def change(dest):
            config(dest)
            p.send_signal(signal.SIGHUP)
            wait(2)
            time.sleep(.3)
        try:
            wait(1)
            yield change
        finally:
            p.terminate()
            try:
                assert p.wait(4)==0,log.read_text()[-700:]
            except sp.TimeoutExpired:
                p.kill();p.wait();raise


vip=(addr,26080)
for kind,size in [('nginx',4096),('main',4096),('nginx',65536),('main',65536)]:
    with udp() as b,proxy(kind,size,b.getsockname()[1]):
        clients=[udp() for _ in range(7)]
        for i,n in enumerate((1,4095,4096,4097,8192,65507,0)):
            c=clients[i]
            tag=f'init{i}'.encode()
            c.sendto(tag,vip)
            msg,peer=b.recvfrom(65535)
            assert msg==tag
            reply=bytes((j+i)%251 for j in range(n))
            assert b.sendto(reply,peer)==n
            got=None
            if select.select([c],[],[],.25)[0]:
                payload,who=c.recvfrom(65535)
                assert who==vip and payload==reply[:len(payload)]
                got=len(payload)
            emit(case='reply',kind=kind,size=size,n=n,got=got)
        for c in clients:
            c.close()

for mode in ('steady','same','change','change'):
    with udp() as a,udp() as b,proxy('nginx',65536,a.getsockname()[1]) as reload:
        clients=[udp() for _ in range(32)]
        def batch(name):
            routes=[]
            for i,c in enumerate(clients):
                tag=f'{name}:{i}'.encode()
                c.sendto(tag,vip)
                ready=select.select([a,b],[],[],1)[0]
                if not ready:
                    routes.append(None);continue
                assert len(ready)==1
                server=ready[0]
                data,peer=server.recvfrom(1024)
                assert data==tag
                server.sendto(tag,peer)
                assert c.recvfrom(1024)==(tag,vip)
                routes.append([int(server is b),peer[1]])
            return routes
        before=batch('before')
        assert all(x and x[0]==0 for x in before) and batch('control')==before
        if mode=='steady':
            time.sleep(.35)
        else:
            reload((b if mode=='change' else a).getsockname()[1])
        after=batch('after')
        fresh=[]
        for j in range(8):
            with udp() as c:
                tag=f'new:{j}'.encode();c.sendto(tag,vip)
                server=select.select([a,b],[],[],1)[0][0]
                data,peer=server.recvfrom(128);assert data==tag
                server.sendto(tag,peer);assert c.recvfrom(128)==(tag,vip)
                fresh.append(int(server is b))
        emit(case='routes',kind='nginx',mode=mode,before=before,after=after,fresh=fresh)
        for c in clients:
            c.close()
