"""Mechanism-only opaque UDP return-path comparison. Not a production proxy or benchmark.
Fresh private loopback netns, 64 automatic ports, explicitly bound clients and peers outside range.
"""
import errno
import json
import os
from pathlib import Path
import random
import select
import socket
import sys

if not __debug__ or os.getuid()==0 or socket.if_nameindex()!=[(1,'lo')] or os.readlink('/proc/self/ns/net') != os.environ['ISOLATED_NET']:
    raise SystemExit('need a private namespace')
assert Path('/proc/sys/net/ipv4/ip_local_port_range').read_text().split()==['40000','40063']
kind,shape=sys.argv[1:]
assert kind in ('connected','pool') and shape in ('one','four','skew')
local='127.0.0.1'


def udp(port=None):
    s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
    if port is not None:
        s.bind((local,port))
    s.settimeout(.5)
    return s


servers=[udp(24200+i) for i in range(4)]
clients=[udp(20000+i) for i in range(192)]
front=udp(24199)
upstream=[]
leases={}
expected={}
counts=[0]*4
for i,c in enumerate(clients):
    target={'one':0,'four':i%4,'skew':int(i%10==9)}[shape]
    dest=servers[target].getsockname()
    # Harness supplies the chosen backend. No use of response content for routing.
    c.sendto(b'opaque',front.getsockname())
    payload,key=front.recvfrom(128)
    assert key==c.getsockname()
    pos=len(upstream) if kind=='connected' else counts[target]
    if pos==len(upstream):
        s=udp()
        s.setblocking(False)
        try:
            if kind=='connected':
                s.connect(dest)
            else:
                s.bind((local,0))
        except OSError as e:
            assert e.errno==(errno.EAGAIN if kind=='connected' else errno.EADDRINUSE)
            s.close()
            continue
        upstream.append(s)
    s=upstream[pos]
    assert (s,dest) not in leases
    leases[s,dest]=key
    counts[target]+=1
    if kind=='connected':
        s.send(payload)
    else:
        s.sendto(payload,dest)
    request,return_path=servers[target].recvfrom(128)
    assert request==b'opaque' and return_path==s.getsockname()
    expected[i]=(target,return_path)
assert len({s.getsockname() for s in upstream})==len(upstream)
# Every reply is delayed until all associations are live. Vary ordering and
# lengths, including empty datagrams. Client-side oracle alone uses tags.
order=list(expected)
for trial in range(2):
    random.Random(119+trial).shuffle(order)
    pending={}
    for i in order:
        target,return_path=expected[i]
        msg=b'' if (i+trial)%31==0 else bytes([i,trial])*257
        servers[target].sendto(msg,return_path)
        pending[clients[i]]=msg
    for _ in order:
        s=select.select(upstream,[],[],.5)[0][0]
        data,source=s.recvfrom(65535)
        front.sendto(data,leases[s,source])
    for c,msg in pending.items():
        assert c.recvfrom(65535)==(msg,front.getsockname())
    assert not select.select(clients+upstream,[],[],.02)[0]
print(json.dumps(dict(kernel=os.uname().release,kind=kind,shape=shape,ports=len(upstream),clients=len(clients),
                      counts=counts,exact_replies=2*len(expected))))
