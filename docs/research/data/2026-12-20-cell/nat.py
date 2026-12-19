"""Throwaway Linux netns only. Loopback and two private veths; no uplink/default route.
Test one IPv4 UDP service reconfiguration, not general routing or performance.
"""
import json
import os
import select
import socket
import subprocess as sp
import time

if not __debug__ or os.readlink('/proc/self/ns/net') == os.readlink('/proc/1/ns/net') or socket.if_nameindex()!=[(1,'lo')]:
    raise SystemExit('fresh isolated network namespace required')


def cmd(line):
    return sp.check_output(line.split(),text=True).strip()


def net():
    return os.open('/proc/self/ns/net',os.O_RDONLY)


def udp(ip,port=0):
    s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
    s.bind((ip,port))
    s.settimeout(.3)
    return s


router=net()
for i in (1,2):
    os.unshare(os.CLONE_NEWNET)
    remote=net()
    os.setns(router)
    cmd(f'ip link add r{i} type veth peer name e{i}')
    cmd(f'ip link set e{i} netns /proc/{os.getpid()}/fd/{remote}')
    cmd(f'ip addr add 10.88.{i}.1/24 dev r{i}')
    cmd(f'ip link set r{i} up')
    os.setns(remote)
    cmd(f'ip addr add 10.88.{i}.2/24 dev e{i}')
    cmd(f'ip link set e{i} up')
    if i==1:
        clients=[udp('10.88.1.2') for _ in range(192)]
    else:
        servers=[udp('10.88.2.2',port) for port in (26081,26082)]
    os.setns(router)
assert cmd('ip route show default')==''
cmd('sysctl -q -w net.ipv4.ip_forward=1')
vip=('10.88.1.1',26080)


def plan(port,invalid=False):
    # One atomic transaction; no change to any existing system namespace.
    text=f'''add table ip lab
flush table ip lab
add chain ip lab ingress {{ type nat hook prerouting priority dstnat; }}
add chain ip lab egress {{ type nat hook postrouting priority srcnat; }}
add rule ip lab ingress iifname "r1" ip daddr 10.88.1.1 udp dport 26080 dnat to 10.88.2.2:{port}
add rule ip lab egress oifname "r2" ip daddr 10.88.2.2 udp dport {{ 26081, 26082 }} snat to 10.88.2.1
'''
    if invalid:
        text += 'add rule ip lab nonexistent counter\n'
    proc=sp.run(['nft','-f','-'],input=text,text=True,capture_output=True)
    if invalid:
        assert proc.returncode != 0 and 'nonexistent' in proc.stderr,proc.stderr
    else:
        assert proc.returncode==0,proc.stderr


def exchange(i,tag):
    c=clients[i]
    c.sendto(tag,vip)
    ready=select.select(servers,[],[],.3)[0]
    assert len(ready)==1, (i,tag[:10],ready)
    s=ready[0]
    msg,src=s.recvfrom(65535)
    assert msg==tag and src[0]=='10.88.2.1'
    s.sendto(msg,src)
    assert c.recvfrom(65535)==(tag,vip)
    return (servers.index(s),src[1])


plan(26081)
initial=[exchange(i,f'init{i}'.encode()) for i in range(128)]
assert len(set(initial))==128 and all(x[0]==0 for x in initial)
plan(26082,True)
failed=[exchange(i,b'failed') for i in range(128,144)]
plan(26082)
existing=[exchange(i,f'old{i}'.encode()) for i in range(128)]
fresh=[exchange(i,b'fresh') for i in range(144,176)]
sizes=[0,1,4096,4097,8192,65507]
for n in sizes:
    assert exchange(145,bytes(j%251 for j in range(n)))==fresh[1]
plan(26081)
rollback=[exchange(i,b'rollback') for i in range(144,176)]
latest=[exchange(i,b'latest') for i in range(176,192)]
# Stop the former endpoint, update the rule to the surviving endpoint again.
servers.pop().close()
plan(26081)
for i in range(144,176):
    clients[i].sendto(str(i).encode(),vip)
reached=[]
while select.select([servers[0]],[],[],.3)[0]:
    reached.append(int(servers[0].recv(128)))
assert exchange(182,b'alive')==latest[6]
print(json.dumps(dict(kernel=os.uname().release,nft=cmd('nft --version'),same=sum(a==b for a,b in zip(initial,existing)),
    after_bad_plan_on_A=sum(a[0]==0 for a in failed),fresh_on_B=sum(a[0]==1 for a in fresh),
    B_still_pinned=sum(a==b for a,b in zip(fresh,rollback)),latest_on_A=sum(a[0]==0 for a in latest),
    old_B_reached_A_after_B_close=reached,reply_sizes=sizes,udp_timeout=cmd('sysctl -n net.netfilter.nf_conntrack_udp_timeout'),
    stream_timeout=cmd('sysctl -n net.netfilter.nf_conntrack_udp_timeout_stream'))))
