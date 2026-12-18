#!/usr/bin/env python3
"""Controls for v1/v2, transparent startup and group handling."""
import socket as S, subprocess as P, os, time, sys, runpy, select, struct, ipaddress
from pathlib import Path
m=runpy.run_path('independent.py'); listen=m['listen'];client=m['client'];echo=m['echo']
p=23700
for build in ['baseline','candidate']:
    for proto in ('v1','v2'):
        p+=1
        with S.socket() as srv:
            srv.bind(('127.0.0.1',0));srv.listen();srv.settimeout(1)
            path=Path(f'tcp-{build}-{proto}.conf');path.write_text(f'workers 1\naffinity off\nbuffers 64\nbuffer_size 4096\nmax_conns 64\nlisten tcp [::ffff:0.0.0.0]:{p} {{\n proxy_protocol {proto}\n server 127.0.0.1:{srv.getsockname()[1]}\n}}\n')
            log=path.with_suffix('.log')
            with open(log,'wb') as f:
                zp=P.Popen([build+'/zig-out/bin/zl4','-c',str(path)],stdout=f,stderr=f)
                try:
                    t=time.monotonic()
                    while 'workers running' not in log.read_text():
                        assert zp.poll() is None and time.monotonic()-t<3, log.read_text()
                        time.sleep(.005)
                    with S.create_connection(('10.9.0.100',p),timeout=1) as c:
                        c.sendall(b'hi!')
                        with srv.accept()[0] as peer:
                            peer.settimeout(1);data=b''
                            while not data.endswith(b'hi!'):
                                part=peer.recv(512);assert part;data+=part
                            if proto=='v1':
                                hdr=data.split(b'\r\n')[0].split();assert hdr[:2]==[b'PROXY',b'TCP6'];host=ipaddress.IPv6Address(hdr[3].decode()).ipv4_mapped;dst=int(hdr[5]);
                            else:
                                assert data[:12]==b'\r\n\r\n\0\r\nQUIT\n' and data[12:16]==bytes([33,33,0,36]);host=ipaddress.IPv6Address(data[32:48]).ipv4_mapped;dst=int.from_bytes(data[50:52],'big')
                            print(build,proto,'backend header mapped destination',host,dst,'reached 10.9.0.100',p);assert dst==p
                finally:
                    zp.terminate();zp.wait(timeout=3)
    p+=1;client.__globals__['port']=p
    with client(False) as b, client(False) as c:
        path=Path('transparent-'+build+'.conf');path.write_text(f'workers 1\naffinity off\nbuffers 64\nbuffer_size 4096\nmax_conns 64\nlisten udp 0.0.0.0:{p} {{\n transparent on\n server 127.0.0.1:{b.getsockname()[1]}\n}}\n')
        log=path.with_suffix('.log');trace=path.with_suffix('.trace')
        with open(log,'wb') as f:
            zp=P.Popen(['strace','-o',str(trace),'-e','trace=setsockopt,bind',build+'/zig-out/bin/zl4','-c',str(path)],stdout=f,stderr=f)
            try:
                t=time.monotonic()
                while 'workers running' not in log.read_text():
                    assert zp.poll() is None and time.monotonic()-t<3, log.read_text()
                    time.sleep(.005)
                print(build,'no-caps, transparent', [s for s in trace.read_text().splitlines() if 'TRANSPARENT' in s], [s for s in log.read_text().splitlines() if 'workers running' in s or 'warn' in s or 'error' in s],echo(b,c,'127.0.0.1'))
            finally:
                if zp.poll() is None: os.kill(int(Path(f'/proc/{zp.pid}/task/{zp.pid}/children').read_text().split()[0]),15)
                zp.wait(timeout=5)
for build in ['plain','baseline','candidate']:
  for addr in ('0.0.0.0','[::]'):
    p+=1;client.__globals__['port']=p
    with client(False) as b,client(False) as c,client(False) as join:
        ip=S.inet_aton('127.0.0.1');c.setsockopt(S.IPPROTO_IP,S.IP_MULTICAST_IF,ip);c.setsockopt(S.IPPROTO_IP,S.IP_MULTICAST_LOOP,1)
        join.setsockopt(S.IPPROTO_IP,S.IP_ADD_MEMBERSHIP,S.inet_aton('239.1.2.3')+ip)
        if build=='plain':
            ls=S.socket(S.AF_INET6 if addr=='[::]' else S.AF_INET,S.SOCK_DGRAM)
            if addr=='[::]':ls.setsockopt(S.IPPROTO_IPV6,S.IPV6_V6ONLY,0)
            ls.bind((addr.strip('[]'),p));rx=ls
        else:ls=listen(f'mc-{p}',build,addr,1,b.getsockname()[1]);rx=b
        with ls:
            for dest in ['127.0.0.1','224.0.0.1','239.1.2.3']:
                c.sendto(b'group',(dest,p))
                ok=bool(select.select([rx],[],[],.15)[0]);reply='none'
                if ok:
                    data,peer=rx.recvfrom(500);rx.sendto(data,peer);reply=c.recvfrom(500)[1][0]
                print('IPv4 to',addr,build,dest,'received by backend or plain:',ok,'reply',reply)
# New socket ≠ new session when the same tuple is reused; no REUSEADDR.
with client(False) as b,listen('portrepeat','candidate','0.0.0.0',1,b.getsockname()[1]) as (zp,log):
    seen=[]
    for j in range(3):
        with S.socket(S.AF_INET,S.SOCK_DGRAM) as c:
            c.bind(('127.0.0.1',31999));c.settimeout(.4);c.sendto(bytes([j]),('10.9.0.100',p));d,peer=b.recvfrom(30);seen.append(peer);b.sendto(d,peer);assert c.recv(30)==bytes([j])
print('sequential fresh sockets same tuple, peers',seen,'sessions', [x for x in Path('portrepeat.log').read_text().splitlines() if 'zl4_udp_sessions_opened ' in x])
