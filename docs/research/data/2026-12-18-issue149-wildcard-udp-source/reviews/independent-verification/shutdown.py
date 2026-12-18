#!/usr/bin/env python3
import socket as S, os, signal, time, subprocess as P
from pathlib import Path
assert os.readlink('/proc/self/ns/net')==os.environ['SANDBOX_NETNS'] and os.geteuid()!=0
# Plain UDP: shutdown on an unconnected server with an outstanding file reference.
def queue(p):
    return {r[9]:int(r[4].split(':')[-1],16) for l in Path('/proc/net/udp').read_text().splitlines()[1:] if (r:=l.split())[1].endswith(f':{p:04X}')}
with S.socket(S.AF_INET,S.SOCK_DGRAM) as retiring, S.socket(S.AF_INET6,S.SOCK_DGRAM) as new, S.socket(S.AF_INET,S.SOCK_DGRAM) as client:
    for s in [retiring,new]:
        s.setsockopt(S.SOL_SOCKET,S.SO_REUSEADDR,1);s.setsockopt(S.SOL_SOCKET,S.SO_REUSEPORT,1);s.settimeout(.12)
    retiring.bind(('0.0.0.0',24202));old_file=retiring.dup()
    try: retiring.shutdown(S.SHUT_RDWR);print('shutdown succeeded')
    except OSError as e:print('UDP shutdown errno',e.errno,str(e))
    retiring.close();new.setsockopt(S.IPPROTO_IPV6,S.IPV6_V6ONLY,0);new.bind(('::',24202))
    print('old IPv4 socket rx queue with retained reference, before',queue(24202));client.sendto(b'X1',('10.9.0.100',24202)); print('after first',queue(24202))
    try:print('successor got',new.recv(10))
    except TimeoutError:print('successor did not get first')
    old_file.close();print('old IPv4 queue after last reference',queue(24202));client.sendto(b'X2',('10.9.0.100',24202));print('successor after last close',new.recv(10))
for build in ['baseline','candidate']:
    name='end-'+build;log=Path(name+'.log');
    with open(log,'wb') as f:
        proc=P.Popen(['strace','-f','-qq','-yy','-e','trace=shutdown,bind,close','-o',name+'.strace',build+'/zig-out/bin/zl4','-c','idle.conf'],stdout=f,stderr=f)
        begin=time.monotonic()
        while 'workers running' not in log.read_text():
            assert proc.poll() is None and time.monotonic()-begin<3, log.read_text()
            time.sleep(.003)
        pid=int(Path(f'/proc/{proc.pid}/task/{proc.pid}/children').read_text().split()[0]);os.kill(pid,signal.SIGTERM);print(build,'status',proc.wait(timeout=4));print('\n'.join(l for l in Path(name+'.strace').read_text().splitlines() if 'shutdown' in l))
