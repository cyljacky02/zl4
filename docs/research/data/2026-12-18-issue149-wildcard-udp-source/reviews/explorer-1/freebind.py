import errno, os, socket, struct, subprocess, sys
from pathlib import Path

K=socket.IPPROTO_IPV6; I=socket.IPPROTO_IP; FREEBIND=15; PI=50; PORT=29900

def run(*args): return subprocess.check_output(args,text=True).strip()

def host(*args): return run('ip','-n','host',*args)

def bind_free():
    for enabled in (0,1):
        s=socket.socket(socket.AF_INET6,socket.SOCK_DGRAM); s.setsockopt(I,FREEBIND,enabled)
        try: s.bind(('fd9f:201::1',0)); print('bind_nonlocal',enabled,s.getsockname())
        except OSError as e: print('bind_nonlocal',enabled,e.errno)
        s.close()

def send_tentative():
    print(run('ip','-6','addr','show','dev','hp'))
    s=socket.socket(socket.AF_INET6,socket.SOCK_DGRAM); s.bind(('::',PORT))
    for src in ('fd9f:1::1','fd9f:1::201','fd9f:1::202'):
        for enabled in (0,1):
            s.setsockopt(I,FREEBIND,enabled)
            target=('fd9f:1::99', PORT+1)
            try: rc=s.sendmsg([f'{src}/{enabled}'.encode()],[(K,PI,socket.inet_pton(socket.AF_INET6,src)+struct.pack('@I',0))],0,target)
            except OSError as e: rc=f'errno={e.errno}'
            print('wildcard fd local',s.getsockname(),'src',src,'freebind',enabled,'send returned',rc)

def receive():
    s=socket.socket(socket.AF_INET6,socket.SOCK_DGRAM); s.bind(('fd9f:1::99',PORT+1)); s.settimeout(.6)
    try:
        while True: print('wire',s.recvfrom(4096),flush=True)
    except TimeoutError: pass

def drive():
    import time, matrix
    matrix.setup(); print('kernel',os.uname().release)
    run('ip','netns','exec','host','sysctl','-qw','net.ipv6.conf.hp.dad_transmits=15')
    host('-6','addr','add','fd9f:1::201/64','dev','hp')
    recv=subprocess.Popen(['ip','netns','exec','client','python3','-u',__file__,'receive'],stdout=subprocess.PIPE,text=True)
    time.sleep(.08)
    print(run('ip','netns','exec','host','python3','-u',__file__,'send_tentative'))
    print(recv.communicate(timeout=2)[0],end='')
    print(run('ip','netns','exec','host','python3','-u',__file__,'bind_free'))

if __name__=='__main__': globals()[sys.argv[1]](*sys.argv[2:])
