import ctypes, os, select, socket, subprocess, sys, time
from pathlib import Path
import matrix

SOL_SOCKET=socket.SOL_SOCKET
SYS_pidfd_getfd=438
IP_PKTINFO=8
SO_TIMESTAMPNS=35
P=matrix.PORTS['v6']

def listener(pid,port):
    libc=ctypes.CDLL(None,use_errno=True)
    pfd=os.pidfd_open(pid)
    try:
        for f in Path(f'/proc/{pid}/fd').iterdir():
            if not os.readlink(f).startswith('socket:'): continue
            dup=libc.syscall(SYS_pidfd_getfd,pfd,int(f.name),0)
            if dup < 0: raise OSError(ctypes.get_errno(),'pidfd_getfd')
            s=socket.socket(fileno=dup)
            if s.family==socket.AF_INET6 and s.getsockname()[1]==port: return s
            s.close()
    finally: os.close(pfd)
    raise ValueError('no listener')

def client(mode):
    s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
    s.bind(('192.0.1.99',42099)); s.connect(('192.0.1.12',P)); s.setblocking(False)
    n=400 if mode in ('missing','extra') else 4
    sent=0; seen=[]
    for m in range(n//4):
        for i in range(4):
            s.send(f'metadata/{mode}/{m}/{i}'.encode()); sent+=1
        time.sleep(.004)
    until=time.monotonic()+.2
    while time.monotonic()<until:
        rr,_,_=select.select([s],[],[],.05)
        if rr: seen.append(s.recv(256))
    print(mode,'sent',sent,'received',len(seen),seen[:4])

def drive():
    print('kernel',os.uname().release); matrix.setup()
    blog=open('/work/metadata.up.log','w'); b=subprocess.Popen(['ip','netns','exec','host','python3','-u','/work/matrix.py','backend'],stdout=blog,stderr=blog)
    p=matrix.start('patched',1)
    try:
        a=listener(p.pid,P)
        cmds=[['initial',None,None,None],['missing',socket.IPPROTO_IP,IP_PKTINFO,0],['restored',socket.IPPROTO_IP,IP_PKTINFO,1],['extra',SOL_SOCKET,SO_TIMESTAMPNS,1],['restored2',SOL_SOCKET,SO_TIMESTAMPNS,0]]
        for mode,level,opt,val in cmds:
            if level is not None: a.setsockopt(level,opt,val)
            print(matrix.run('ip','netns','exec','client','python3','-u',__file__,'client',mode),end='')
        a.close()
        assert p.poll() is None
    finally:
        p.terminate(); p.wait(timeout=5); b.terminate(); b.wait(timeout=5)
        for line in Path('/work/patched.log').read_text().splitlines():
            if line.startswith('[info ] zl4_') and any(x in line for x in ('udp_','io_errors','buf_exhausted','sq_full')): print(line)
        lines=Path(blog.name).read_text().splitlines(); print('upstream count',len(lines)); print('\n'.join(lines[:20]))

if __name__=='__main__': globals()[sys.argv[1]](*sys.argv[2:])
