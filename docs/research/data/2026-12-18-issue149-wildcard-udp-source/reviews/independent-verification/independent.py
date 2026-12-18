#!/usr/bin/env python3
"""A client/echo service oracle. No imports from the project; requires a private netns."""
import socket as S, subprocess as P, os, time, signal, sys, contextlib, ipaddress
from pathlib import Path
assert os.readlink('/proc/self/ns/net') == os.environ['SANDBOX_NETNS']
assert os.geteuid() != 0
print(os.uname().release, 'uid', os.geteuid(), 'ns',os.readlink('/proc/self/ns/net'))
root=Path.cwd(); port=23149
D4=['10.9.0.1','10.9.0.100','127.0.0.42','198.51.100.57']
D6=['2001:db8:149::1','2001:db8:149::2','::1','2001:db8:249::71']
def client(v6):
    c=S.socket(S.AF_INET6 if v6 else S.AF_INET,S.SOCK_DGRAM); c.bind(('::1' if v6 else '127.0.0.1',0)); c.settimeout(0.35);return c
@contextlib.contextmanager
def listen(name,build,addr,workers,backend,trace=False,inject=None,extra=''):
    f=Path(name+'.conf'); f.write_text(f'workers {workers}\naffinity off\nbuffers 128\nbuffer_size 4097\nmax_conns 1024\nsq_entries 128\n{extra}listen udp {addr}:{port} {{\n server 127.0.0.1:{backend}\n}}\n')
    output=Path(name+'.log'); cmd=[str(root/build/'zig-out/bin/zl4'),'-c',str(f)]
    if trace:
        cmd=['strace','-qq','-e','trace=setsockopt,bind','-o',name+'.trace']+(['-e',f'inject=setsockopt:error=ENOPROTOOPT:when={inject}'] if inject else [])+cmd
    with open(output,'wb') as out:
        p=P.Popen(cmd,stdout=out,stderr=out,start_new_session=True)
        try:
            end=time.monotonic()+3
            while p.poll() is None and 'workers running' not in output.read_text():
                if time.monotonic()>end: raise RuntimeError('start stalled '+output.read_text())
                time.sleep(.003)
            yield p,output.read_text()
        finally:
            if p.poll() is None:
                pid=p.pid
                if trace: pid=int(Path(f'/proc/{p.pid}/task/{p.pid}/children').read_text().split()[0])
                os.kill(pid,signal.SIGTERM)
                try:p.wait(timeout=5)
                except P.TimeoutExpired:os.killpg(p.pid,signal.SIGKILL);p.wait();raise

def echo(b,c,d,tag=b'ping'):
    c.connect((d,port)); c.send(tag); data,peer=b.recvfrom(65536); assert data==tag
    b.sendto(tag,peer)
    try:
        data,src=c.recvfrom(65536); assert data==tag and src[:2]==(d,port); return 'received@'+src[0]
    except TimeoutError: return 'timeout'

def startcheck():
  with client(False) as b:
    for address,probe in [('0.0.0.0','IP_PKTINFO'),('[::]','IPV6_RECVPKTINFO'),('[::]','IP_PKTINFO'),('[::]','IP_FREEBIND')]:
      ordinals=[None]
      for i in range(3):
        name=f'start-{probe}-{address.strip("[]").replace(":","6")}-{i}'
        with listen(name,'candidate',address,2,b.getsockname()[1],True,ordinals[i]) as (p,log):
            trace=Path(name+'.trace').read_text(); opts=[l for l in trace.splitlines() if l.startswith('setsockopt(')]
            if i==0:
                ordinals += [n for n,line in enumerate(opts,1) if ', '+probe+',' in line];assert len(ordinals)==3,(probe,trace)
            else: assert probe in opts[ordinals[i]-1] and 'INJECTED' in opts[ordinals[i]-1],trace
            status=[x for x in log.splitlines() if any(s in x for s in ('failed to start','fatal:','workers running'))]
            if p.poll() is None:
                with client(False) as c: result=echo(b,c,D4[1])
            else:result='no service'
        print(name,'refused_call=',ordinals[i],status,'response=',result,'exit=',p.returncode)

def affinity():
  # Independent of zl4: observe which SO_REUSEPORT socket receives by reading each FD.
  import select
  for addr, v6, ds in [('0.0.0.0',False,D4),('::',False,D4),('::',True,D6)]:
    with contextlib.ExitStack() as st:
      ss=[]; ports=set(); splits=0; hits=[0]*4
      for _ in range(4):
        s=st.enter_context(S.socket(S.AF_INET6 if addr=='::' else S.AF_INET,S.SOCK_DGRAM)); s.setsockopt(S.SOL_SOCKET,S.SO_REUSEPORT,1)
        if addr=='::':s.setsockopt(S.IPPROTO_IPV6,S.IPV6_V6ONLY,0)
        s.bind((addr,port));ss.append(s)
      for _ in range(128):
        c=st.enter_context(client(v6));ports.add(c.getsockname()[1]); idx=set()
        for d in ds:
           c.sendto(b'k',(d,port)); r=select.select(ss,[],[],.4)[0];assert len(r)==1
           assert r[0].recv(2)==b'k'; w=ss.index(r[0]);idx.add(w);hits[w]+=1
        splits+=len(idx)!=1
      print('plain sockets',addr,v6,'unique clients',len(ports),'worker hits',hits,'clients split across destinations',splits)

def matrix():
  global port
  for build in ['baseline','candidate']:
    for a,v6,ds,room in [('0.0.0.0',False,D4,4025),('[::]',False,D4,3985),('[::]',True,D6,3985),('[::ffff:0.0.0.0]',False,D4,3985),('10.9.0.100',False,D4[1:2],4053)]:
      port+=1
      name=build+'-'+a.replace(':','_').strip('[]')+'-'+str(v6)
      with client(False) as b,client(v6) as c,listen(name,build,a,4,b.getsockname()[1]) as (p,log):
        assert '4/4 workers running' in log,log
        mp={d:set() for d in ds};total=wrong=0; wrongs=set();
        for k in range(48):
            batch={}; clients={}
            for d in ds:
                tag=f'{k}:{d}'.encode(); c.sendto(tag,(d,port));batch[tag]=d
            for _ in ds:
                tag,peer=b.recvfrom(65536);d=batch[tag];mp[d].add(peer);clients[tag]=peer
            assert len(clients)==len(ds)
            for tag in reversed(list(clients)):b.sendto(tag,clients[tag])
            for _ in ds:
                tag,src=c.recvfrom(65536);d=batch.pop(tag);total+=1
                if src[:2]!=(d,port):wrong+=1;wrongs.add((d,src[0]))
        with client(v6) as ct:conn=echo(b,ct,ds[1] if len(ds)>1 else ds[0])
        maxok=0; oversize='n/a'
        if build=='candidate':
            for n in [0,1,room]:
                data=os.urandom(n);c.sendto(data,(ds[0],port));got,peer=b.recvfrom(65536);assert got==data;b.sendto(got,peer);got,src=c.recvfrom(65536);assert got==data and src[:2]==(ds[0],port);maxok=n
            c.sendto(b'+'*(room+1),(ds[0],port));c.sendto(b'next',(ds[0],port));got,peer=b.recvfrom(65536); assert got==b'next',len(got);oversize='not forwarded'
        print(name,'total',total,'wrong',wrong,sorted(wrongs),'upstream ports',len(set.union(*mp.values())),'per dst',list(map(len,mp.values())),'connected',conn,'max ok',maxok,'max+1',oversize)
        if build=='candidate': assert wrong==0 and all(len(x)==1 for x in mp.values()) and len(set.union(*mp.values()))==len(ds) and conn.startswith('received')
      assert p.returncode==0

def groups():
  global port
  for build in ['baseline','candidate']:
    for n in (1,4):
      port+=1
      with client(False) as b,client(False) as c,listen('group-'+build+str(n),build,'0.0.0.0',n,b.getsockname()[1]) as (p,log):
        assert 'workers running' in log
        c.setsockopt(S.SOL_SOCKET,S.SO_BROADCAST,1);c.sendto(b'BC',('127.255.255.255',port));b.settimeout(.13);c.settimeout(.13);seen=set();srcs=[]
        try:
            while True:
                data,src=b.recvfrom(65536);seen.add(src);b.sendto(data,src)
        except TimeoutError: pass
        try:
            while True:srcs.append(c.recvfrom(65536)[1])
        except TimeoutError:pass
        print(build,'one broadcast, workers',n,'upstream ports',len(seen),'replies',len(srcs),'src',set(srcs))

for arg in sys.argv[1:]: {'startcheck':startcheck,'affinity':affinity,'matrix':matrix,'groups':groups}[arg]()
