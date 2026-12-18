#!/usr/bin/env python3
"""Old process exited -> a new, plain Python socket listening on the same port. No io_uring in the successor."""
import sys,runpy,time,collections,os,socket as S,select,json,contextlib,subprocess,signal
from pathlib import Path
assert os.readlink('/proc/self/ns/net') == os.environ['SANDBOX_NETNS'] and os.geteuid()!=0
print(os.uname().release)
def table(port):
    return {r[9]:int(r[4].split(':')[-1],16) for line in Path('/proc/net/udp').read_text().splitlines()[1:] if (r:=line.split())[1].endswith(f':{port:04X}')}
def bind(dual,port):
    x=S.socket(S.AF_INET6 if dual else S.AF_INET,S.SOCK_DGRAM)
    x.setsockopt(S.SOL_SOCKET,S.SO_REUSEADDR,1);x.setsockopt(S.SOL_SOCKET,S.SO_REUSEPORT,1)
    if dual:x.setsockopt(S.IPPROTO_IPV6,S.IPV6_V6ONLY,0)
    x.bind(('::' if dual else '0.0.0.0',port));return x
@contextlib.contextmanager
def oldserver(build,port):
    if build=='plain':
        with contextlib.ExitStack() as st:
            for i in range(4):st.enter_context(bind(False,port))
            yield
        return
    Path('idle.conf').write_text(f'workers 4\naffinity off\nbuffers 64\nbuffer_size 4097\nmax_conns 1024\nsq_entries 128\nlisten udp 0.0.0.0:{port} {{\n server 127.0.0.1:31333\n}}\n')
    with open('idle.log','wb') as o:
        p=subprocess.Popen([build+'/zig-out/bin/zl4','-c','idle.conf'],stdout=o,stderr=o)
        try:
            end=time.monotonic()+3
            while '4/4 workers running' not in Path('idle.log').read_text():
                assert p.poll() is None and time.monotonic()<end
                time.sleep(.002)
            time.sleep(.006)
            yield
        finally:
            p.terminate();assert p.wait(timeout=4)==0

def burst(cc,port,tag):
    for j,c in enumerate(cc): c.sendto(bytes([tag,j]),('10.9.0.100',port))
def collect(s,seconds):
    got=[];end=time.monotonic()+seconds
    while select.select([s],[],[],max(0,end-time.monotonic()))[0]:got.append(tuple(s.recv(10)))
    return got
counts=collections.defaultdict(collections.Counter); n=0
with open('handover.jsonl','w') as out:
    for rep in range(6):
      for build in ['plain','baseline','candidate']:
       for dual in [True,False]:
        key=f'{build}->python{"6" if dual else "4"}'
        n+=1;port=30000+n
        with contextlib.ExitStack() as st:
            cc=[st.enter_context(S.socket(S.AF_INET,S.SOCK_DGRAM)) for _ in range(12)]
            for c in cc:c.bind(('127.0.0.1',0))
            with oldserver(build,port):
                ids=table(port);assert len(ids)==4
            t=time.monotonic()
            with bind(dual,port) as s:
                pre=table(port);wait=round(1000*(time.monotonic()-t),3);burst(cc,port,0);mid=table(port);r1=collect(s,.125);later=table(port)
                burst(cc,port,1);r2=collect(s,.145)
                r=r1+r2;lost=[len(cc)-sum((i,j) in r for j in range(len(cc))) for i in (0,1)]
                qe=sum(mid.get(inode,0) for inode in ids); stale=len(pre.keys()&ids.keys())
                row=dict(key=key,rep=rep,ms=wait,old=ids,pre=pre,mid=mid,later=later,missing=lost,old_q=qe,late_initial=sum(tg==0 for tg,j in r2))
                print(json.dumps(row),file=out,flush=True)
                counts[key].update(rounds=1,old_present=bool(stale),old_rx=bool(qe),still_old=bool(later.keys()&ids.keys()),first_lost=lost[0],retry_lost=lost[1],late_first=row['late_initial'])
for k,c in counts.items():print(k,dict(c))
