#!/usr/bin/env python3
"""Randomised, paired handovers. Only run as a non-root user inside an isolated guest namespace."""
import os,time,sys,socket as S,contextlib,subprocess,json,select,random
from pathlib import Path
assert os.geteuid()!=0 and os.readlink('/proc/self/ns/net')==os.environ['SANDBOX_NETNS']
clock=time.monotonic_ns
root=Path.cwd()
def snap(p):
    return {r[9]:int(r[4].split(':')[-1],16) for l in Path('/proc/net/udp').read_text().splitlines()[1:] if (r:=l.split())[1].endswith(f':{p:04X}')}
def listen(port,dual):
    s=S.socket(S.AF_INET6 if dual else S.AF_INET,S.SOCK_DGRAM)
    s.setsockopt(S.SOL_SOCKET,S.SO_REUSEADDR,1);s.setsockopt(S.SOL_SOCKET,S.SO_REUSEPORT,1)
    if dual:s.setsockopt(S.IPPROTO_IPV6,S.IPV6_V6ONLY,0)
    s.bind(('::' if dual else '0.0.0.0',port));return s

def quit_old(old,port,settle):
    if old=='plain':
        sx=[listen(port,False) for _ in range(4)];ids=snap(port);assert len(ids)==4
        start=clock()
        for s in sx:s.close()
        return ids,start,clock()
    Path('ab.conf').write_text(f'workers 4\naffinity off\nbuffers 64\nbuffer_size 4097\nmax_conns 1024\nsq_entries 128\nlisten udp 0.0.0.0:{port} {{\n server 127.0.0.1:31333\n}}\n')
    log=Path('ab.log')
    with log.open('wb') as o:p=subprocess.Popen([str(root/old/'zig-out/bin/zl4'),'-c','ab.conf'],stdout=o,stderr=o)
    try:
        due=time.monotonic()+3
        while '4/4 workers running' not in log.read_text():
            assert p.poll() is None and time.monotonic()<due,log.read_text()
            time.sleep(.002)
        time.sleep(settle/1e6)
        ids=snap(port);assert len(ids)==4 and sum(ids.values())==0
        start=clock();p.terminate();status=p.wait(timeout=4);t=clock();assert status==0
        return ids,start,t
    finally:
        if p.returncode is None:p.kill();p.wait()

def trial(b,pair,first,build,dual,port,cc,settle):
    data=[bytes([i,j]) for i in [0,1] for j in range(12)];dst=('10.9.0.100',port)
    ids,begin,exit_time=quit_old(build,port,settle)
    def sample():
        st=(clock()-exit_time)/1e6;values=snap(port);et=(clock()-exit_time)/1e6
        return [st,et,{k:v for k,v in values.items() if k in ids}]
    def burst(i):
        for j,c in enumerate(cc):assert c.sendto(data[12*i+j],dst)==2
    with listen(port,dual) as s:
        pre=sample();t1=(clock()-exit_time)/1e6;burst(0);t2=(clock()-exit_time)/1e6;post=sample()
        # Upper end of the scan that first no longer sees any old inode, relative to parent wait().
        last=post if post[2] else (pre if pre[2] else None)
        empty=pre if not pre[2] else (post if not post[2] else None)
        while empty is None and clock()-exit_time<100_000_000:
            time.sleep(.00012);current=sample()
            if current[2]:last=current
            else:empty=current
        seen=set();late=0
        def collect(deadline):
            while select.select([s],[],[],max(0,(deadline-clock())/1e9))[0]:
                raw,src=s.recvfrom(32);assert raw in data and raw not in seen
                expect=cc[raw[1]].getsockname()
                assert src[:2]==(('::ffff:'+expect[0] if dual else expect[0]),expect[1]), (src,expect)
                seen.add(raw)
        collect(exit_time+125_000_000);before=len(seen);burst(1);collect(clock()+8_000_000)
        missing=[sum(t not in seen for t in data[j:j+12]) for j in [0,12]];late=12-missing[0]-before
        return dict(block=b,pair=pair,first=first,build=build,dual=dual,port=port,settle_us=settle,old=list(ids),sigterm_to_wait_ms=(exit_time-begin)/1e6,first_ms=t1,burst_end_ms=t2,pre=pre,post=post,last=last,empty=empty,missing=missing,late=late)

rng=random.Random(1492026);port=24000
print(sys.version,os.uname().release,os.readlink('/proc/self/ns/net'))
with open('balanced.jsonl','x') as f:
    for b in range(24):
        block=[(d,order) for d in (False,True) for order in ['baseline','candidate','baseline','candidate','plain']];rng.shuffle(block)
        for pair,(dual,first) in enumerate(block):
            settle=rng.randrange(4000,10001)
            with contextlib.ExitStack() as st:
                cc=[st.enter_context(S.socket(S.AF_INET,S.SOCK_DGRAM)) for _ in range(12)]
                for c in cc:c.bind(('127.0.0.1',0))
                builds=['plain'] if first=='plain' else [first,'candidate' if first=='baseline' else 'baseline']
                for build in builds:
                    port+=1;row=trial(b,pair,first,build,dual,port,cc,settle);print(json.dumps(row),file=f,flush=True)
        print('finished block',b+1,'last port',port)
