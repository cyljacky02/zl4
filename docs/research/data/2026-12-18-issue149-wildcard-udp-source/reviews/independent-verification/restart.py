#!/usr/bin/env python3
import sys,runpy,time,collections,os,socket as S,select,json
from pathlib import Path
m=runpy.run_path('independent.py'); listen=m['listen']; client=m['client']
def snapshot(port):
    return [(name, r[9],r[4],r[3]) for name in ('udp','udp6') for line in Path('/proc/net/'+name).read_text().splitlines()[1:] if (r:=line.split())[1].endswith(f':{port:04X}')]
def sendbatch(b,cc,port,tag):
    for j,c in enumerate(cc):c.sendto(tag+bytes([j]),('10.9.0.100',port))
    got=set(); stop=time.perf_counter()+.035
    while len(got)<len(cc) and select.select([b],[],[],max(0,stop-time.perf_counter()))[0]:
        raw=b.recv(64)
        if raw.startswith(tag): got.add(raw[-1])
    return len(cc)-len(got)
counts=collections.defaultdict(collections.Counter)
with open('restart.jsonl','w') as out:
  for rep in range(12):
    for build in ('baseline','candidate'):
      for second,control in [('[::]','sameport'),('0.0.0.0','sameport'),('[::]','delayed'),('[::]','newport')]:
        key=f'{build} 0.0.0.0->{second} {control}'
        n=rep*12+(4 if build=='candidate' else 0)+(['sameport','delayed','newport'].index(control)+1 if second=='[::]' else 0);port=28000+2*n
        client.__globals__['port']=port
        with client(False) as b, client(False) as warm:
          with listen('old',build,'0.0.0.0',4,b.getsockname()[1]) as (p,log):
              assert '4/4 workers running' in log and f':{port} ' in log, log
              assert sendbatch(b,[warm],port,b'before')==0
              old=snapshot(port);assert len(old)==4,old
          closed=time.perf_counter();assert p.returncode==0
          left=snapshot(port)
          if control=='delayed':time.sleep(.080)
          if control=='newport':port+=1;client.__globals__['port']=port
          clients=[client(False) for _ in range(12)]
          with listen('new',build,second,4,b.getsockname()[1]) as (p,log):
              assert '4/4 workers running' in log,log
              ready=time.perf_counter(); before=snapshot(port);lost=sendbatch(b,clients,port,b'first'); after=snapshot(port)
              if lost:time.sleep(.080)
              again=sendbatch(b,clients,port,b'second')
          for c in clients:c.close()
        row=dict(key=key,r=rep,ms_wait=round((ready-closed)*1e3,2),old=old,left=left,before=before,after=after,missing=lost,retry_missing=again)
        print(json.dumps(row),file=out,flush=True)
        if lost or again:print('RESTART-MISS',row)
        counts[key].update(rounds=1,residue=bool(left),extra_at_ready=len(before)>4,miss_round=bool(lost),missing=lost,retry_missing=again)
for key,c in counts.items():print(key,dict(c))
