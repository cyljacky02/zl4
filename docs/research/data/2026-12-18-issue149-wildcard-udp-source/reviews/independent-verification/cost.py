#!/usr/bin/env python3
import os,subprocess as P,statistics as stat,time
from pathlib import Path
assert os.readlink('/proc/self/ns/net')==os.environ['SANDBOX_NETNS'] and os.geteuid()!=0
print(os.uname().release);srv=P.Popen(['./measure','27299'],stdout=P.PIPE,text=True);assert srv.stdout.readline().strip()=='READY'; workers=[]
try:
    cases=['self','bound','any4','dual']
    for i,addr in enumerate(['127.0.0.1','127.0.0.1','0.0.0.0','[::]']):
        for j in range(2):
            idx=2*i+j;port=27200+idx;build='candidate' if i==0 or j else 'baseline'
            conf=Path('timing'+str(idx)+'.conf');log=conf.with_suffix('.log')
            conf.write_text(f'workers 1\naffinity off\nbuffers 1024\nbuffer_size 4096\nmax_conns 2048\nsq_entries 512\nlisten udp {addr}:{port} {{\n server 127.0.0.1:27299\n}}\n')
            with open(log,'wb') as f:
                p=P.Popen([build+'/zig-out/bin/zl4','-c',str(conf)],stdout=f,stderr=f);workers.append(p)
            t=time.monotonic()
            while 'workers running' not in log.read_text():
                assert p.poll() is None and time.monotonic()-t<3,log.read_text()
                time.sleep(.005)
    def burst(idx):
        n,cpu,wall=map(int,P.check_output(['./measure',str(27200+idx),str(workers[idx].pid)],timeout=6).split());assert n==65536;return cpu,wall
    for j in range(8): burst(j)
    values={label:[] for label in cases}
    with open('cost.csv','w') as f:
        print('pair,case,first,base_cpu_ns,fix_cpu_ns,base_wall_ns,fix_wall_ns',file=f)
        for pair in range(20):
            for k in range(4):
                i=(pair+k)%4;label=cases[i]; first=pair%2
                r={x:burst(2*i+x) for x in (first,1-first)};a,wa=r[0];b,wb=r[1]
                print(pair,label,first,a,b,wa,wb,file=f,sep=',',flush=True);values[label].append((a/b-1,b/a-1,a/wa,b/wb))
    for label,rows in values.items():
        rate,cost,a,b=zip(*rows); print(label,'median replies per cpu change %',round(100*stat.median(rate),3),'Q123',[round(100*x,3) for x in stat.quantiles(rate,n=4,method='inclusive')],'median cost %',round(100*stat.median(cost),3),'median cpu/wall',[round(stat.median(q),3) for q in (a,b)])
finally:
    for p in workers:p.terminate()
    for p in workers:p.wait(timeout=4)
    srv.terminate();srv.wait(timeout=3)
