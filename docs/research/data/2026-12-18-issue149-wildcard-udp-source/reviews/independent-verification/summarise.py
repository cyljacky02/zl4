#!/usr/bin/env python3
"""Summarise retained observations. Run this from the checkout, passing no arguments."""
from pathlib import Path
import csv,json,re,statistics as stats
P=Path(__file__).resolve().parent
logs=Path('docs/research/data/2026-12-18-issue149-wildcard-udp-source/logs')
for k,src in [('floor','traffic-freshports.log'),('next','next.log')]:
    text=(P/src).read_text()
    for build in ('baseline','candidate'):
        rows=[(int(a),int(b),int(c)) for a,b,c in re.findall(r'^'+build+r'-(?!10\.9)[^ ]+ total (\d+) wrong (\d+) .*?upstream ports (\d+)',text,re.M)]
        assert len(rows)==4
        print(k,build,'wildcard wrong/total',sum(x[1] for x in rows),sum(x[0] for x in rows),'ports each', [x[2] for x in rows])
    f=(P/('startcheck-next.log' if k=='next' else src)).read_text().splitlines(); fault=[x for x in f if 'refused_call=' in x and ' None ' not in x];assert len(fault)==8
    print(k,'worker0 refused, failed:',sum('NoWorkers' in s and 'exit= 1' in s for s in fault),'worker1 refused, served:',sum('1/1 workers running' in s and 'received@10.9.0.100' in s for s in fault))
    rr=[json.loads(l) for l in (P/k/'restart.jsonl').read_text().splitlines()]; assert len(rr)==96
    for build in ('baseline','candidate'):
        for kind in ('sameport','delayed','newport'):
            rows=[t for t in rr if t['key'].startswith(build) and t['key'].endswith(kind)]
            print(k,build,kind,'first missing / sent',sum(t['missing'] for t in rows),len(rows)*12,'missing batches',sum(t['missing']>0 for t in rows),'second missing',sum(t['retry_missing'] for t in rows))
    def seen(t):return bool({x[1] for x in t['before']}&{x[1] for x in t['old']})
    print(k,'old at ready:',sum(map(seen,rr)),'batches missing with old:',sum(seen(t) and t['missing']>0 for t in rr),'batches missing without old:',sum(not seen(t) and t['missing']>0 for t in rr))
    hh=[json.loads(l) for l in (P/k/'handover.jsonl').read_text().splitlines()];assert len(hh)==36
    for build in ('plain','baseline','candidate'):
        rows=[t for t in hh if t['key'].startswith(build)]
        print(k,build,'-> Python missing / sent',sum(t['missing'][0] for t in rows),12*len(rows),'second missing',sum(t['missing'][1] for t in rows),'first late',sum(t['late_initial'] for t in rows),'retired queues nonempty / affected rounds',sum(t['old_q']>0 for t in rows),sum(t['missing'][0]>0 for t in rows))
    assert all(t['pre'].keys()&t['old'].keys() for t in hh if t['missing'][0])
    print(k,'queue bytes per missing packet, directly observed rows only',set(t['old_q']/t['missing'][0] for t in hh if t['old_q']))
cost=list(csv.DictReader((P/'next/cost.csv').open()));assert len(cost)==80
for k in ['self','bound','any4','dual']:
    rates=[int(r['base_cpu_ns'])/int(r['fix_cpu_ns']) for r in cost if r['case']==k]; assert len(rates)==20
    print(k,'median change in replies/CPU, CPU/reply (%):',round(100*(stats.median(rates)-1),3),round(100*(stats.median(1/r for r in rates)-1),3))
assert logs.is_dir(), 'Run from repo root to check committed probes too'
rates=[];costs=[]
for f in logs.rglob('rate-*.log'):
    if f.name not in {'rate-any4.log','rate-any6.log','rate-same-binary.log'}:continue
    pairs=[line.split() for line in f.read_text().splitlines() if line.startswith('pair ')]; assert len(pairs)==60
    ar=[int(l[5])/int(l[3]) for l in pairs];rates.append(100*(stats.median(ar)-1));costs.append(100*(stats.median(1/r for r in ar)-1))
print('committed wildcard sets',len(rates),'rate %',min(rates),max(rates),'cost %',min(costs),max(costs))
stress=[];groups=[];sent=got=0
for f in logs.glob('*/e2e-*.md'):
    for line in f.read_text().splitlines():
        row=[s.strip() for s in line.split('|')[1:-1]]
        if '320 of 320' in line and 'fix' in f.name:stress.append(row)
        if '(a group:' in line:groups.append(row)
for f in logs.glob('*/reply-pressure.md'):
    for line in f.read_text().splitlines():
        if '| 60 |' in line:
            r=line.split('|');sent+=int(r[2]);got+=int(r[3]);assert int(r[4])==int(r[5])==0
print('stress received/opened',sum(int(r[2].split()[0]) for r in stress),sum(int(r[3]) for r in stress),'same-round port sharing',sum(int(r[-1]) for r in stress));print('group no reply/total',sum(r[2]=='nothing' for r in groups),len(groups));print('pressure delivered/sent',got,sent)
