#!/usr/bin/env python3
"""Intervals are descriptive of this extreme-timing regime; resample whole blocks, not packets."""
from pathlib import Path
import random,json,statistics as stat, collections
root=Path(__file__).resolve().parent
rows=[json.loads(s) for s in (root/'next/balanced.jsonl').read_text().splitlines()]
assert len(rows)==432 and len({r['port'] for r in rows})==len(rows)
assert all(len(set(r['old']))==4 and not sum(r['pre'][2].values()) for r in rows)
pairmap=collections.defaultdict(dict)
for r in rows:
    if r['build']!='plain': pairmap[r['block'],r['pair']][r['build']]=r
assert len(pairmap)==192
pairs=[]
for index,d in pairmap.items():
    a,b=d['baseline'],d['candidate']; assert all(a[j]==b[j] for j in ('block','pair','first','dual','settle_us'))
    assert (a['port']<b['port'])==(a['first']=='baseline');pairs.append((a,b))
for i in range(24):
    count=collections.Counter((r['dual'],r['first'],r['build']) for r in rows if r['block']==i)
    assert len(count)==10 and all(x==(1 if k[-1]=='plain' else 2) for k,x in count.items()),count

def pct(x,p):
    f=p*(len(x)-1);i=int(f);return x[i]+(f-i)*(x[min(i+1,len(x)-1)]-x[i])

def contrast(pairs,value):
    blocks=collections.defaultdict(list)
    for a,b in pairs:blocks[a['block']].append(value(b)-value(a))
    z=[stat.mean(x) for x in blocks.values()];assert len(z)==24
    g=random.Random(14900023); boot=sorted(sum(g.choices(z,k=24))/24 for _ in range(20000))
    return tuple(round(k,4) for k in (stat.mean(z),pct(boot,.025),pct(boot,.975)))

print('units: 24 blocks x 8 paired proxy exits, 2 plain controls/block. Delta = candidate - baseline, 95% block-resample interval.')
for ver in ('plain','baseline','candidate'):
    r=[t for t in rows if t['build']==ver]
    print(ver,'runs',len(r),'affected',sum(t['missing'][0]>0 for t in r),'initial missing',sum(t['missing'][0] for t in r),'of',12*len(r),'retry missing',sum(t['missing'][1] for t in r),'late first',sum(t['late'] for t in r))
    print('old visible before burst',sum(bool(t['pre'][2]) for t in r),'miss with old absent',sum(t['missing'][0]>0 and not t['pre'][2] for t in r),'old queue positive',sum(sum(t['post'][2].values())>0 for t in r),'censored',sum(t['empty'] is None for t in r))
    for key in ('sigterm_to_wait_ms','first_ms','exit→absence lower scan ms','exit→absence upper scan ms'):
        if key in r[0]:x=[t[key] for t in r]
        elif 'lower' in key:x=[t['last'][0] if t['last'] is not None else 0 for t in r]
        else:x=[t['empty'][1] for t in r if t['empty'] is not None]
        print(key,'q50,q90,q99,max',*[round(pct(sorted(x),p),4) for p in (.5,.9,.99,1)])
for tag,sub in [('all',pairs),('v4',[t for t in pairs if not t[0]['dual']]),('v6-mapped',[t for t in pairs if t[0]['dual']]),('baseline-first',[t for t in pairs if t[0]['first']=='baseline']),('candidate-first',[t for t in pairs if t[0]['first']=='candidate'])]:
    print(tag,len(sub),'per-build missing',*[sum(t[i]['missing'][0] for t in sub) for i in (0,1)],'delta pp (mean,low,high)',contrast(sub,lambda t:100*t['missing'][0]/12))
print('delta % affected trials',contrast(pairs,lambda r:100*bool(r['missing'][0])))
print('delta first_tx ms',contrast(pairs,lambda r:r['first_ms']))
if all(r['empty'] is not None for r in rows):print('delta mean exit→absence upper scan ms',contrast(pairs,lambda r:r['empty'][1]))
print('observed post-send queue bytes / missing (when measurable)',collections.Counter(round(sum(t['post'][2].values())/t['missing'][0],2) for t in rows if t['missing'][0] and sum(t['post'][2].values())>0).most_common(6))
