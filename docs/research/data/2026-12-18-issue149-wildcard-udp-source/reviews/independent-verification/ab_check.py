#!/usr/bin/env python3
"""Same-data robustness check: block-level summaries, order balance, and sampled lower bound for old-inode presence."""
from pathlib import Path
from statistics import mean,median,stdev
import json,math,collections
p=Path(__file__).parent/'next/balanced.jsonl'; js=[json.loads(t) for t in p.read_text().splitlines()];assert len(js)==432
for build in ('baseline','candidate','plain'):
    rs=[r for r in js if r['build']==build]
    print(build,'N',len(rs),'total missed / sent',sum(r['missing'][0] for r in rs),'/',len(rs)*12,'affected',sum(r['missing'][0]>0 for r in rs))
    print('seen on old inode despite inspecting after burst:',sum(bool(r['post'][2]) and sum(r['post'][2].values())>0 and r['missing'][0]>0 for r in rs))
    print('old socket positive at/after delay ms (lower bound):', {t:sum(r['last'] is not None and r['last'][0]>=t for r in rs) for t in [0,0.25,0.5,1,2,5,10,30]})
    print('before → after first burst: missing',collections.Counter((bool(r['pre'][2]),bool(r['post'][2]),r['missing'][0]>0) for r in rs))
for dual in [None,False,True]:
    def pct(b,v):
        aa=[r['missing'][0] for r in js if r['build']==v and r['block']==b and (dual is None or r['dual']==dual)]
        assert len(aa)==(8 if dual is None else 4);return sum(aa)*100/(12*len(aa))
    deltas=[pct(b,'candidate')-pct(b,'baseline') for b in range(24)]
    se=stdev(deltas)/math.sqrt(24);d=mean(deltas);print('dual',dual,'rate delta points',round(d,4),'24 block t interval',round(d-2.06865761*se,3),round(d+2.06865761*se,3),'positive blocks',sum(x>0 for x in deltas),'negative blocks',sum(x<0 for x in deltas))
    print('ordered means in quarters', [round(mean(deltas[i:i+6]),2) for i in (0,6,12,18)])
